"""The seneye.me website, as far as the seneye integration reads it.

The official API sends no colour data; the integration (v0.5.9+) logs in to
the seneye.me dashboard like a browser and reads the PAR, LUX and Kelvin
widgets of each tank's board. This module plays that website:

1. ``GET /login`` -> 302 to the SAML single sign-on, -> 302 to the login form
   (``/accounts/module.php/core/loginuserpass``);
2. ``POST`` of that form with the account's username and password -> a page
   holding the ``SAMLResponse`` form (403 with the form again when wrong);
3. ``POST /login/saml/acs`` -> 302 to the dashboard shell ``/<account>/``;
4. the shell links every board (``#p=<device id>``, anchor text = tank name);
5. ``GET /<account>/dashboard/board/init?p=<id>`` -> the board's widgets;
6. ``GET /<account>/dashboard/widget/rest?id=<widget>&a=load&p[period]=t`` ->
   today's points, one every 30 minutes: ``{x, y, r, g, b}`` for PAR and LUX,
   ``{x, y, c}`` for Kelvin.

Every redirect is relative, so the chain stays on whichever host the
integration called (the simulator's address once patched, or the real names
when they resolve to the simulator).

The session lives in the account path segment (``/<account>.<token>/``), not
in a cookie: Home Assistant's aiohttp sessions drop cookies set by an IP
address, and the integration builds every dashboard URL from that segment
anyway. A session expires after ``session_minutes``; the expired dashboard
redirects to the login form, which the integration treats as an expired
session (one re-login), exactly as on the real site.
"""

from __future__ import annotations

import base64
import html
import json
import math
import re
import secrets
import time
from datetime import datetime
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, urlsplit

from .tank import DAY_S, TYPE_HOME, TYPE_POND, TYPE_REEF, Tank

# (status, headers, body) of one answer.
Answer = Tuple[int, Dict[str, str], bytes]

# The real chain crosses hosts (accounts.seneye.com for the identity
# provider). Here everything is on one host, so the identity provider's pages
# sit under /accounts/ and the ACS under /login/: the integration reads the
# first path segment of a seneye.me page as the account name, and skips
# those two.
SSO_PATH = "/accounts/saml2/idp/SSOService.php"
LOGIN_FORM_PATH = "/accounts/module.php/core/loginuserpass"
ACS_PATH = "/login/saml/acs"
FIXED_PATHS = ("/login", SSO_PATH, LOGIN_FORM_PATH, ACS_PATH)

# One point every 30 minutes, as the monitors report.
POINT_S = 1800

# R/G/B percentages of each model's light: (dawn/dusk, full day). The light
# blends from the first to the second as it ramps up. Overridable per tank
# with "rgb_dawn" / "rgb_day" in its profile.
RGB: Dict[str, Tuple[Tuple[float, float, float], Tuple[float, float, float]]] = {
    TYPE_REEF: ((8.0, 20.0, 100.0), (45.0, 78.0, 100.0)),
    TYPE_HOME: ((100.0, 62.0, 30.0), (82.0, 100.0, 76.0)),
    TYPE_POND: ((100.0, 55.0, 25.0), (100.0, 96.0, 84.0)),
}

# Widgets each model's board shows.
WIDGETS: Dict[str, Tuple[str, ...]] = {
    TYPE_REEF: ("par", "lux", "kelvin"),
    TYPE_HOME: ("lux", "kelvin"),
    TYPE_POND: ("lux", "kelvin"),
}
WIDGET_TITLES = {"par": "PAR", "lux": "LUX", "kelvin": "Kelvin"}
WIDGET_SUFFIX = {"par": "1", "lux": "2", "kelvin": "3"}

# Lux per µmol/s·m² of PAR (same factor as the API readings).
LUX_PER_PAR = 35.0


def account_name(username: Optional[str]) -> str:
    """Dashboard path name of the account, from its email."""
    local = (username or "sim").split("@", 1)[0]
    name = re.sub(r"[^A-Za-z0-9_-]", "", local)[:40]
    return name or "sim"


def kelvin_colour(kelvin: float) -> str:
    """'rrggbb' of a black body at that temperature (Tanner Helland)."""
    t = max(1000.0, min(40000.0, kelvin)) / 100.0
    if t <= 66:
        red = 255.0
        green = 99.4708025861 * math.log(t) - 161.1195681661
        blue = 0.0 if t <= 19 else 138.5177312231 * math.log(t - 10) - 305.0447927307
    else:
        red = 329.698727446 * (t - 60) ** -0.1332047592
        green = 288.1221695283 * (t - 60) ** -0.0755148492
        blue = 255.0
    return "".join(f"{int(max(0.0, min(255.0, c))):02x}" for c in (red, green, blue))


def _page(title: str, body: str) -> bytes:
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title></head><body>{body}</body></html>"
    ).encode("utf-8")


def _html(status: int, title: str, body: str) -> Answer:
    return status, {"Content-Type": "text/html; charset=utf-8"}, _page(title, body)


def _json(status: int, answer: Any) -> Answer:
    return (
        status,
        {"Content-Type": "application/json"},
        json.dumps(answer).encode("utf-8"),
    )


def _redirect(location: str) -> Answer:
    return 302, {"Location": location, "Content-Type": "text/html"}, b""


class SeneyeWebsite:
    """seneye.me for the account of ``cloud`` (same login, same tanks)."""

    def __init__(
        self,
        cloud: Any,
        session_minutes: float = 120.0,
        clock=time.time,
    ) -> None:
        self.cloud = cloud
        self.session_s = float(session_minutes) * 60
        self.clock = clock
        self.account = account_name(cloud.username)
        self.available = True
        self.logins = 0
        self._lock = Lock()
        self._auth_states: Dict[str, float] = {}
        self._assertions: Dict[str, float] = {}
        self._sessions: Dict[str, float] = {}

    # -- Routing --------------------------------------------------------------

    def serves(self, path: str) -> bool:
        """True when ``path`` belongs to the website, not to the API."""
        path = urlsplit(path).path
        if path in FIXED_PATHS:
            return True
        first = path.strip("/").split("/", 1)[0]
        return first == self.account or first.startswith(self.account + ".")

    def handle(self, method: str, raw_path: str, body: bytes) -> Answer:
        parts = urlsplit(raw_path)
        path = parts.path
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        if not self.available:
            return _html(503, "Maintenance", "<p>seneye.me is down.</p>")
        if path == "/login":
            return _redirect(f"{SSO_PATH}?SAMLRequest={secrets.token_urlsafe(12)}")
        if path == SSO_PATH:
            state = self._new(self._auth_states, 600)
            return _redirect(f"{LOGIN_FORM_PATH}?AuthState={state}")
        if path == LOGIN_FORM_PATH:
            return self._login_form(method, query, body)
        if path == ACS_PATH:
            return self._acs(method, body)
        return self._dashboard(path, query)

    # -- Login ----------------------------------------------------------------

    def _new(self, store: Dict[str, float], life_s: float) -> str:
        token = secrets.token_hex(12)
        now = self.clock()
        with self._lock:
            for key in [k for k, until in store.items() if until < now]:
                del store[key]
            store[token] = now + life_s
        return token

    def _take(self, store: Dict[str, float], token: str, once: bool) -> bool:
        with self._lock:
            until = store.get(token)
            if until is None or until < self.clock():
                store.pop(token, None)
                return False
            if once:
                del store[token]
            return True

    def _form_page(self, state: str, status: int, error: str = "") -> Answer:
        note = f"<p class='error'>{html.escape(error)}</p>" if error else ""
        return _html(
            status,
            "Seneye account login",
            f"{note}<form method='post' "
            f"action='{LOGIN_FORM_PATH}?AuthState={state}'>"
            "<input type='text' name='username'>"
            "<input type='password' name='password'>"
            f"<input type='hidden' name='AuthState' value='{state}'>"
            "<button type='submit'>Login</button></form>",
        )

    def _login_form(self, method: str, query: Dict[str, str], body: bytes) -> Answer:
        if method == "GET":
            state = query.get("AuthState", "")
            if not self._take(self._auth_states, state, once=False):
                return _redirect("/login")
            return self._form_page(state, 200)
        if method != "POST":
            return _html(405, "Error", "<p>method not allowed</p>")
        fields = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}
        state = fields.get("AuthState") or query.get("AuthState", "")
        if not self._take(self._auth_states, state, once=False):
            return _redirect("/login")
        if not self.cloud.authorized(fields.get("username"), fields.get("password")):
            return self._form_page(state, 403, "Incorrect username or password.")
        self._take(self._auth_states, state, once=True)
        assertion = self._new(self._assertions, 300)
        saml = base64.b64encode(f"<samlp:Response ID='{assertion}'/>".encode()).decode()
        return _html(
            200,
            "Redirecting",
            f"<form method='post' action='{ACS_PATH}'>"
            f"<input type='hidden' name='SAMLResponse' value='{saml}'>"
            f"<input type='hidden' name='RelayState' value='/{self.account}/'>"
            "<noscript><button type='submit'>Continue</button></noscript></form>",
        )

    def _acs(self, method: str, body: bytes) -> Answer:
        if method != "POST":
            return _redirect("/login")
        fields = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}
        try:
            decoded = base64.b64decode(fields.get("SAMLResponse", "")).decode()
        except (ValueError, UnicodeDecodeError):
            decoded = ""
        match = re.search(r"ID='([0-9a-f]+)'", decoded)
        if not match or not self._take(self._assertions, match.group(1), once=True):
            return _redirect("/login")
        session = self._new(self._sessions, self.session_s)
        with self._lock:
            self.logins += 1
        return _redirect(f"/{self.account}.{session}/")

    def expire_sessions(self) -> None:
        with self._lock:
            self._sessions.clear()

    # -- Dashboard ------------------------------------------------------------

    def _dashboard(self, path: str, query: Dict[str, str]) -> Answer:
        segments = [s for s in path.split("/") if s]
        head = segments[0] if segments else ""
        session = head[len(self.account) + 1 :] if "." in head else ""
        if not session or not self._take(self._sessions, session, once=False):
            # Expired or no session: the site sends the browser to log in.
            return _redirect("/login")
        rest = "/".join(segments[1:])
        if rest == "":
            return self._shell(head)
        if rest == "dashboard/board/init":
            return self._board(query.get("p"))
        if rest == "dashboard/widget/rest":
            return self._widget(query.get("id", ""))
        return _html(404, "Not found", "<p>not found</p>")

    def _tanks(self) -> List[Tank]:
        with self.cloud.lock:
            return list(self.cloud.tanks.values())

    def _shell(self, head: str) -> Answer:
        links = "".join(
            f"<li><a href='/{head}/#p={html.escape(tank.device_id)}'>"
            f"{html.escape(tank.description)}</a></li>"
            for tank in self._tanks()
        )
        return _html(
            200,
            "seneye.me dashboard",
            f"<h1>My devices</h1><ul class='devices'>{links}</ul>"
            "<div id='dashboard' data-src='dashboard/board/init'></div>",
        )

    def _board(self, board_id: Optional[str]) -> Answer:
        tank = self.cloud.tanks.get(board_id or "")
        if tank is None:
            return _json(404, {"error": "no such board"})
        widgets = [
            {
                "entity_id": f"{tank.device_id}{WIDGET_SUFFIX[kind]}",
                "title": WIDGET_TITLES[kind],
                "period": "t",
            }
            for kind in WIDGETS[tank.type_code]
        ]
        return _json(
            200,
            {
                "board": {"device_id": tank.device_id, "description": tank.description},
                "widgets": widgets,
            },
        )

    def _widget(self, widget_id: str) -> Answer:
        for tank in self._tanks():
            for kind in WIDGETS[tank.type_code]:
                if widget_id == f"{tank.device_id}{WIDGET_SUFFIX[kind]}":
                    return _json(200, {"d": self.points(tank, kind)})
        return _json(404, {"error": "no such widget"})

    # -- Light model ----------------------------------------------------------

    def point(self, tank: Tank, kind: str, wall: float) -> Dict[str, Any]:
        """One widget point at that wall-clock time."""
        p = tank.profile
        light = tank.light_level(tank.time_of_day(wall))
        x = int(wall)
        if kind == "kelvin":
            kelvin = float(p["kelvin_day"]) if light > 0.02 else 0.0
            point: Dict[str, Any] = {"x": x, "y": round(kelvin)}
            if kelvin:
                point["c"] = kelvin_colour(kelvin)
            return point
        dawn, day = RGB[tank.type_code]
        dawn = tuple(p.get("rgb_dawn", dawn))
        day = tuple(p.get("rgb_day", day))
        # Small, steady flicker so the bars visibly live (seeded by time).
        wobble = math.sin(x / 977.0)
        rgb = [
            # Percentages of the strongest channel: never above 100.
            0.0
            if light <= 0
            else min(100.0, (a + (b - a) * light) * (1 + 0.02 * wobble))
            for a, b in zip(dawn, day)
        ]
        par = float(p["par_max"]) * light
        y = par if kind == "par" else par * LUX_PER_PAR
        return {
            "x": x,
            "y": round(y),
            "r": round(rgb[0], 1),
            "g": round(rgb[1], 1),
            "b": round(rgb[2], 1),
        }

    def points(self, tank: Tank, kind: str) -> List[Dict[str, Any]]:
        """Today's points (period ``t``), oldest first, every 30 minutes."""
        if tank.disconnected:
            # No new reports: only points from before would exist; none here.
            return []
        now = self.clock()
        last = now - now % POINT_S
        local = datetime.fromtimestamp(now)
        midnight = now - (local.hour * 3600 + local.minute * 60 + local.second)
        first = max(midnight, last - (DAY_S - POINT_S))
        out = []
        wall = first - first % POINT_S
        while wall <= last:
            if wall >= midnight:
                out.append(self.point(tank, kind, wall))
            wall += POINT_S
        return out

    def control(self, body: Any) -> Dict[str, Any]:
        """``PUT /sim/website``: ``expire_sessions``, ``available``."""
        if not isinstance(body, dict):
            raise ValueError("expected a JSON object")
        if body.get("expire_sessions"):
            self.expire_sessions()
        if "available" in body:
            self.available = bool(body["available"])
        return self.status()

    def status(self) -> Dict[str, Any]:
        with self._lock:
            sessions = len(self._sessions)
        return {
            "available": self.available,
            "account": self.account,
            "session_minutes": self.session_s / 60,
            "sessions": sessions,
            "logins": self.logins,
            "login_url": "/login",
            "account_path": quote(self.account),
        }
