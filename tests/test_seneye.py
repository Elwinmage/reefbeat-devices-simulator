"""Simulated Seneye monitors and cloud account.

The contract test parses the simulator's answer with the integration's own
``api.py`` (a pure module, no Home Assistant import) when
``SENEYE_INTEGRATION`` points at a checkout of krisrice1990-alt/seneye.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import pathlib
import sys
import threading
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

import pytest

from seneye_sim.server import SeneyeCloud, make_server
from seneye_sim.website import SeneyeWebsite, kelvin_colour
from seneye_sim.tank import (
    DAY_S,
    TYPE_HOME,
    TYPE_REEF,
    Tank,
    free_ammonia_fraction,
    oxygen_saturation,
)

START = 1_800_000_000.0


class Clock:
    """Wall clock the tests move by hand."""

    def __init__(self) -> None:
        self.value = START

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def make(type_code: str = TYPE_REEF, speed: float = 1.0, **kw: Any):
    clock = Clock()
    tank = Tank("1", "Sim", type_code, time_speed=speed, seed=1, wall_clock=clock, **kw)
    return tank, clock


def values(tank: Tank) -> Dict[str, float]:
    return {k: float(v["curr"]) for k, v in tank.payload()["exps"].items()}


# -- Water model ---------------------------------------------------------------


def test_chemistry_helpers() -> None:
    # Fresh water, pH 7, 25 °C: about 0.6 % of the ammonia is free.
    assert 0.004 < free_ammonia_fraction(7.0, 25.0, 0.0) < 0.008
    # Reef water, pH 8.2: a few percent, less than fresh water at that pH.
    reef = free_ammonia_fraction(8.2, 25.0, 35.0)
    assert 0.03 < reef < free_ammonia_fraction(8.2, 25.0, 0.0)
    assert 8.0 < oxygen_saturation(25.0, 0.0) < 8.5
    assert 6.5 < oxygen_saturation(25.0, 35.0) < 7.0


def test_models_report_their_readings() -> None:
    reef, _ = make(TYPE_REEF)
    assert set(reef.payload()["exps"]) == {
        "temperature", "ph", "nh3", "nh4", "o2", "light", "lux", "par", "kelvin",
    }  # fmt: skip
    home, _ = make(TYPE_HOME)
    assert set(home.payload()["exps"]) == {"temperature", "ph", "nh3", "light"}
    with pytest.raises(ValueError):
        make("9")


def test_day_and_night() -> None:
    tank, _ = make()
    tank.pin_clock(14 * 60)
    tank.control({"record": True})
    day = values(tank)
    tank.pin_clock(3 * 60)
    tank.control({"record": True})
    night = values(tank)
    assert day["par"] > 200 and day["kelvin"] == 15000 and day["light"] > 99
    assert night["par"] == 0 and night["kelvin"] == 0 and night["lux"] == 0
    # Photosynthesis: pH higher in the afternoon than at night.
    assert day["ph"] > night["ph"] + 0.1
    assert 25 < day["temperature"] < 26.5
    assert day["nh3"] + day["nh4"] == pytest.approx(0.02, abs=0.003)


def test_one_experiment_every_30_minutes() -> None:
    tank, clock = make(speed=1.0)
    first = tank.payload()["status"]["last_experiment"]
    clock.advance(29 * 60)
    assert tank.payload()["status"]["last_experiment"] == first
    clock.advance(2 * 60)
    assert int(tank.payload()["status"]["last_experiment"]) == int(clock.value)
    # Faster time: an experiment every 30 real seconds at x60.
    fast, fclock = make(speed=60.0)
    fclock.advance(31)
    fast.tick()
    assert len(fast.history) == 2


def test_ammonia_spike_decays_and_alerts() -> None:
    tank, clock = make(speed=60.0)
    tank.pin_clock(14 * 60)
    tank.control({"ammonia": 1.0, "record": True})
    reading = tank.payload()["exps"]["nh3"]
    assert float(reading["curr"]) > 0.02 and reading["status"] == "1"
    assert reading["advises"] and "above" in reading["advises"][0]
    spike = float(reading["curr"])
    clock.advance(24 * 60)  # 24 simulated hours
    tank.tick()
    assert float(tank.payload()["exps"]["nh3"]["curr"]) < spike / 10


def test_trend_and_critical_in() -> None:
    tank, clock = make(speed=60.0)
    tank.pin_clock(14 * 60)
    for step in range(5):
        tank.control({"temperature_offset": 0.25 * step})
        clock.advance(31)
        tank.tick()
    temperature = tank.payload()["exps"]["temperature"]
    assert temperature["trend"] == "1"
    assert int(temperature["critical_in"]) >= 0


def test_slide_life() -> None:
    tank, clock = make()
    status = tank.payload()["status"]
    assert int(status["slide_expires"]) == int(START + 30 * DAY_S)
    tank.control({"slide_days": -1})
    assert tank.slide_expired()
    assert tank.snapshot()["slide_serial"] == "SIMSLIDE0002"
    # Expired slide: pH and NH3 stop moving, temperature still does.
    tank.pin_clock(14 * 60)
    tank.control({"record": True})
    before = values(tank)
    tank.pin_clock(3 * 60)
    tank.control({"record": True, "temperature_offset": 1.0})
    after = values(tank)
    assert after["ph"] == before["ph"] and after["nh3"] == before["nh3"]
    assert after["temperature"] != before["temperature"]
    tank.control({"wrong_slide": True})
    assert tank.payload()["status"]["wrong_slide"] == "1"
    tank.control({"slide_days": 30})
    assert tank.payload()["status"]["wrong_slide"] == "0"


def test_disconnected_ages_and_out_of_water() -> None:
    tank, clock = make()
    tank.control({"disconnected": True})
    last = tank.payload()["status"]["last_experiment"]
    clock.advance(3 * 3600)
    payload = tank.payload()
    assert payload["status"]["disconnected"] == "1"
    assert payload["status"]["last_experiment"] == last
    tank.control({"disconnected": False, "out_of_water": True})
    clock.advance(31 * 60)
    payload = tank.payload()
    assert payload["status"]["out_of_water"] == "1"
    assert int(payload["status"]["last_experiment"]) == int(clock.value)


def test_maintenance_window() -> None:
    tank, clock = make()
    assert tank.payload()["maintenance"] == {"is_active": False, "ends": None}
    tank.control({"maintenance": 60})
    assert tank.payload()["maintenance"] == {
        "is_active": True,
        "ends": int(START + 3600),
    }
    tank.control({"maintenance": None})
    assert tank.payload()["maintenance"]["is_active"] is False


# -- Cloud ---------------------------------------------------------------------


class Headers(dict):
    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:  # type: ignore[override]
        return super().get(key, default)


def basic(user: str, password: str) -> Headers:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return Headers(Authorization=f"Basic {token}")


def test_cloud_auth_and_endpoints() -> None:
    tank, _ = make()
    cloud = SeneyeCloud([tank], username="a@b.c", password="pw")
    ok = basic("a@b.c", "pw")
    assert cloud.handle("GET", "/v2/sud?IncludeState=1", ok, None)[0] == 200
    assert cloud.handle("GET", "/v1/devices", ok, None)[0] == 200
    assert cloud.handle("GET", "/v1/devices", basic("a@b.c", "x"), None)[0] == 401
    query = "/v1/devices?user=a%40b.c&pwd=pw"
    assert cloud.handle("GET", query, Headers(), None)[0] == 200
    assert cloud.handle("GET", "/v2/sud", Headers(), None)[0] == 401
    assert cloud.handle("GET", "/v3/nothing", ok, None)[0] == 404
    # The v2 list can be switched off to exercise the integration's fallback.
    cloud.v2 = False
    assert cloud.handle("GET", "/v2/sud", ok, None)[0] == 404
    # Without configured credentials any login is accepted.
    open_cloud = SeneyeCloud([tank])
    assert open_cloud.handle("GET", "/v1/devices", basic("x", "y"), None)[0] == 200


def test_cloud_sim_controls() -> None:
    a, _ = make()
    b = Tank("2", "Other", TYPE_HOME, seed=2, wall_clock=a.wall_clock)
    cloud = SeneyeCloud([a, b])
    status, tanks = cloud.handle("GET", "/sim/tanks", Headers(), None)
    assert status == 200 and [t["id"] for t in tanks] == ["1", "2"]
    status, snap = cloud.handle("PUT", "/sim/tank/2", Headers(), {"out_of_water": True})
    assert status == 200 and snap["out_of_water"] is True
    assert cloud.handle("PUT", "/sim/tank/9", Headers(), {})[0] == 404
    assert cloud.handle("PUT", "/sim/tank/1", Headers(), {"slide_days": "x"})[0] == 400
    status, clock = cloud.handle("PUT", "/sim/clock", Headers(), {"minute": 600})
    assert status == 200 and clock == {"1": 600, "2": 600}
    assert cloud.handle("PUT", "/sim/clock", Headers(), {})[0] == 400


def test_http_server_round_trip() -> None:
    tank, _ = make()
    cloud = SeneyeCloud([tank], username="u", password="p")
    server = make_server(cloud, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/v2/sud?IncludeState=1", headers=basic("u", "p")
        )
        with urllib.request.urlopen(request, timeout=5) as answer:
            devices = json.loads(answer.read())
        assert devices[0]["id"] == "1" and devices[0]["type"] == TYPE_REEF
        put = urllib.request.Request(
            f"http://127.0.0.1:{port}/sim/tank/1",
            data=json.dumps({"wrong_slide": True}).encode(),
            method="PUT",
        )
        with urllib.request.urlopen(put, timeout=5) as answer:
            assert json.loads(answer.read())["wrong_slide"] is True
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/devices", timeout=5)
        assert err.value.code == 401
    finally:
        server.shutdown()
        server.server_close()


# -- Contract with the integration ---------------------------------------------


def _integration_api() -> Any:
    root = os.environ.get("SENEYE_INTEGRATION")
    if not root:
        pytest.skip("SENEYE_INTEGRATION not set (path of a seneye checkout)")
    path = pathlib.Path(root) / "custom_components" / "seneye" / "api.py"
    spec = importlib.util.spec_from_file_location("seneye_api", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Dataclasses look their module up while being defined.
    sys.modules["seneye_api"] = module
    spec.loader.exec_module(module)
    return module


def test_integration_parses_the_simulator() -> None:
    api = _integration_api()
    reef, clock = make(TYPE_REEF)
    home = Tank("2", "Home", TYPE_HOME, seed=2, wall_clock=clock)
    # The integration compares timestamps with the real clock.
    import time

    clock.value = time.time()
    reef.control({"record": True, "maintenance": 30, "slide_days": 30})
    home.control({"record": True, "slide_days": -1})
    devices = api.parse_devices(SeneyeCloud([reef, home]).devices())
    parsed_reef = next(d for d in devices if d.device_id == "1")
    parsed_home = next(d for d in devices if d.device_id == "2")
    assert parsed_reef.model == "Seneye Reef"
    assert set(parsed_reef.readings) == set(api.READING_KEYS)
    assert all(r.curr is not None for r in parsed_reef.readings.values())
    assert parsed_reef.maintenance_active is True
    assert parsed_reef.maintenance_ends is not None
    assert not parsed_reef.is_stale() and not parsed_reef.slide_problem()
    assert parsed_reef.slide_days_left() in (29, 30)
    assert parsed_home.model == "Seneye Home"
    assert parsed_home.slide_problem()


# -- seneye.me website (light spectrum) ------------------------------------------


def _site(**kw: Any):
    reef, clock = make(TYPE_REEF)
    home = Tank("2", "Home", TYPE_HOME, seed=2, wall_clock=clock)
    cloud = SeneyeCloud([reef, home], username="sim@example.com", password="seneye")
    site = SeneyeWebsite(cloud, clock=clock, **kw)
    cloud.website = site
    return site, cloud, reef, clock


def _location(answer) -> str:
    status, headers, _ = answer
    assert status == 302, answer
    return headers["Location"]


def _forms(body: bytes):
    from html.parser import HTMLParser

    forms = []

    class Parser(HTMLParser):
        def handle_starttag(self, tag, attrs):
            attr = dict(attrs)
            if tag == "form":
                forms.append({"action": attr.get("action"), "inputs": {}})
            elif tag == "input" and forms:
                forms[-1]["inputs"][attr["name"]] = attr.get("value") or ""

    Parser().feed(body.decode())
    return forms


def _login(site: SeneyeWebsite, password: str = "seneye") -> str:
    """Walk the login chain like a browser; the dashboard path, or ''."""
    from urllib.parse import urlencode

    sso = _location(site.handle("GET", "/login", b""))
    form_url = _location(site.handle("GET", sso, b""))
    status, _, body = site.handle("GET", form_url, b"")
    assert status == 200
    form = _forms(body)[0]
    fields = dict(form["inputs"], username="sim@example.com", password=password)
    status, _, body = site.handle("POST", form["action"], urlencode(fields).encode())
    if status == 403:
        assert b"password" in body
        return ""
    saml = _forms(body)[0]
    assert "SAMLResponse" in saml["inputs"]
    return _location(
        site.handle("POST", saml["action"], urlencode(saml["inputs"]).encode())
    )


def test_website_login_and_widgets() -> None:
    site, cloud, reef, clock = _site()
    reef.pin_clock(13 * 60)
    assert _login(site, "wrong") == ""
    shell = _login(site)
    assert shell.startswith("/sim.") and site.logins == 1
    # Identity-provider pages never look like an account path.
    assert not site.serves("/v2/sud") and site.serves(shell) and site.serves("/login")
    status, _, body = site.handle("GET", shell, b"")
    assert status == 200 and b"#p=1'>Sim</a>" in body and b"#p=2'>Home</a>" in body
    status, _, body = site.handle("GET", f"{shell}dashboard/board/init?p=1", b"")
    board = json.loads(body)
    assert board["board"]["device_id"] == "1"
    titles = {w["title"]: w["entity_id"] for w in board["widgets"]}
    assert set(titles) == {"PAR", "LUX", "Kelvin"}
    home = json.loads(site.handle("GET", f"{shell}dashboard/board/init?p=2", b"")[2])
    assert {w["title"] for w in home["widgets"]} == {"LUX", "Kelvin"}
    rest = f"{shell}dashboard/widget/rest?id={titles['PAR']}&a=load&p%5Bperiod%5D=t"
    points = json.loads(site.handle("GET", rest, b"")[2])["d"]
    last = points[-1]
    assert clock() - 1800 < last["x"] <= clock()
    assert last["y"] == 250 and max(last["r"], last["g"], last["b"]) <= 100
    assert last["b"] > last["g"] > last["r"] > 0  # blue-heavy reef light
    kelvin = json.loads(
        site.handle("GET", rest.replace(titles["PAR"], titles["Kelvin"]), b"")[2]
    )["d"][-1]
    assert kelvin["y"] == 15000 and len(kelvin["c"]) == 6
    reef.pin_clock(2 * 60)
    night = json.loads(site.handle("GET", rest, b"")[2])["d"][-1]
    assert (night["y"], night["r"], night["g"], night["b"]) == (0, 0, 0, 0)


def test_website_session_expiry_and_controls() -> None:
    site, cloud, _, clock = _site(session_minutes=10)
    shell = _login(site)
    assert site.handle("GET", shell, b"")[0] == 200
    clock.advance(11 * 60)
    # Expired: back to the login form, as the real site does.
    assert _location(site.handle("GET", shell, b"")) == "/login"
    shell = _login(site)
    assert cloud.handle("PUT", "/sim/website", {}, {"expire_sessions": True})[0] == 200
    assert _location(site.handle("GET", shell, b"")) == "/login"
    status, state = cloud.handle("PUT", "/sim/website", {}, {"available": False})
    assert status == 200 and state["available"] is False and state["logins"] == 2
    assert site.handle("GET", "/login", b"")[0] == 503


def test_website_over_http_without_cookies() -> None:
    import http.client
    from urllib.parse import urlencode

    site, cloud, _, _ = _site()
    server = make_server(cloud, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]

        def call(method: str, path: str, body: Optional[dict] = None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            data = urlencode(body).encode() if body else None
            headers = (
                {"Content-Type": "application/x-www-form-urlencoded"} if data else {}
            )
            conn.request(method, path, body=data, headers=headers)
            answer = conn.getresponse()
            result = (answer.status, answer.getheader("Location"), answer.read())
            conn.close()
            return result

        path = "/login"
        for _ in range(3):
            status, location, body = call("GET", path)
            if status != 302:
                break
            path = location
        form = _forms(body)[0]
        fields = dict(form["inputs"], username="sim@example.com", password="seneye")
        saml = _forms(call("POST", form["action"], fields)[2])[0]
        status, shell, _ = call("POST", saml["action"], saml["inputs"])
        assert status == 302
        status, _, body = call("GET", shell)
        assert status == 200 and b"#p=1" in body
        # The API is still served next to the website.
        status, _, _ = call("GET", "/v1/devices")
        assert status == 401
    finally:
        server.shutdown()
        server.server_close()


def test_kelvin_colour() -> None:
    assert kelvin_colour(6500).startswith("ff")
    assert kelvin_colour(15000)[4:] == "ff"
    assert kelvin_colour(2000) < kelvin_colour(6500)


# -- Integration patch ---------------------------------------------------------------


def _patcher() -> Any:
    path = pathlib.Path(__file__).resolve().parents[1] / "seneye-patch-integration.py"
    spec = importlib.util.spec_from_file_location("seneye_patch", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_patch_and_revert(tmp_path: pathlib.Path) -> None:
    patcher = _patcher()
    api = tmp_path / "api.py"
    web = tmp_path / "web.py"
    api.write_text('X = 1\nAPI_BASE = "https://api.seneye.com"\n')
    web_text = (
        "from urllib.parse import urlparse\n"
        'WEB_BASE = "https://www.seneye.me"\n'
        "def _normalize_allowed_url(url):\n    return None\n"
        "def username_from_url(url):\n    return urlparse(url).hostname\n"
    )
    web.write_text(web_text)
    patcher.main([str(tmp_path), "http://10.0.0.5:8443"])
    patcher.main([str(tmp_path), "http://10.0.0.6:8443"])  # again: from the original
    assert 'API_BASE = "http://10.0.0.6:8443"' in api.read_text()
    namespace: Dict[str, Any] = {}
    exec(web.read_text(), namespace)  # noqa: S102 - our own patched snippet
    assert namespace["_normalize_allowed_url"]("http://10.0.0.6:8443/login") == (
        "http://10.0.0.6:8443/login"
    )
    assert namespace["_normalize_allowed_url"]("http://10.0.0.5:8443/login") is None
    assert (
        namespace["username_from_url"]("http://10.0.0.6:8443/sim/") == "www.seneye.me"
    )
    assert web.read_text().count("patch: begin") == 1
    patcher.main([str(tmp_path), "--revert"])
    assert web.read_text() == web_text and "api.seneye.com" in api.read_text()
    assert not list(tmp_path.glob("*.sim-orig"))


def test_integration_reads_the_simulated_website(tmp_path: pathlib.Path) -> None:
    """The integration's own website client, patched, against the simulator."""
    import asyncio
    import shutil
    import time

    root = os.environ.get("SENEYE_INTEGRATION")
    if not root:
        pytest.skip("SENEYE_INTEGRATION not set (path of a seneye checkout)")
    aiohttp = pytest.importorskip("aiohttp")
    source = pathlib.Path(root) / "custom_components" / "seneye"
    if not (source / "web.py").exists():
        pytest.skip("integration version without the website client")
    copy = tmp_path / "seneye"
    shutil.copytree(source, copy)
    site, cloud, reef, clock = _site(session_minutes=120)
    clock.value = time.time()  # the integration checks point ages
    site.clock = time.time
    reef.pin_clock(13 * 60)
    cloud.tanks["2"].pin_clock(13 * 60)
    server = make_server(cloud, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        _patcher().main([str(copy), f"http://127.0.0.1:{port}"])
        sys.path.insert(0, str(copy))
        try:
            for name in ("api", "seneye_web"):
                sys.modules.pop(name, None)
            spec = importlib.util.spec_from_file_location("seneye_web", copy / "web.py")
            assert spec is not None and spec.loader is not None
            web = importlib.util.module_from_spec(spec)
            sys.modules["seneye_web"] = web
            spec.loader.exec_module(web)
        finally:
            sys.path.remove(str(copy))
        devices = [
            {"device_id": "1", "name": "Sim", "model": "Seneye Reef", "type_code": "3"},
            {
                "device_id": "2",
                "name": "Home",
                "model": "Seneye Home",
                "type_code": "1",
            },
        ]

        async def fetch():
            # Default cookie jar: drops cookies from an IP, as in Home Assistant.
            async with aiohttp.ClientSession() as session:
                client = web.SeneyeWebClient(session, "sim@example.com", "seneye")
                first = await client.async_fetch_spectrum(devices)
                site.expire_sessions()
                second = await client.async_fetch_spectrum(devices)
                bad = web.SeneyeWebClient(session, "sim@example.com", "nope")
                with pytest.raises(web.SeneyeWebAuthError):
                    await bad.async_fetch_spectrum(devices)
                return first, second

        first, second = asyncio.run(fetch())
        assert set(first) == set(second) == {"1", "2"}
        assert first["1"].source == "par" and first["1"].lux_reading is not None
        assert first["1"].kelvin_colour is not None
        assert first["2"].source == "lux" and first["2"].blue is not None
        assert site.logins == 2
    finally:
        server.shutdown()
        server.server_close()
