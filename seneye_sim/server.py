"""The Seneye cloud account, served over HTTPS like api.seneye.com.

The seneye integration (krisrice1990-alt/seneye) polls one device list for
the whole account, trying in turn:

1. ``GET /v2/sud?IncludeState=1`` with HTTP basic auth;
2. ``GET /v1/devices`` with HTTP basic auth;
3. ``GET /v1/devices?user=<email>&pwd=<password>``.

All three answer the same list here (``v2_shape`` in the config can make
``/v2/sud`` answer 404, to exercise the fallback). Wrong credentials answer
401 when ``username``/``password`` are set; left out, any are accepted.

The same server also plays the seneye.me website the integration reads
the light spectrum from (see ``website.py``), when one is attached.

Home Assistant reaches the simulator either by name resolution
(``api.seneye.com`` and the website names -> the simulator's address, with
the simulator's own certificate authority trusted; see the README), or with
the integration patched to the simulator's address
(``seneye-patch-integration.py``). ``ensure_certificates`` makes that
authority and a certificate for every Seneye name, signed by it.

Simulator controls (no authentication, as for the other simulated devices):

- ``GET /sim/tanks``: the state of every tank;
- ``PUT /sim/tank/<id>``: change one (see ``Tank.control``);
- ``PUT /sim/clock``: ``{"minute": 0-1439 | null}`` for every tank;
- ``GET``/``PUT /sim/website``: the website's state; ``{"expire_sessions":
  true}`` ends every login, ``{"available": false}`` takes the site down.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import pathlib
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from .tank import Tank
from .website import SeneyeWebsite

_LOGGER = logging.getLogger("seneye_sim")

CLOUD_HOST = "api.seneye.com"
# Names the certificate covers: the API and the website login chain.
CERT_HOSTS = (
    CLOUD_HOST,
    "seneye.me",
    "www.seneye.me",
    "accounts.seneye.com",
    "seneye.com",
    "www.seneye.com",
)


def ensure_certificates(
    tls_dir: pathlib.Path,
) -> Tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    """CA, server certificate and key for the Seneye names, made once.

    A certificate made before a name was added to ``CERT_HOSTS`` is made
    again, with the same authority (Home Assistant keeps trusting it).

    Returns (ca.pem, cert.pem, key.pem). The CA is what Home Assistant must
    trust; it never leaves the simulator's machine otherwise.
    """
    tls_dir.mkdir(parents=True, exist_ok=True)
    ca_key = tls_dir / "seneye-ca.key"
    ca_pem = tls_dir / "seneye-ca.pem"
    key = tls_dir / "seneye.key"
    csr = tls_dir / "seneye.csr"
    cert = tls_dir / "seneye.pem"
    ext = tls_dir / "seneye.ext"
    sans = ",".join(f"DNS:{host}" for host in CERT_HOSTS)
    wanted = (
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        f"subjectAltName={sans}\n"
    )
    current = ext.read_text(encoding="utf-8") if ext.exists() else ""
    if ca_pem.exists() and cert.exists() and key.exists() and current == wanted:
        return ca_pem, cert, key

    def run(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True)

    if not (ca_pem.exists() and ca_key.exists()):
        run(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
            "-subj", "/CN=Seneye simulator CA",
            # Python 3.13 (Home Assistant) verifies strictly: a CA needs these.
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
            "-keyout", str(ca_key), "-out", str(ca_pem),
        )  # fmt: skip
    run(
        "req", "-newkey", "rsa:2048", "-nodes",
        "-subj", f"/CN={CLOUD_HOST}",
        "-keyout", str(key), "-out", str(csr),
    )  # fmt: skip
    ext.write_text(wanted, encoding="utf-8")
    run(
        "x509", "-req", "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
        "-CAcreateserial", "-days", "3650", "-sha256",
        "-extfile", str(ext), "-out", str(cert),
    )  # fmt: skip
    for path in (ca_key, key):
        os.chmod(path, 0o600)
    return ca_pem, cert, key


class SeneyeCloud:
    """The account: its credentials and its tanks."""

    def __init__(
        self,
        tanks: List[Tank],
        username: Optional[str] = None,
        password: Optional[str] = None,
        v2: bool = True,
    ) -> None:
        self.tanks = {tank.device_id: tank for tank in tanks}
        self.username = username
        self.password = password
        self.v2 = v2
        self.lock = Lock()
        self.requests = 0
        # The seneye.me website, when the simulator serves it.
        self.website: Optional[SeneyeWebsite] = None

    def authorized(self, user: Optional[str], password: Optional[str]) -> bool:
        if self.username is None and self.password is None:
            return user is not None
        return user == self.username and password == self.password

    def devices(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [tank.payload() for tank in self.tanks.values()]

    def handle(
        self, method: str, raw_path: str, headers: Any, body: Any
    ) -> Tuple[int, Any]:
        """(status, JSON answer) of one request."""
        parts = urlsplit(raw_path)
        path = parts.path.rstrip("/") or "/"
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}

        if path.startswith("/sim/"):
            return self._sim(method, path, body)

        if method != "GET":
            return 405, {"error": "method not allowed"}
        if path not in ("/v1/devices", "/v2/sud"):
            return 404, {"error": "not found"}
        if path == "/v2/sud" and not self.v2:
            return 404, {"error": "not found"}

        user, password = _basic_auth(headers.get("Authorization"))
        if user is None and path == "/v1/devices":
            user, password = query.get("user"), query.get("pwd")
        if not self.authorized(user, password):
            return 401, {"error": "invalid credentials"}
        self.requests += 1
        return 200, self.devices()

    def _sim(self, method: str, path: str, body: Any) -> Tuple[int, Any]:
        if path == "/sim/website":
            if self.website is None:
                return 404, {"error": "the website is not simulated"}
            if method == "PUT":
                try:
                    return 200, self.website.control(body)
                except ValueError as err:
                    return 400, {"error": str(err)}
            if method != "GET":
                return 405, {"error": "method not allowed"}
            return 200, self.website.status()
        with self.lock:
            if path == "/sim/tanks" and method == "GET":
                return 200, [tank.snapshot() for tank in self.tanks.values()]
            if path == "/sim/clock" and method in ("GET", "PUT"):
                if method == "PUT":
                    if not isinstance(body, dict) or "minute" not in body:
                        return 400, {"error": 'expected {"minute": 0-1439 | null}'}
                    for tank in self.tanks.values():
                        tank.pin_clock(body["minute"])
                return 200, {
                    tank.device_id: tank.snapshot()["time_of_day"]
                    for tank in self.tanks.values()
                }
            if path.startswith("/sim/tank/"):
                tank = self.tanks.get(path[len("/sim/tank/") :])
                if tank is None:
                    return 404, {"error": "no such tank"}
                if method == "PUT":
                    if not isinstance(body, dict):
                        return 400, {"error": "expected a JSON object"}
                    try:
                        tank.control(body)
                    except (TypeError, ValueError) as err:
                        return 400, {"error": str(err)}
                elif method != "GET":
                    return 405, {"error": "method not allowed"}
                return 200, tank.snapshot()
        return 404, {"error": "not found"}


def _basic_auth(header: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    if not header or not header.lower().startswith("basic "):
        return None, None
    try:
        decoded = base64.b64decode(header[6:].strip()).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None, None
    user, _, password = decoded.partition(":")
    return user, password


def _web_path(path: str) -> str:
    """A website path with its session token hidden, for the log."""
    head, sep, rest = path.lstrip("/").partition("/")
    if "." in head:
        head = head.split(".", 1)[0] + ".*"
    return "/" + head + sep + rest


def make_handler(cloud: SeneyeCloud) -> type:
    class Handler(BaseHTTPRequestHandler):
        server_version = "SeneyeSim/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            _LOGGER.debug("%s %s", self.address_string(), format % args)

        def _answer(self, method: str) -> None:
            body: Any = None
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            website = cloud.website
            if website is not None and website.serves(self.path):
                status, headers, data = website.handle(method, self.path, raw)
                # Only the path: the session token rides in it, not logged.
                _LOGGER.info(
                    "web %s %s -> %s",
                    method,
                    _web_path(urlsplit(self.path).path),
                    status,
                )
                self._send_raw(status, headers, data)
                return
            if raw:
                try:
                    body = json.loads(raw)
                except ValueError:
                    self._send(400, {"error": "invalid JSON"})
                    return
            status, answer = cloud.handle(method, self.path, self.headers, body)
            # Never log the query string: it may carry the password.
            _LOGGER.info("%s %s -> %s", method, urlsplit(self.path).path, status)
            self._send(status, answer)

        def _send(self, status: int, answer: Any) -> None:
            data = json.dumps(answer).encode("utf-8")
            self._send_raw(status, {"Content-Type": "application/json"}, data)

        def _send_raw(self, status: int, headers: Dict[str, str], data: bytes) -> None:
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            self._answer("GET")

        def do_PUT(self) -> None:
            self._answer("PUT")

        def do_POST(self) -> None:
            self._answer("POST")

    return Handler


def make_server(
    cloud: SeneyeCloud,
    host: str,
    port: int,
    tls: Optional[Tuple[pathlib.Path, pathlib.Path]] = None,
) -> ThreadingHTTPServer:
    """The HTTP(S) server of the account; ``tls`` is (cert, key)."""
    server = ThreadingHTTPServer((host, port), make_handler(cloud))
    if tls is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(tls[0]), str(tls[1]))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
