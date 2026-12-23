#!/usr/bin/env python3
"""Simulate a Seneye cloud account (api.seneye.com) and its monitors.

    ./seneye-devices.py                    # serve config/seneye.json
    ./seneye-devices.py --print-ca         # the CA Home Assistant must trust
    ./seneye-devices.py --dump             # one device list on stdout, no server
    ./seneye-devices.py --no-tls --port 8080 --ip 127.0.0.1   # plain HTTP, for curl

See the "Seneye monitors" section of the README.
"""

from __future__ import annotations

import argparse
import errno
import json
import logging
import pathlib
import shutil
import subprocess
import sys
from typing import Any, Dict, List

from seneye_sim.server import SeneyeCloud, ensure_certificates, make_server
from seneye_sim.tank import Tank
from seneye_sim.website import SeneyeWebsite

ROOT = pathlib.Path(__file__).resolve().parent
DEFAULT_CONFIG = ROOT / "config" / "seneye.json"
TLS_DIR = ROOT / "config" / "tls"

_LOGGER = logging.getLogger("seneye_sim")


def load_config(path: pathlib.Path) -> Dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def make_tanks(config: Dict[str, Any]) -> List[Tank]:
    """The enabled tanks of the configuration."""
    speed = float(config.get("time_speed", 1))
    return [
        Tank(
            device_id=str(entry["id"]),
            description=entry.get("description", f"Seneye {entry['id']}"),
            type_code=str(entry.get("type", "3")),
            profile=dict(entry.get("profile", {})),
            ranges=dict(entry.get("ranges", {})),
            time_speed=float(entry.get("time_speed", speed)),
            seed=entry.get("seed"),
        )
        for entry in config.get("tanks", [])
        if entry.get("enabled", True)
    ]


def add_ip(ip: str, interface: str) -> bool:
    """Add the address to the interface when no interface has it yet.

    Returns False when it could not be added (not root, unknown interface).
    """
    if shutil.which("ip") is None:
        _LOGGER.error("The ip command (iproute2) is needed to add %s", ip)
        return False
    shown = subprocess.run(
        ["ip", "addr", "show"], capture_output=True, text=True, check=False
    ).stdout
    if f"inet {ip}/" in shown:
        return True
    done = subprocess.run(
        ["ip", "addr", "add", f"{ip}/24", "dev", interface],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        _LOGGER.error(
            "Cannot add %s to %s: %s", ip, interface, done.stderr.strip() or "failed"
        )
        return False
    _LOGGER.info("Added %s to %s", ip, interface)
    return True


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--config", type=pathlib.Path, default=DEFAULT_CONFIG)
    parser.add_argument("--ip", help="bind address (default: the config's)")
    parser.add_argument("--port", type=int, help="port (default: the config's)")
    parser.add_argument("--no-tls", action="store_true", help="plain HTTP")
    parser.add_argument(
        "--print-ca", action="store_true", help="print the CA certificate and exit"
    )
    parser.add_argument(
        "--dump", action="store_true", help="print one device list and exit"
    )
    parser.add_argument(
        "--add-ip",
        action="store_true",
        help="add the IP to the interface first (root needed)",
    )
    parser.add_argument(
        "--interface",
        help="interface --add-ip adds the IP to (default: the config's, else eth0)",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    config = load_config(args.config)
    tls = bool(config.get("tls", True)) and not args.no_tls

    if args.print_ca:
        ca, _, _ = ensure_certificates(TLS_DIR)
        sys.stdout.write(ca.read_text(encoding="utf-8"))
        return 0

    tanks = make_tanks(config)
    if not tanks:
        parser.error("no enabled tank to simulate")
    cloud = SeneyeCloud(
        tanks,
        username=config.get("username"),
        password=config.get("password"),
        v2=bool(config.get("v2", True)),
    )
    if config.get("website", True):
        cloud.website = SeneyeWebsite(
            cloud, session_minutes=float(config.get("web_session_minutes", 120))
        )
    if args.dump:
        print(json.dumps(cloud.devices(), indent=2))
        return 0

    ip = args.ip or config.get("ip", "0.0.0.0")
    port = args.port or int(config.get("port", 443 if tls else 80))
    interface = args.interface or config.get("interface", "eth0")
    if args.add_ip and not add_ip(ip, interface):
        return 1
    certs = None
    if tls:
        _, cert, key = ensure_certificates(TLS_DIR)
        certs = (cert, key)
    try:
        server = make_server(cloud, ip, port, certs)
    except OSError as err:
        if err.errno == errno.EADDRNOTAVAIL:
            _LOGGER.error(
                "%s is not an address of this machine. Either add it "
                "(sudo %s --add-ip [--interface wlan0]), or serve on an "
                "address the machine has (--ip <its address>, or 0.0.0.0) "
                "and point api.seneye.com at that one.",
                ip,
                sys.argv[0],
            )
        elif err.errno == errno.EACCES:
            _LOGGER.error(
                "Port %s needs root (sudo), or allow it once with: sudo setcap "
                "'cap_net_bind_service=+ep' $(readlink -f $(which python3))",
                port,
            )
        elif err.errno == errno.EADDRINUSE:
            _LOGGER.error("%s:%s is already in use", ip, port)
        else:
            raise
        return 1
    _LOGGER.info(
        "Seneye cloud on %s://%s:%s, %d tank(s): %s",
        "https" if tls else "http",
        ip,
        port,
        len(tanks),
        ", ".join(f"{t.description} ({t.device_id})" for t in tanks),
    )
    if cloud.website is not None:
        _LOGGER.info(
            "seneye.me website (light spectrum) on the same address: %s://%s:%s/login",
            "https" if tls else "http",
            ip,
            port,
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
