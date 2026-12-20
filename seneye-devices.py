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
import json
import logging
import pathlib
import subprocess
import sys
from typing import Any, Dict, List

from seneye_sim.server import SeneyeCloud, ensure_certificates, make_server
from seneye_sim.tank import Tank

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


def add_ip(ip: str) -> None:
    """Add the address to eth0 when it is not there yet (as reefbeat-devices.py)."""
    shown = subprocess.run(
        ["ip", "addr", "show"], capture_output=True, text=True, check=False
    ).stdout
    if f"inet {ip}/" in shown:
        return
    subprocess.run(["ip", "addr", "add", f"{ip}/24", "dev", "eth0"], check=False)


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
    parser.add_argument("--add-ip", action="store_true", help="add the IP to eth0")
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
    if args.dump:
        print(json.dumps(cloud.devices(), indent=2))
        return 0

    ip = args.ip or config.get("ip", "0.0.0.0")
    port = args.port or int(config.get("port", 443 if tls else 80))
    if args.add_ip:
        add_ip(ip)
    certs = None
    if tls:
        _, cert, key = ensure_certificates(TLS_DIR)
        certs = (cert, key)
    server = make_server(cloud, ip, port, certs)
    _LOGGER.info(
        "Seneye cloud on %s://%s:%s, %d tank(s): %s",
        "https" if tls else "http",
        ip,
        port,
        len(tanks),
        ", ".join(f"{t.description} ({t.device_id})" for t in tanks),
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
