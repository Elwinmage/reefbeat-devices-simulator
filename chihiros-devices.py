#!/usr/bin/env python3
"""Simulate Chihiros dosing pumps over Bluetooth LE (Linux / BlueZ).

    ./chihiros-devices.py                 # every enabled pump of config/chihiros.json
    ./chihiros-devices.py --only DYDOSE   # the pumps whose name starts with DYDOSE
    ./chihiros-devices.py --console DYNDOS2SIM
                                          # no Bluetooth: type hex frames, read replies

See the "Chihiros dosing pumps" section of the README.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import pathlib
import sys
from typing import Any, Dict, List

from chihiros_sim.pump import Pump

ROOT = pathlib.Path(__file__).resolve().parent
DEFAULT_CONFIG = ROOT / "config" / "chihiros.json"

_LOGGER = logging.getLogger("chihiros_sim")


def load_config(path: pathlib.Path) -> List[Dict[str, Any]]:
    """The pump entries of the configuration file."""
    with path.open(encoding="utf-8") as handle:
        config = json.load(handle)
    return list(config.get("devices", []))


def make_pump(entry: Dict[str, Any]) -> Pump:
    """A pump from its configuration entry."""
    return Pump(
        name=entry["name"],
        model=entry.get("model", entry["name"]),
        heads=int(entry.get("heads", 4)),
        time_speed=float(entry.get("time_speed", 1.0)),
    )


def _state_file(state_dir: pathlib.Path, pump: Pump) -> pathlib.Path:
    return state_dir / f"{pump.name}.json"


def restore(pump: Pump, state_dir: pathlib.Path | None) -> None:
    """Lifetime counters and calibration from the last run."""
    if state_dir is None:
        return
    path = _state_file(state_dir, pump)
    if path.exists():
        pump.restore(json.loads(path.read_text(encoding="utf-8")))


def save(pump: Pump, state_dir: pathlib.Path | None) -> None:
    if state_dir is None:
        return
    state_dir.mkdir(parents=True, exist_ok=True)
    _state_file(state_dir, pump).write_text(
        json.dumps(pump.snapshot(), indent=2), encoding="utf-8"
    )


def console(pump: Pump) -> None:
    """Hex frames in, replies and the pump state out (no Bluetooth)."""
    print(
        f"{pump.name}: {pump.model}, {pump.heads} heads. Hex frames, 'state' or 'quit'."
    )
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        if line in ("quit", "exit"):
            break
        if line == "state":
            pump.tick()
            print(json.dumps(pump.snapshot(), indent=2))
            continue
        try:
            data = bytes.fromhex(line)
        except ValueError:
            print("not hex")
            continue
        for reply in pump.handle(data):
            print("->", reply.hex(" "))


async def serve(
    pumps: List[Pump], entries: List[Dict[str, Any]], state_dir: pathlib.Path | None
) -> None:
    from chihiros_sim.ble import PumpPeripheral

    peripherals = [
        PumpPeripheral(pump, entry.get("adapter"))
        for pump, entry in zip(pumps, entries)
    ]
    for peripheral in peripherals:
        await peripheral.start()
    tasks = [
        asyncio.ensure_future(peripheral.run_scheduler()) for peripheral in peripherals
    ]
    try:
        while True:
            await asyncio.sleep(60)
            for pump in pumps:
                save(pump, state_dir)
    finally:
        for task in tasks:
            task.cancel()
        for peripheral in peripherals:
            await peripheral.stop()
        for pump in pumps:
            save(pump, state_dir)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--config", type=pathlib.Path, default=DEFAULT_CONFIG)
    parser.add_argument(
        "--only", help="simulate only the pumps whose name starts with this"
    )
    parser.add_argument(
        "--console",
        metavar="NAME",
        help="drive one pump from the keyboard, without Bluetooth",
    )
    parser.add_argument(
        "--state-dir",
        type=pathlib.Path,
        help="keep counters and calibration between runs",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="log every frame")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    entries = load_config(args.config)
    if args.console:
        entry = next((e for e in entries if e["name"] == args.console), None)
        if entry is None:
            parser.error(f"no pump named {args.console} in {args.config}")
        pump = make_pump(entry)
        restore(pump, args.state_dir)
        console(pump)
        save(pump, args.state_dir)
        return 0

    entries = [e for e in entries if e.get("enabled", True)]
    if args.only:
        entries = [e for e in entries if e["name"].startswith(args.only)]
    if not entries:
        parser.error("no enabled pump to simulate")
    pumps = [make_pump(entry) for entry in entries]
    for pump in pumps:
        restore(pump, args.state_dir)
    try:
        asyncio.run(serve(pumps, entries, args.state_dir))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
