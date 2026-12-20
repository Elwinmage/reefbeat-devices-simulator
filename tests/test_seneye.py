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
