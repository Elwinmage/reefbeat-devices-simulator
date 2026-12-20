"""Simulated Chihiros dosing pump, frame by frame (no Bluetooth).

Expected bytes are literal: they come from docs/protocol.md and the captures
of TheMicDiet/chihiros-led-control, not from the encoder under test.
"""

from __future__ import annotations

import asyncio
import datetime
import importlib.util
import json
import pathlib
from typing import List

import pytest

from chihiros_sim import protocol as p
from chihiros_sim.pump import Pump

ROOT = pathlib.Path(__file__).resolve().parent.parent


class FakeTime:
    """Monotonic clock the tests move by hand."""

    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value


START = datetime.datetime(2026, 12, 21, 7, 0, 0)  # a Monday


def make(model: str = "DYDOSE", heads: int = 4, speed: float = 1.0):
    clock = FakeTime()
    pump = Pump("SIM", model, heads, speed, monotonic=clock, wall_clock=lambda: START)
    return pump, clock


def frame(hexa: str) -> bytes:
    return bytes.fromhex(hexa)


def cmd(header: int, mode: int, params: List[int]) -> bytes:
    return p.build_command(header, mode, params)


def advance(clock: FakeTime, minutes: float) -> None:
    clock.value += minutes * 60


# --------------------------------------------------------------- protocol


def test_build_command_matches_vendor_encoding() -> None:
    # Info query sent by every connection prelude (msg id 0x0001)
    assert p.build_command(0x5A, 0x04, [1]) == frame("5a 01 06 00 01 04 01 03")


def test_parse_command_rejects_short_or_foreign_frames() -> None:
    assert p.parse_command(b"\xa5\x01") is None
    assert p.parse_command(frame("5b 01 06 00 01 04 01 03")) is None
    parsed = p.parse_command(frame("a5 01 06 00 07 04 04 00"))
    assert parsed is not None
    assert (parsed.header, parsed.mode, parsed.params, parsed.msg_id) == (
        0xA5,
        4,
        b"\x04",
        7,
    )


def test_split_frames_back_to_back() -> None:
    both = frame("a5 01 06 00 01 04 04 00") + frame("a5 01 06 00 02 04 05 00")
    assert p.split_frames(both) == [both[:8], both[8:]]
    # A truncated tail is kept as is
    assert p.split_frames(both[:11]) == [both[:8], both[8:11]]


def test_legacy_daily_frame_layout_and_checksum() -> None:
    reply = p.counters_frame(p.UPLINK_TODAY, [0.5, 205.2, 33.9, 19.5], legacy=True)
    # Official app capture of a DYDOSE daily reply (chihiros-led-control
    # tests/dosing_frames.py): 15 bytes, XOR of offsets 1-10 last
    assert reply == frame("5b 01 0a 00 01 22 00 05 08 04 01 53 00 c3 20")


def test_generic_counters_one_word_per_channel() -> None:
    reply = p.counters_frame(p.UPLINK_TOTALS, [105.5, 0.0], legacy=False)
    assert reply[:10] == frame("5b 01 09 00 01 1e 04 1f 00 00")
    assert reply[-1] == p.checksum(reply[:-1])


def test_info_snapshot_modes() -> None:
    info = p.info_frame(["single", "inactive", "timer", "free"])
    assert len(info) == 50 and info[2] == 0x30 and info[5] == 0xFE
    assert [info[9], info[18], info[27], info[36]] == [0, 4, 2, 3]


def test_volume_helpers() -> None:
    assert p.volume_ml(4, 31) == 105.5
    assert p.volume_ml(0xFF, 0xFF) is None
    assert p.calibration_ml(2, 50) == 2.5
    assert p.calibration_ml(0xFF, 0xFF) is None


# ------------------------------------------------------------------- pump


def test_unknown_model_and_head_count() -> None:
    with pytest.raises(ValueError):
        make("DYLED")
    with pytest.raises(ValueError):
        make("DYDOSE", heads=5)
    pump, _ = make("DYNDOS", heads=8)
    assert len(pump.channels) == 8
    pump, _ = make("DYDOSE", heads=2)
    assert len(pump.channels) == 4  # the legacy firmware has four


def test_legacy_manual_dose_counts_today_and_lifetime() -> None:
    pump, _ = make()
    # docs/protocol.md: legacy extra manual dose of 2.0 mL on channel 0
    assert pump.handle(frame("A5 01 0A 00 06 1B 00 00 02 00 14 00")) == []
    today = pump.handle(cmd(0xA5, 4, [5]))[0]
    total = pump.handle(cmd(0xA5, 4, [4]))[0]
    assert today[6:8] == b"\x00\x14" and total[6:8] == b"\x00\x14"


def test_legacy_check_dose_counts_lifetime_only() -> None:
    pump, _ = make()
    pump.handle(cmd(0xA5, 0x1B, [1, 0, 0, 0, 40]))
    assert pump.channels[1].total_ml == 4.0
    assert pump.channels[1].today_ml == 0.0


def test_generic_manual_dose_counts_today() -> None:
    pump, _ = make("DYNDOS", heads=2)
    pump.handle(cmd(0xA5, 0x1B, [1, 0, 0, 0, 25]))
    assert pump.channels[1].today_ml == 2.5
    reply = pump.handle(cmd(0xA5, 4, [5]))[0]
    assert reply == p.counters_frame(p.UPLINK_TODAY, [0.0, 2.5], legacy=False)


def test_info_query_legacy_only() -> None:
    legacy, _ = make()
    assert len(legacy.handle(cmd(0x5A, 4, [1]))[0]) == 50
    generic, _ = make("DYNDOS", heads=4)
    assert generic.handle(cmd(0x5A, 4, [1])) == []


def test_unknown_frames_are_ignored() -> None:
    pump, _ = make()
    assert pump.handle(cmd(0xA5, 0x63, [1])) == []
    assert pump.handle(b"\x00\x01\x02") == []
    assert pump.handle(cmd(0xA5, 4, [9])) == []
    # Channel out of range
    assert pump.handle(cmd(0xA5, 0x1B, [6, 0, 2, 0, 10])) == []


def test_clock_sync_sets_the_pump_clock() -> None:
    pump, _ = make()
    # 2026-12-23 (Wednesday) 21:30:05
    pump.handle(cmd(0x5A, 9, [26, 12, 3, 21, 30, 5]))
    assert pump.now() == datetime.datetime(2026, 12, 23, 21, 30, 5)
    # Bad date: ignored
    pump.handle(cmd(0x5A, 9, [26, 13, 3, 21, 30, 5]))
    assert pump.now().month == 12
    assert pump.handle(cmd(0x5A, 9, [26])) == []


def test_single_schedule_runs_at_its_time() -> None:
    pump, clock = make()
    pump.handle(cmd(0xA5, 0x1B, [0, 0x7F, 1, 0, 0, 30]))  # daily 3.0 mL, every day
    pump.handle(cmd(0xA5, 0x15, [0, 0, 7, 10, 0, 30]))  # single at 07:10
    pump.handle(cmd(0xA5, 0x20, [0, 0, 1]))  # active
    advance(clock, 9)
    assert pump.tick() == []
    advance(clock, 1)
    assert pump.tick() == [(0, 3.0)]
    assert pump.handle(cmd(0x5A, 4, [1]))[0][9] == 0  # reported: single


def test_auto_schedule_doses_every_hour() -> None:
    pump, clock = make()
    pump.handle(cmd(0xA5, 0x1B, [0, 0x7F, 1, 0, 0, 240]))  # 24 mL a day
    pump.handle(cmd(0xA5, 0x15, [0, 1, 0, 5, 0, 240]))
    pump.handle(cmd(0xA5, 0x20, [0, 0, 1]))
    advance(clock, 3 * 60)
    assert pump.tick() == [(0, 1.0), (0, 1.0), (0, 1.0)]


def test_timer_schedule_batches_and_weekdays() -> None:
    pump, clock = make()
    # Timer: 07:30 2 mL, 08:00 1 mL; Monday only (bit 6)
    pump.handle(cmd(0xA5, 0x1B, [2, 0x40, 1, 0, 0xFF, 0xFF]))
    pump.handle(cmd(0xA5, 0x15, [2, 3, 7, 30, 0, 20]))
    pump.handle(cmd(0xA5, 0x15, [2, 3, 8, 0, 0, 10]))  # second batch frame
    pump.handle(cmd(0xA5, 0x20, [2, 0, 1]))
    advance(clock, 60)
    assert pump.tick() == [(2, 2.0), (2, 1.0)]
    # Tuesday: nothing, and today's counter starts over at midnight
    advance(clock, 24 * 60)
    assert pump.tick() == []
    assert pump.channels[2].today_ml == 0.0
    assert pump.channels[2].total_ml == 3.0


def test_free_schedule_splits_the_daily_volume() -> None:
    pump, clock = make()
    pump.handle(cmd(0xA5, 0x1B, [1, 0x7F, 1, 0, 0, 40]))  # 4 mL a day
    pump.handle(cmd(0xA5, 0x17, [1, 7, 10, 7, 40, 4]))  # 4 doses 07:10-07:40
    pump.handle(cmd(0xA5, 0x20, [1, 1, 1]))
    advance(clock, 60)
    assert pump.tick() == [(1, 1.0)] * 4
    assert pump.handle(cmd(0x5A, 4, [1]))[0][18] == 3  # reported: free


def test_inactive_channel_does_not_dose_and_reset() -> None:
    pump, clock = make()
    pump.handle(cmd(0xA5, 0x15, [3, 0, 7, 5, 0, 10]))
    advance(clock, 10)
    assert pump.tick() == []
    pump.handle(cmd(0xA5, 0x20, [3, 0, 1]))
    pump.handle(cmd(0xA5, 0x05, [3 + 25, 255, 255]))
    assert pump.channels[3].mode is None and not pump.channels[3].active
    pump.channels[3].total_ml = 9.0
    pump.handle(cmd(0xA5, 0x05, [3 + 21, 255, 255]))
    assert pump.channels[3].total_ml == 0.0


def test_calibration_sets_the_flow() -> None:
    pump, _ = make()
    pump.handle(cmd(0xA5, 0x16, [0, 5, 255, 255]))  # 5 s test run
    pump.handle(cmd(0xA5, 0x16, [0, 255, 4, 50]))  # measured 4.5 mL
    assert pump.channels[0].flow_ml_s == pytest.approx(0.9)
    assert pump.channels[0].last_calibration == START


def test_temporary_run_delay_and_color_are_logged() -> None:
    pump, _ = make()
    pump.handle(cmd(0xA5, 0x14, [0, 30, 1, 0, 255, 255, 255, 255, 255, 255]))
    pump.handle(cmd(0xA5, 0x1F, [1]))
    pump.handle(cmd(0xA5, 0x3B, [0, 7]))
    assert pump.dose_delay and pump.channels[0].color == 7
    assert any("temporary run for 30 s" in line for line in pump.log)


def test_time_speed_runs_a_day_fast() -> None:
    pump, clock = make(speed=60.0)
    pump.handle(cmd(0xA5, 0x1B, [0, 0x7F, 1, 0, 0, 240]))
    pump.handle(cmd(0xA5, 0x15, [0, 1, 0, 0, 0, 240]))
    pump.handle(cmd(0xA5, 0x20, [0, 0, 1]))
    clock.value += 24 * 60  # 24 real minutes = 24 pump hours
    pump.tick()
    assert pump.channels[0].total_ml == pytest.approx(24.0)


def test_snapshot_and_restore() -> None:
    pump, _ = make("DYNDOS", heads=2)
    pump.handle(cmd(0xA5, 0x1B, [0, 0, 0, 0, 50]))
    state = json.loads(json.dumps(pump.snapshot()))
    other, _ = make("DYNDOS", heads=2)
    other.restore(state)
    assert other.channels[0].total_ml == 5.0


def test_console_entry_point(monkeypatch, capsys, tmp_path) -> None:
    spec = importlib.util.spec_from_file_location(
        "chihiros_devices", ROOT / "chihiros-devices.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    import io

    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(
            "a5 01 0a 00 06 1b 00 00 02 00 14 00\nzz\n\nstate\na5 01 06 00 01 04 05 00\nquit\n"
        ),
    )
    assert module.main(["--console", "DYDOSE4SIM01", "--state-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "-> 5b 01 0a 00 01 22 00 14" in out
    assert (tmp_path / "DYDOSE4SIM01.json").exists()


@pytest.mark.parametrize(
    ("name", "with_service"), [("DYDOSE4SIM01", False), ("DYDOSE41", True)]
)
def test_advertisement_fits_legacy_data(name, with_service):
    """A long name is advertised alone: name + 128-bit service exceed 31 bytes."""
    pytest.importorskip("bless")
    from unittest.mock import AsyncMock, MagicMock

    from chihiros_sim import ble
    from chihiros_sim import protocol as p

    async def scenario():
        adapter = MagicMock()
        adapter.get_interface.return_value.call_register_advertisement = AsyncMock()
        app = MagicMock(app_name=name, advertisements=[], base_path="/org/bluez/sim")
        app.set_name = AsyncMock()
        server = MagicMock(app=app)
        server.setup_task = asyncio.ensure_future(asyncio.sleep(0))

        async def original_start(**_kwargs):
            await server.app.start_advertising(adapter)
            return True

        server.start = original_start
        ble._advertise_name_only(server)
        assert await server.start()
        return app.advertisements[0]

    advertisement = asyncio.run(scenario())
    assert advertisement._local_name == name
    assert (p.UART_SERVICE_UUID in advertisement._service_uuids) is with_service
    assert advertisement.Discoverable is True


def test_advertisement_falls_back_without_discoverable():
    """A BlueZ refusing the Discoverable property gets the plain advertisement."""
    pytest.importorskip("bless")
    from unittest.mock import AsyncMock, MagicMock

    from chihiros_sim import ble

    async def scenario():
        adapter = MagicMock()
        register = AsyncMock(side_effect=[RuntimeError("refused"), None])
        adapter.get_interface.return_value.call_register_advertisement = register
        app = MagicMock(app_name="DYDOSE4SIM01", advertisements=[], base_path="/s")
        app.set_name = AsyncMock()
        server = MagicMock(app=app)
        server.setup_task = asyncio.ensure_future(asyncio.sleep(0))

        async def original_start(**_kwargs):
            await server.app.start_advertising(adapter)
            return True

        server.start = original_start
        ble._advertise_name_only(server)
        await server.start()
        assert register.await_count == 2
        app.bus.unexport.assert_called_once()
        return app.advertisements

    advertisements = asyncio.run(scenario())
    assert len(advertisements) == 1
    assert not hasattr(advertisements[0], "Discoverable")


def test_write_errors_do_not_fail_the_gatt_write(caplog):
    """A frame the simulator cannot handle is logged, never raised to BlueZ."""
    from unittest.mock import MagicMock

    from chihiros_sim import ble

    pump = MagicMock()
    pump.name = "DYDOSE4SIM01"
    pump.handle.side_effect = ValueError("bad frame")
    peripheral = ble.PumpPeripheral(pump)
    characteristic = MagicMock()
    characteristic.uuid = p.UART_RX_CHAR_UUID
    peripheral._on_write(characteristic, bytearray(b"\x01\x02"))
    assert "not handled" in caplog.text
    # A notification that cannot go out
    pump.handle.side_effect = None
    pump.handle.return_value = [b"\x05"]
    server = MagicMock()
    server.update_value.side_effect = RuntimeError("gone")
    peripheral._server = server
    peripheral._on_write(characteristic, bytearray(b"\x01"))
    assert "not sent" in caplog.text
    # Another characteristic is ignored
    other = MagicMock()
    other.uuid = p.UART_TX_CHAR_UUID
    peripheral._on_write(other, bytearray(b"\x01"))


def test_pairing_agent_is_registered():
    """The adapter becomes pairable and a Just Works agent answers pairing."""
    pytest.importorskip("bless")
    from unittest.mock import AsyncMock, MagicMock

    from chihiros_sim import ble

    adapter = MagicMock()
    adapter.get_interface.return_value.set_pairable = AsyncMock()
    bus = MagicMock()
    bus.introspect = AsyncMock()
    manager = bus.get_proxy_object.return_value.get_interface.return_value
    manager.call_register_agent = AsyncMock()
    manager.call_request_default_agent = AsyncMock()
    asyncio.run(ble._accept_pairing(bus, adapter))
    adapter.get_interface.return_value.set_pairable.assert_awaited_once_with(True)
    manager.call_register_agent.assert_awaited_once_with(
        ble.AGENT_PATH, "NoInputNoOutput"
    )
    manager.call_request_default_agent.assert_awaited_once_with(ble.AGENT_PATH)
    agent = bus.export.call_args.args[1]

    def call(name, *args):
        # dbus_next keeps the real handler behind its decorator
        return getattr(type(agent), name).__dict__["__DBUS_METHOD"].fn(agent, *args)

    # Every request is accepted without a PIN
    assert call("RequestPinCode", "/d") == "0000"
    assert call("RequestPasskey", "/d") == 0
    assert call("RequestConfirmation", "/d", 1) is None
    assert call("RequestAuthorization", "/d") is None
    assert call("AuthorizeService", "/d", "u") is None
    assert call("DisplayPinCode", "/d", "1") is None
    assert call("DisplayPasskey", "/d", 1, 0) is None
    assert call("Release") is None
    assert call("Cancel") is None


def test_pairing_agent_failure_is_only_logged(caplog):
    """Without rights to register an agent the simulator still advertises."""
    pytest.importorskip("bless")
    from unittest.mock import AsyncMock, MagicMock

    from chihiros_sim import ble

    adapter = MagicMock()
    adapter.get_interface.return_value.set_pairable = AsyncMock(
        side_effect=RuntimeError("not allowed")
    )
    asyncio.run(ble._accept_pairing(MagicMock(), adapter))
    assert "Pairing agent not registered" in caplog.text
