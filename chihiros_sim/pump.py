"""State and behaviour of a simulated Chihiros dosing pump.

The pump keeps, per channel, what the integration reads back (lifetime and
today's counters, the DYDOSE schedule mode) and what it programs (daily
settings, schedule points, activation, calibration). A scheduler runs the
programs on the pump's own clock, which the app sets on every connection
(``0x5A / 0x09``) and which can run faster than real time (``time_speed``)
to watch a day of dosing in a few minutes.

Nothing here talks Bluetooth: ``handle()`` takes the bytes written to the RX
characteristic and returns the notifications to send on TX. See ble.py for
the GATT server and the tests for the behaviour frame by frame.
"""

from __future__ import annotations

import datetime
import logging
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from . import protocol as p

_LOGGER = logging.getLogger("chihiros_sim")

# Profiles the integration knows, by BLE name prefix.
# legacy: DYDOSE/DYDOSED firmware (4 physical channels, captured reply layouts)
# generic: DYTDOS/DYNDOS profile (2, 4 or 8 channels)
MODELS: Dict[str, Dict[str, object]] = {
    "DYDOSE": {"legacy": True, "max_heads": 4},
    "DYDOSED": {"legacy": True, "max_heads": 4},
    "DYTDOS": {"legacy": False, "max_heads": 8},
    "DYNDOS": {"legacy": False, "max_heads": 8},
}

# Flow of an uncalibrated head (mL per second); the calibration replaces it.
DEFAULT_FLOW_ML_S = 1.0
# Fixed length of the calibration test run the app asks for (seconds).
CALIBRATION_RUN_S = 5
# The scheduler never replays more than this when the clock jumps.
MAX_CATCH_UP = datetime.timedelta(days=2)
EVERY_DAY = 0x7F


@dataclass
class Channel:
    """One head of the pump."""

    total_ml: float = 0.0
    today_ml: float = 0.0
    # Programming, as last written by the app
    mode: Optional[str] = None  # single / auto / free / timer
    points: List[Tuple[int, int, Optional[float]]] = field(default_factory=list)
    windows: List[Tuple[int, int, int, int, int]] = field(default_factory=list)
    daily_ml: Optional[float] = None
    weekdays: int = EVERY_DAY
    active: bool = False
    compensate: bool = False
    color: Optional[int] = None
    # Calibration
    flow_ml_s: float = DEFAULT_FLOW_ML_S
    last_test_run_s: Optional[int] = None
    last_calibration: Optional[datetime.datetime] = None

    def reported_mode(self) -> str:
        """Mode as the DYDOSE info snapshot reports it."""
        if not self.active or self.mode is None:
            return "inactive"
        return self.mode

    def reset_program(self) -> None:
        self.mode = None
        self.points = []
        self.windows = []
        self.daily_ml = None
        self.weekdays = EVERY_DAY
        self.active = False

    def doses_at(self, minute_of_day: int) -> float:
        """Volume the program doses at that minute of a dosing day (mL)."""
        if self.mode in ("single", "timer"):
            return sum(
                (vol if vol is not None else (self.daily_ml or 0.0))
                for hour, minute, vol in self.points
                if hour * 60 + minute == minute_of_day
            )
        if self.mode == "auto":
            if not self.points:
                return 0.0
            _hour, minute, vol = self.points[0]
            daily = self.daily_ml if self.daily_ml is not None else (vol or 0.0)
            return daily / 24.0 if minute_of_day % 60 == minute else 0.0
        if self.mode == "free":
            slots = [m for window in self.windows for m in _window_minutes(window)]
            if not slots or minute_of_day not in slots:
                return 0.0
            return (self.daily_ml or 0.0) / len(slots) * slots.count(minute_of_day)
        return 0.0


def _window_minutes(window: Tuple[int, int, int, int, int]) -> List[int]:
    """Minutes of the doses of a free-mode window (end not wrapped)."""
    start_h, start_m, end_h, end_m, number = window
    start = start_h * 60 + start_m
    end = end_h * 60 + end_m
    if number <= 0 or end <= start:
        return []
    if number == 1:
        return [start]
    step = (end - start) // (number - 1)
    return [(start + i * step) % (24 * 60) for i in range(number)]


class Pump:
    """A simulated dosing pump."""

    def __init__(
        self,
        name: str,
        model: str,
        heads: int,
        time_speed: float = 1.0,
        monotonic: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime.datetime] = datetime.datetime.now,
    ) -> None:
        prefix = next(
            (m for m in sorted(MODELS, key=len, reverse=True) if model.startswith(m)),
            None,
        )
        if prefix is None:
            raise ValueError(f"unknown model {model!r} (one of {', '.join(MODELS)})")
        max_heads = int(MODELS[prefix]["max_heads"])  # type: ignore[arg-type]
        if not 1 <= heads <= max_heads:
            raise ValueError(f"{prefix} has 1 to {max_heads} heads")
        self.name = name
        self.model = prefix
        self.legacy = bool(MODELS[prefix]["legacy"])
        # The legacy firmware always has four channels, whatever is plumbed
        self.channels = [Channel() for _ in range(4 if self.legacy else heads)]
        self.heads = heads
        self.time_speed = time_speed
        self.dose_delay = False
        self._monotonic = monotonic
        # Device clock: wall time at the reference, advanced at time_speed
        self._clock_ref = wall_clock().replace(microsecond=0)
        self._mono_ref = monotonic()
        self._last_tick = self._clock_ref
        self.log: List[str] = []

    # ------------------------------------------------------------------ clock

    def now(self) -> datetime.datetime:
        """The pump's clock."""
        elapsed = (self._monotonic() - self._mono_ref) * self.time_speed
        return self._clock_ref + datetime.timedelta(seconds=elapsed)

    def set_clock(self, when: datetime.datetime) -> None:
        """Clock sync from the app: run what was due, then jump."""
        self.tick()
        self._clock_ref = when
        self._mono_ref = self._monotonic()
        if when.date() != self._last_tick.date():
            self._new_day()
        self._last_tick = when

    def _new_day(self) -> None:
        for channel in self.channels:
            channel.today_ml = 0.0

    # -------------------------------------------------------------- scheduler

    def tick(self) -> List[Tuple[int, float]]:
        """Run the programs up to now; the doses made as (channel, mL)."""
        now = self.now().replace(second=0, microsecond=0)
        start = self._last_tick.replace(second=0, microsecond=0)
        if now - start > MAX_CATCH_UP:
            start = now - MAX_CATCH_UP
        made: List[Tuple[int, float]] = []
        minute = start + datetime.timedelta(minutes=1)
        while minute <= now:
            if minute.hour == 0 and minute.minute == 0:
                self._new_day()
            made += self._run_minute(minute)
            minute += datetime.timedelta(minutes=1)
        if now > self._last_tick:
            self._last_tick = now
        return made

    def _run_minute(self, when: datetime.datetime) -> List[Tuple[int, float]]:
        made: List[Tuple[int, float]] = []
        weekday_bit = 1 << (7 - when.isoweekday())  # Monday = bit 6
        minute_of_day = when.hour * 60 + when.minute
        for index, channel in enumerate(self.channels[: self.heads]):
            if not channel.active or not channel.weekdays & weekday_bit:
                continue
            volume = round(channel.doses_at(minute_of_day), 3)
            if volume <= 0:
                continue
            channel.total_ml += volume
            channel.today_ml += volume
            made.append((index, volume))
            self._event(
                f"{when:%a %H:%M} head {index + 1} doses {volume:.2f} mL ({channel.mode})"
            )
        return made

    # ----------------------------------------------------------- the protocol

    def handle(self, data: bytes) -> List[bytes]:
        """Frames written by the app -> notifications to send back."""
        replies: List[bytes] = []
        for frame in p.split_frames(bytes(data)):
            command = p.parse_command(frame)
            if command is None:
                _LOGGER.debug("%s: ignored %s", self.name, frame.hex(" "))
                continue
            self.tick()
            replies += self._dispatch(command)
        return replies

    def _dispatch(self, cmd: p.Command) -> List[bytes]:
        handler = _HANDLERS.get(cmd.key)
        if handler is None:
            _LOGGER.info("%s: unhandled frame %s", self.name, cmd.raw.hex(" "))
            return []
        return handler(self, cmd)

    def _channel(self, index: int) -> Optional[Channel]:
        if 0 <= index < len(self.channels):
            return self.channels[index]
        _LOGGER.warning("%s: no channel %d", self.name, index)
        return None

    def _event(self, text: str) -> None:
        self.log.append(text)
        _LOGGER.info("%s: %s", self.name, text)

    # Common family

    def _on_info(self, cmd: p.Command) -> List[bytes]:
        if not self.legacy:
            # No capture of a generic pump's answer: it stays silent
            return []
        return [p.info_frame([c.reported_mode() for c in self.channels])]

    def _on_clock(self, cmd: p.Command) -> List[bytes]:
        if len(cmd.params) < 6:
            return []
        year, month, weekday, hour, minute, second = cmd.params[:6]
        # The frame carries no day of month (the firmware only needs the
        # weekday): take the date of that weekday nearest to the pump's own
        reference = self.now().date()
        for shift in (0, 1, -1, 2, -2, 3, -3):
            day = reference + datetime.timedelta(days=shift)
            if day.isoweekday() == weekday:
                break
        try:
            when = datetime.datetime(
                2000 + year,
                month,
                min(day.day, 28) if day.month != month else day.day,
                hour,
                minute,
                second,
            )
        except ValueError:
            return []
        self.set_clock(when)
        return []

    # Dosing family

    def _counters(self, kind: int) -> bytes:
        attr = "total_ml" if kind == p.UPLINK_TOTALS else "today_ml"
        values = [getattr(channel, attr) for channel in self.channels]
        return p.counters_frame(kind, values, self.legacy)

    def _on_query(self, cmd: p.Command) -> List[bytes]:
        what = cmd.params[0] if cmd.params else None
        if what == p.QUERY_TOTALS:
            return [self._counters(p.UPLINK_TOTALS)]
        if what == p.QUERY_TODAY:
            return [self._counters(p.UPLINK_TODAY)]
        return []

    def _on_dose(self, cmd: p.Command) -> List[bytes]:
        params = cmd.params
        if len(params) == 5:  # manual dose [ch, 0, subtype, hi, lo]
            channel = self._channel(params[0])
            volume = p.volume_ml(params[3], params[4])
            if channel is None or volume is None:
                return []
            channel.total_ml += volume
            # Legacy subtype 0 is the calibration check: lifetime only
            counted_today = not self.legacy or params[2] == 2
            if counted_today:
                channel.today_ml += volume
            self._event(
                f"head {params[0] + 1} manual dose {volume:.1f} mL"
                + ("" if counted_today else " (check dose, not counted today)")
            )
            return []
        if len(params) >= 6:  # daily settings [ch, freq, 1, first, hi, lo]
            channel = self._channel(params[0])
            if channel is None:
                return []
            channel.weekdays = params[1]
            daily = p.volume_ml(params[4], params[5])
            if daily is not None:
                channel.daily_ml = daily
            self._event(
                f"head {params[0] + 1} daily settings: weekdays {params[1]:07b}, "
                f"{'unchanged' if daily is None else f'{daily:.1f} mL'}"
            )
        return []

    def _on_schedule(self, cmd: p.Command) -> List[bytes]:
        params = cmd.params
        if len(params) < 2:
            return []
        channel = self._channel(params[0])
        if channel is None or params[1] >= len(p.PROGRAM_MODES):
            return []
        mode = p.PROGRAM_MODES[params[1]]
        records = params[2:]
        points = [
            (records[i], records[i + 1], p.volume_ml(records[i + 2], records[i + 3]))
            for i in range(0, len(records) - 3, 4)
        ]
        # Single and auto send one frame per point; timer batches several
        # frames: a new mode, or the first frame of a batch, starts over
        if channel.mode != mode or mode in ("single", "auto"):
            channel.points = []
        channel.mode = mode
        channel.windows = []
        channel.points += points
        self._event(
            f"head {params[0] + 1} {mode} schedule: {_points_text(channel.points)}"
        )
        return []

    def _on_free_schedule(self, cmd: p.Command) -> List[bytes]:
        params = cmd.params
        if not params:
            return []
        channel = self._channel(params[0])
        if channel is None:
            return []
        records = params[1:]
        windows = [tuple(records[i : i + 5]) for i in range(0, len(records) - 4, 5)]
        if channel.mode != "free":
            channel.windows = []
        channel.mode = "free"
        channel.points = []
        channel.windows += windows  # type: ignore[arg-type]
        self._event(f"head {params[0] + 1} free schedule: {channel.windows}")
        return []

    def _on_active(self, cmd: p.Command) -> List[bytes]:
        if len(cmd.params) < 3:
            return []
        channel = self._channel(cmd.params[0])
        if channel is None:
            return []
        channel.compensate = bool(cmd.params[1])
        channel.active = bool(cmd.params[2])
        self._event(
            f"head {cmd.params[0] + 1} {'active' if channel.active else 'inactive'}"
        )
        return []

    def _on_reset(self, cmd: p.Command) -> List[bytes]:
        if not cmd.params:
            return []
        code = cmd.params[0]
        if 25 <= code <= 32:
            channel = self._channel(code - 25)
            if channel is not None:
                channel.reset_program()
                self._event(f"head {code - 24} programming reset")
        elif 21 <= code <= 24:
            channel = self._channel(code - 21)
            if channel is not None:
                channel.total_ml = 0.0
                self._event(f"head {code - 20} lifetime counter zeroed")
        return []

    def _on_calibrate(self, cmd: p.Command) -> List[bytes]:
        params = cmd.params
        if len(params) < 4:
            return []
        channel = self._channel(params[0])
        if channel is None:
            return []
        if params[1] != 0xFF:
            channel.last_test_run_s = params[1]
            self._event(
                f"head {params[0] + 1} calibration run {params[1]} s "
                f"(dispenses {channel.flow_ml_s * params[1]:.2f} mL)"
            )
        measured = p.calibration_ml(params[2], params[3])
        if measured is not None:
            seconds = channel.last_test_run_s or CALIBRATION_RUN_S
            channel.flow_ml_s = measured / seconds if seconds else DEFAULT_FLOW_ML_S
            channel.last_calibration = self.now()
            self._event(
                f"head {params[0] + 1} calibrated: {measured:.2f} mL in {seconds} s"
            )
        return []

    def _on_temp_run(self, cmd: p.Command) -> List[bytes]:
        params = cmd.params
        if len(params) < 2:
            return []
        minutes, seconds = params[0], params[1]
        duration = (
            None if (minutes, seconds) == (0xFF, 0xFF) else minutes * 60 + seconds
        )
        for index, state in enumerate(params[2:10]):
            if state in (0, 1) and index < len(self.channels):
                self._event(
                    f"head {index + 1} temporary {'run' if state else 'stop'}"
                    + ("" if duration is None else f" for {duration} s")
                )
        return []

    def _on_delay(self, cmd: p.Command) -> List[bytes]:
        self.dose_delay = bool(cmd.params[0]) if cmd.params else False
        self._event(f"dose delay {'on' if self.dose_delay else 'off'}")
        return []

    def _on_color(self, cmd: p.Command) -> List[bytes]:
        if len(cmd.params) >= 2:
            channel = self._channel(cmd.params[0])
            if channel is not None:
                channel.color = cmd.params[1]
        return []

    # -------------------------------------------------------------- snapshot

    def snapshot(self) -> Dict[str, object]:
        """State of the pump, for the console and the state file."""
        return {
            "name": self.name,
            "model": self.model,
            "heads": self.heads,
            "clock": self.now().isoformat(timespec="seconds"),
            "channels": [
                {
                    "head": index + 1,
                    "total_ml": round(c.total_ml, 1),
                    "today_ml": round(c.today_ml, 1),
                    "mode": c.reported_mode(),
                    "daily_ml": c.daily_ml,
                    "weekdays": f"{c.weekdays:07b}",
                    "points": c.points,
                    "windows": c.windows,
                    "flow_ml_s": round(c.flow_ml_s, 3),
                    "last_calibration": c.last_calibration.isoformat()
                    if c.last_calibration
                    else None,
                }
                for index, c in enumerate(self.channels[: self.heads])
            ],
        }

    def restore(self, state: Dict[str, object]) -> None:
        """Counters and calibration back from a snapshot (programs are not)."""
        for raw in state.get("channels", []):  # type: ignore[union-attr]
            index = int(raw["head"]) - 1  # type: ignore[index]
            channel = self._channel(index)
            if channel is None:
                continue
            channel.total_ml = float(raw.get("total_ml", 0.0))  # type: ignore[union-attr]
            channel.flow_ml_s = float(raw.get("flow_ml_s", DEFAULT_FLOW_ML_S))  # type: ignore[union-attr]


def _points_text(points: List[Tuple[int, int, Optional[float]]]) -> str:
    return ", ".join(
        f"{h:02d}:{m:02d}" + ("" if v is None else f" {v:.1f} mL") for h, m, v in points
    )


_HANDLERS: Dict[Tuple[int, int], Callable[[Pump, p.Command], List[bytes]]] = {
    (p.HEADER_COMMON, p.MODE_INFO): Pump._on_info,
    (p.HEADER_COMMON, p.MODE_CLOCK): Pump._on_clock,
    (p.HEADER_DOSING, p.MODE_QUERY): Pump._on_query,
    (p.HEADER_DOSING, p.MODE_DOSE): Pump._on_dose,
    (p.HEADER_DOSING, p.MODE_SCHEDULE): Pump._on_schedule,
    (p.HEADER_DOSING, p.MODE_FREE_SCHEDULE): Pump._on_free_schedule,
    (p.HEADER_DOSING, p.MODE_ACTIVE): Pump._on_active,
    (p.HEADER_DOSING, p.MODE_RESET): Pump._on_reset,
    (p.HEADER_DOSING, p.MODE_CALIBRATE): Pump._on_calibrate,
    (p.HEADER_DOSING, p.MODE_TEMP_RUN): Pump._on_temp_run,
    (p.HEADER_DOSING, p.MODE_DELAY): Pump._on_delay,
    (p.HEADER_DOSING, p.MODE_COLOR): Pump._on_color,
}
