"""State and behaviour of a simulated Seneye monitor (one tank).

A Seneye monitor sits in the water and records one "experiment" every 30
minutes: temperature, pH and free ammonia (NH3) from the slide, light, and on
the Reef model lux / PAR / Kelvin plus the values the Seneye cloud derives
(NH4 from the total ammonia, O2 from the saturation at that temperature).
The cloud then serves the last experiment of every monitor of the account.

The water is a handful of physical quantities that follow a day:

- temperature: a sine around ``temp_mean`` (warmest mid-afternoon);
- light: a photoperiod (``light_on`` .. ``light_off``) with ramps;
- pH: ``ph_mean`` raised by photosynthesis while the light is on, lagging;
- total ammonia (TAN, mg/L): ``tan`` plus what the scenario adds
  (``/sim`` spike), consumed back by the filter (``tan_decay`` per hour);
- NH3 is the free share of TAN at that pH and temperature (Emerson), NH4
  the rest; O2 is the saturation at that temperature and salinity.

Two clocks: the time of day the curves follow runs ``time_speed`` times
faster than real time (or is pinned), while every timestamp the cloud
reports (last experiment, slide expiry, maintenance end) is real time, as
the integration compares them with its own clock (stale after two hours).

Nothing here talks HTTP: see server.py.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

# One experiment every 30 minutes of simulated time.
EXPERIMENT_PERIOD_S = 30 * 60
DAY_S = 24 * 3600
# A new slide lasts about a month.
SLIDE_LIFE_DAYS = 30
# History kept for the averages and the trend (48 experiments: a day).
HISTORY = 48

# Device types of the cloud payload.
TYPE_HOME = "1"
TYPE_POND = "2"
TYPE_REEF = "3"

# Readings each model reports (keys of "exps").
READINGS: Dict[str, Tuple[str, ...]] = {
    TYPE_HOME: ("temperature", "ph", "nh3", "light"),
    TYPE_POND: ("temperature", "ph", "nh3"),
    TYPE_REEF: (
        "temperature",
        "ph",
        "nh3",
        "nh4",
        "o2",
        "light",
        "lux",
        "par",
        "kelvin",
    ),
}

# Readings the slide measures: frozen while it is expired or wrong.
SLIDE_READINGS = ("ph", "nh3")

# Decimals the cloud sends each reading with (strings, as the real API).
DECIMALS = {
    "temperature": 3,
    "ph": 2,
    "nh3": 3,
    "nh4": 3,
    "o2": 1,
    "light": 1,
    "lux": 0,
    "par": 0,
    "kelvin": 0,
}

# Default profiles, per model; every key can be overridden in the config.
PROFILES: Dict[str, Dict[str, Any]] = {
    TYPE_HOME: {
        "temp_mean": 25.0,
        "temp_swing": 0.4,
        "ph_mean": 7.2,
        "ph_swing": 0.15,
        "tan": 0.05,
        "salinity": 0.0,
        "light_on": "09:00",
        "light_off": "21:00",
        "par_max": 80,
        "kelvin_day": 6500,
    },
    TYPE_POND: {
        "temp_mean": 18.0,
        "temp_swing": 1.5,
        "ph_mean": 7.6,
        "ph_swing": 0.25,
        "tan": 0.10,
        "salinity": 0.0,
        "light_on": "07:00",
        "light_off": "20:00",
        "par_max": 600,
        "kelvin_day": 5500,
    },
    TYPE_REEF: {
        "temp_mean": 25.5,
        "temp_swing": 0.3,
        "ph_mean": 8.15,
        "ph_swing": 0.12,
        "tan": 0.02,
        "salinity": 35.0,
        "light_on": "10:00",
        "light_off": "21:00",
        "par_max": 250,
        "kelvin_day": 15000,
    },
}

# Ranges outside which a reading is reported with status 1 (the alert the
# Seneye app shows), per model; overridable with "ranges" in the config.
RANGES: Dict[str, Dict[str, Tuple[float, float]]] = {
    TYPE_HOME: {
        "temperature": (22.0, 28.0),
        "ph": (6.5, 7.8),
        "nh3": (0.0, 0.02),
    },
    TYPE_POND: {
        "temperature": (4.0, 26.0),
        "ph": (7.0, 8.5),
        "nh3": (0.0, 0.02),
    },
    TYPE_REEF: {
        "temperature": (24.0, 27.0),
        "ph": (7.9, 8.4),
        "nh3": (0.0, 0.02),
        "o2": (6.0, 12.0),
    },
}

# Light ramps (sunrise / sunset), in seconds of simulated time.
RAMP_S = 3600


def _minutes(text: str) -> int:
    hours, minutes = text.split(":")
    return int(hours) * 60 + int(minutes)


def free_ammonia_fraction(ph: float, temp_c: float, salinity: float) -> float:
    """Share of the total ammonia present as NH3 (Emerson et al., 1975).

    Seawater raises the pKa a little (about +0.12 at 35 ppt), so a reef
    holds less free ammonia than fresh water at the same pH.
    """
    pka = 0.09018 + 2729.92 / (temp_c + 273.15) + 0.0035 * salinity
    return 1.0 / (10 ** (pka - ph) + 1.0)


def oxygen_saturation(temp_c: float, salinity: float) -> float:
    """Dissolved oxygen at saturation (mg/L), fresh water scaled for salt."""
    fresh = 14.62 - 0.3898 * temp_c + 0.006969 * temp_c**2 - 0.00005897 * temp_c**3
    # About 18 % less at 35 ppt.
    return fresh * (1.0 - 0.0052 * salinity)


@dataclass
class Experiment:
    """One recorded set of readings, at a real time."""

    at: float
    values: Dict[str, float]


@dataclass
class Tank:
    """One simulated Seneye monitor."""

    device_id: str
    description: str
    type_code: str = TYPE_REEF
    profile: Dict[str, Any] = field(default_factory=dict)
    ranges: Dict[str, Tuple[float, float]] = field(default_factory=dict)
    time_speed: float = 1.0
    seed: Optional[int] = None
    # Injected clocks (the tests move them by hand).
    wall_clock: Callable[[], float] = time.time

    # Device state, as the cloud reports it.
    disconnected: bool = False
    out_of_water: bool = False
    wrong_slide: bool = False
    slide_serial: str = "SIMSLIDE0001"
    slide_expires: float = 0.0
    maintenance_active: bool = False
    maintenance_ends: float = 0.0

    def __post_init__(self) -> None:
        if self.type_code not in READINGS:
            raise ValueError(f"unknown Seneye type {self.type_code!r}")
        merged = dict(PROFILES[self.type_code])
        merged.update(self.profile)
        self.profile = merged
        ranges = dict(RANGES[self.type_code])
        ranges.update({k: (float(v[0]), float(v[1])) for k, v in self.ranges.items()})
        self.ranges = ranges
        self._rng = random.Random(self.seed)
        self._start_wall = self.wall_clock()
        # Simulated time of day (seconds since midnight) at start.
        local = time.localtime(self._start_wall)
        self._start_tod = local.tm_hour * 3600 + local.tm_min * 60 + local.tm_sec
        self._pinned_tod: Optional[float] = None
        # Extra total ammonia added by the scenario (mg/L), decaying.
        self._tan_extra = 0.0
        self._tan_extra_at = self._start_wall
        # Offsets a scenario puts on a quantity (temperature, ph).
        self._offsets: Dict[str, float] = {}
        # Last simulated experiment slot recorded.
        self._last_slot: Optional[int] = None
        self.history: List[Experiment] = []
        if not self.slide_expires:
            self.slide_expires = self._start_wall + SLIDE_LIFE_DAYS * DAY_S
        # A monitor answers with a reading straight away.
        self._record(self._start_wall)

    # -- Clock ----------------------------------------------------------------

    def sim_seconds(self, now: Optional[float] = None) -> float:
        """Simulated seconds elapsed since start."""
        wall = self.wall_clock() if now is None else now
        return (wall - self._start_wall) * self.time_speed

    def time_of_day(self, now: Optional[float] = None) -> float:
        """Simulated seconds since midnight the curves follow."""
        if self._pinned_tod is not None:
            return self._pinned_tod
        return (self._start_tod + self.sim_seconds(now)) % DAY_S

    def pin_clock(self, minute: Optional[int]) -> None:
        """Pin the time of day (0-1439), None to let it run."""
        self._pinned_tod = None if minute is None else float(minute % 1440) * 60

    # -- Water ----------------------------------------------------------------

    def light_level(self, tod: float) -> float:
        """Share of the full light (0-1) at that time of day."""
        on = _minutes(self.profile["light_on"]) * 60
        off = _minutes(self.profile["light_off"]) * 60
        if off <= on:
            off += DAY_S
        t = tod if tod >= on else tod + DAY_S
        if t < on or t > off:
            return 0.0
        rise = min(1.0, (t - on) / RAMP_S)
        fall = min(1.0, (off - t) / RAMP_S)
        level = min(rise, fall)
        # Smooth the ramps like a dimmed LED.
        return 0.5 - 0.5 * math.cos(math.pi * level)

    def _photosynthesis(self, tod: float) -> float:
        """Light received over the last hours (0-1): pH lags the light."""
        lag = 3 * 3600
        steps = 6
        total = sum(
            self.light_level((tod - lag * i / steps) % DAY_S) for i in range(steps)
        )
        return total / steps

    def _tan(self, now: float) -> float:
        """Total ammonia now (mg/L): the base plus a decaying extra."""
        hours = max(0.0, (now - self._tan_extra_at) * self.time_speed / 3600)
        decay = float(self.profile.get("tan_decay", 0.15))
        extra = self._tan_extra * math.exp(-decay * hours)
        return float(self.profile["tan"]) + extra

    def add_ammonia(self, mg_l: float) -> None:
        """Add total ammonia (a dead fish, an overfeeding)."""
        now = self.wall_clock()
        self._tan_extra = self._tan(now) - float(self.profile["tan"]) + mg_l
        self._tan_extra_at = now

    def set_offset(self, quantity: str, delta: float) -> None:
        """Shift temperature or pH (a heater stuck on, a CO2 drop)."""
        if quantity not in ("temperature", "ph"):
            raise ValueError(f"cannot offset {quantity!r}")
        self._offsets[quantity] = delta

    def water(self, now: Optional[float] = None) -> Dict[str, float]:
        """Every reading the water gives now, before the model filters it."""
        wall = self.wall_clock() if now is None else now
        tod = self.time_of_day(wall)
        p = self.profile
        noise = self._rng.gauss
        # Warmest around 15:00.
        phase = 2 * math.pi * (tod - 9 * 3600) / DAY_S
        temp = (
            float(p["temp_mean"])
            + float(p["temp_swing"]) * math.sin(phase)
            + self._offsets.get("temperature", 0.0)
            + noise(0, 0.03)
        )
        light = self.light_level(tod)
        ph = (
            float(p["ph_mean"])
            + float(p["ph_swing"]) * (2 * self._photosynthesis(tod) - 1)
            + self._offsets.get("ph", 0.0)
            + noise(0, 0.01)
        )
        salinity = float(p["salinity"])
        tan = max(0.0, self._tan(wall) * (1 + noise(0, 0.03)))
        nh3 = tan * free_ammonia_fraction(ph, temp, salinity)
        par = float(p["par_max"]) * light
        values = {
            "temperature": temp,
            "ph": ph,
            "nh3": nh3,
            "nh4": tan - nh3,
            "o2": oxygen_saturation(temp, salinity) * (0.97 + 0.03 * light),
            "light": 100.0 * light,
            "par": par,
            # Blue-heavy reef light: about 35 lux per µmol/s·m² of PAR.
            "lux": par * 35.0,
            # Reported as 0 in the dark, as real monitors do.
            "kelvin": float(p["kelvin_day"]) if light > 0.02 else 0.0,
        }
        return {k: values[k] for k in READINGS[self.type_code]}

    # -- Experiments ----------------------------------------------------------

    def slide_expired(self, now: Optional[float] = None) -> bool:
        return self.slide_expires <= (self.wall_clock() if now is None else now)

    def tick(self) -> None:
        """Record the experiments due since the last one."""
        now = self.wall_clock()
        if self.disconnected:
            # Nothing reaches the cloud: the last experiment ages.
            return
        slot = int(self.sim_seconds(now) // EXPERIMENT_PERIOD_S)
        if self._last_slot is None or slot > self._last_slot:
            self._last_slot = slot
            self._record(now)

    def _record(self, now: float) -> None:
        values = self.water(now)
        last = self.history[-1].values if self.history else {}
        if self.out_of_water:
            # Out of the water, the slide reads nothing worth keeping: the
            # cloud keeps the last values and raises the flag.
            values = dict(last) if last else values
        elif self.wrong_slide or self.slide_expired(now):
            for key in SLIDE_READINGS:
                if key in last:
                    values[key] = last[key]
        if self._last_slot is None:
            self._last_slot = int(self.sim_seconds(now) // EXPERIMENT_PERIOD_S)
        self.history.append(Experiment(now, values))
        del self.history[:-HISTORY]

    # -- Scenario controls ------------------------------------------------------

    def new_slide(
        self, days: int = SLIDE_LIFE_DAYS, serial: Optional[str] = None
    ) -> None:
        """Fit a slide that expires in ``days`` (negative: already expired)."""
        self.slide_expires = self.wall_clock() + days * DAY_S
        self.wrong_slide = False
        if serial:
            self.slide_serial = serial
        else:
            number = (
                int(self.slide_serial[-4:]) + 1
                if self.slide_serial[-4:].isdigit()
                else 1
            )
            self.slide_serial = f"SIMSLIDE{number:04d}"

    def set_maintenance(self, minutes: Optional[int]) -> None:
        """Start a maintenance window (alerts suppressed), None to end it."""
        if minutes is None:
            self.maintenance_active = False
            self.maintenance_ends = 0.0
        else:
            self.maintenance_active = True
            self.maintenance_ends = self.wall_clock() + minutes * 60

    # -- Cloud payload --------------------------------------------------------

    def _status_of(self, key: str, value: float) -> int:
        bounds = self.ranges.get(key)
        if bounds is None:
            return 0
        low, high = bounds
        return 0 if low <= value <= high else 1

    def _critical_in(self, key: str, values: List[float], value: float) -> int:
        """Hours before the reading leaves its range at the current pace, -1."""
        bounds = self.ranges.get(key)
        if bounds is None or len(values) < 4:
            return -1
        low, high = bounds
        if not low <= value <= high:
            return 0
        # Change per experiment over the last two hours.
        slope = (values[-1] - values[-4]) / 3
        if slope > 0:
            steps = (high - value) / slope
        elif slope < 0:
            steps = (value - low) / -slope
        else:
            return -1
        hours = steps * EXPERIMENT_PERIOD_S / 3600
        return int(hours) if hours <= 48 else -1

    def _reading(self, key: str) -> Dict[str, Any]:
        series = [e.values[key] for e in self.history if key in e.values]
        value = series[-1]
        avg = sum(series) / len(series)
        decimals = DECIMALS[key]
        trend = 0
        if len(series) >= 4:
            delta = series[-1] - series[-4]
            # Below this the change is the noise of the probe.
            threshold = (
                0.5 * 10**-decimals
                if key in ("nh3", "nh4")
                else 0.05 * max(abs(avg), 10**-decimals) / 10
            )
            trend = 1 if delta > threshold else -1 if delta < -threshold else 0
        status = self._status_of(key, value)
        reading: Dict[str, Any] = {
            "trend": str(trend),
            "critical_in": str(self._critical_in(key, series, value)),
            "avg": f"{avg:.{decimals}f}",
            "status": str(status),
            "curr": f"{value:.{decimals}f}",
            "advises": [],
        }
        if status:
            low, high = self.ranges[key]
            reading["advises"] = [
                f"{key} {'above' if value > high else 'below'} {high if value > high else low}"
            ]
        if key == "lux":
            reading["max_value"] = f"{max(series):.1f}"
        return reading

    def payload(self) -> Dict[str, Any]:
        """The device, as the cloud lists it (values as strings)."""
        self.tick()
        last = self.history[-1]
        return {
            "id": self.device_id,
            "description": self.description,
            "type": self.type_code,
            "time_diff": "0",
            "status": {
                "disconnected": "1" if self.disconnected else "0",
                "slide_serial": self.slide_serial,
                "slide_expires": str(int(self.slide_expires)),
                "out_of_water": "1" if self.out_of_water else "0",
                "wrong_slide": "1" if self.wrong_slide else "0",
                "last_experiment": str(int(last.at)),
            },
            "exps": {key: self._reading(key) for key in READINGS[self.type_code]},
            "maintenance": {
                "is_active": self.maintenance_active,
                "ends": int(self.maintenance_ends) if self.maintenance_active else None,
            },
        }

    def snapshot(self) -> Dict[str, Any]:
        """What a scenario reads back: state, clock, raw water."""
        now = self.wall_clock()
        return {
            "id": self.device_id,
            "type": self.type_code,
            "disconnected": self.disconnected,
            "out_of_water": self.out_of_water,
            "wrong_slide": self.wrong_slide,
            "slide_serial": self.slide_serial,
            "slide_days_left": round((self.slide_expires - now) / DAY_S, 2),
            "maintenance_active": self.maintenance_active,
            "time_of_day": round(self.time_of_day(now) / 60),
            "clock_pinned": self._pinned_tod is not None,
            "tan": round(self._tan(now), 4),
            "offsets": dict(self._offsets),
            "experiments": len(self.history),
            "last_experiment": int(self.history[-1].at),
        }

    def control(self, body: Dict[str, Any]) -> None:
        """Apply a ``PUT /sim/tank/<id>`` body (see the README)."""
        for flag in ("disconnected", "out_of_water", "wrong_slide"):
            if flag in body:
                setattr(self, flag, bool(body[flag]))
        if "slide_days" in body:
            self.new_slide(int(body["slide_days"]), body.get("slide_serial"))
        if "ammonia" in body:
            self.add_ammonia(float(body["ammonia"]))
        for quantity in ("temperature", "ph"):
            key = f"{quantity}_offset"
            if key in body:
                self.set_offset(quantity, float(body[key]))
        if "maintenance" in body:
            minutes = body["maintenance"]
            self.set_maintenance(None if minutes in (None, False, 0) else int(minutes))
        if "minute" in body:
            minute = body["minute"]
            self.pin_clock(None if minute is None else int(minute))
        if body.get("record"):
            # Record an experiment now, without waiting for the next slot.
            if not self.disconnected:
                self._record(self.wall_clock())
