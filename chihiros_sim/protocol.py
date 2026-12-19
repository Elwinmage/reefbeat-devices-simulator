"""Wire format of the Chihiros dosing pumps, seen from the pump.

Every frame, in both directions, is::

    [header, 0x01, len(params) + 5, msg_hi, msg_lo, mode, *params, checksum]

with ``checksum`` the XOR of every byte from offset 1. The app writes
``0xA5`` (dosing family) and ``0x5A`` (common: info query, clock sync)
frames; the pump answers queries with ``0x5B`` frames.

Sources: docs/protocol.md of TheMicDiet/chihiros-led-control (frame layouts,
the captured DYDOSE replies) and its protocol/dosing.py. Nothing is imported
from that project: the simulator must stay independent of the code it tests.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import reduce
from operator import xor
from typing import List, Optional, Sequence

# Nordic UART service and characteristics (the HM-10 FFE1 path is legacy).
UART_SERVICE_UUID = "6E400001-B5A3-F393-E0A9-E50E24DCCA9E"
UART_RX_CHAR_UUID = "6E400002-B5A3-F393-E0A9-E50E24DCCA9E"  # app -> pump
UART_TX_CHAR_UUID = "6E400003-B5A3-F393-E0A9-E50E24DCCA9E"  # pump -> app

HEADER_DOSING = 0xA5
HEADER_COMMON = 0x5A
HEADER_UPLINK = 0x5B

# Common family (0x5A)
MODE_INFO = 0x04  # [1]: device info snapshot
MODE_CLOCK = 0x09  # [yy, month, iso_weekday, hour, minute, second]

# Dosing family (0xA5)
MODE_QUERY = 0x04  # [4] lifetime totals, [5] dosed today
MODE_RESET = 0x05  # [ch+21, 255, 255] zero lifetime, [ch+25, 255, 255] reset
MODE_TEMP_RUN = 0x14  # [min, sec, 8 channel bytes]
MODE_SCHEDULE = 0x15  # [ch, mode, hour, minute, vol_hi, vol_lo, ...]
MODE_CALIBRATE = 0x16  # [ch, seconds|255, vol_int|255, vol_frac|255]
MODE_FREE_SCHEDULE = 0x17  # [ch] + [sh, sm, eh, em, number] * N
MODE_DOSE = 0x1B  # manual dose (5 params) or daily settings (6 params)
MODE_DELAY = 0x1F  # [enabled]
MODE_ACTIVE = 0x20  # [ch, compensate, active]
MODE_COLOR = 0x3B  # [ch, color]

QUERY_TOTALS = 4
QUERY_TODAY = 5

# Uplink kinds (byte 5 of a 0x5B frame)
UPLINK_TOTALS = 0x1E
UPLINK_TODAY = 0x22
UPLINK_INFO = 0xFE

# Programming modes (index = wire byte of the (0xA5, 21) frame)
PROGRAM_MODES = ("single", "auto", "free", "timer")
# Modes as the DYDOSE firmware reports them in its info snapshot
REPORTED_MODES = ("single", "auto", "timer", "free", "inactive")


def checksum(data: Sequence[int]) -> int:
    """XOR of every byte from offset 1."""
    return reduce(xor, data[1:], 0)


@dataclass(frozen=True)
class Command:
    """One frame written by the app."""

    header: int
    msg_id: int
    mode: int
    params: bytes
    raw: bytes

    @property
    def key(self) -> "tuple[int, int]":
        return (self.header, self.mode)


def parse_command(data: bytes) -> Optional[Command]:
    """Decode an app frame; None when it is not one.

    The checksum is checked loosely: the app's legacy paths are known to send
    frames whose length byte and checksum disagree with the payload, and the
    real firmware acts on them anyway.
    """
    if len(data) < 7 or data[0] not in (HEADER_DOSING, HEADER_COMMON):
        return None
    return Command(
        header=data[0],
        msg_id=(data[3] << 8) | data[4],
        mode=data[5],
        params=bytes(data[6:-1]),
        raw=bytes(data),
    )


def split_frames(data: bytes) -> List[bytes]:
    """Split a write that may carry several frames back to back.

    The length byte is ``len(params) + 5`` and a frame is ``len(params) + 7``
    bytes long, so each frame is ``length byte + 2`` bytes.
    """
    frames: List[bytes] = []
    index = 0
    while index + 7 <= len(data):
        size = data[index + 2] + 2
        if size < 7 or index + size > len(data):
            frames.append(bytes(data[index:]))
            break
        frames.append(bytes(data[index : index + size]))
        index += size
    else:
        if index < len(data):
            frames.append(bytes(data[index:]))
    return frames or [bytes(data)]


def _volume_words(values_ml: Sequence[float]) -> List[int]:
    """Big-endian words in tenths of a mL, clamped to the wire range."""
    out: List[int] = []
    for value in values_ml:
        tenths = max(0, min(0xFFFF, int(round(value * 10))))
        out += [tenths >> 8, tenths & 0xFF]
    return out


def counters_frame(kind: int, values_ml: Sequence[float], legacy: bool) -> bytes:
    """Reply to a counter query (totals or dosed today).

    The legacy DYDOSE firmware always answers for its four channels with the
    captured layout (length byte 0x0A, checksum over offsets 1-10, which the
    integration checks on the daily reply). The generic profile answers one
    word per channel with an ordinary checksum.
    """
    if legacy:
        values = list(values_ml[:4]) + [0.0] * (4 - len(values_ml[:4]))
        frame = [HEADER_UPLINK, 0x01, 0x0A, 0x00, 0x01, kind, *_volume_words(values)]
        return bytes(frame + [reduce(xor, frame[1:11], 0)])
    words = _volume_words(values_ml)
    frame = [HEADER_UPLINK, 0x01, len(words) + 5, 0x00, 0x01, kind, *words]
    return bytes(frame + [checksum(frame)])


def info_frame(reported_modes: Sequence[str]) -> bytes:
    """The 50-byte DYDOSE info snapshot: channel modes at offsets 9, 18, 27, 36."""
    frame = [0] * 50
    frame[0], frame[1], frame[2], frame[3], frame[4] = HEADER_UPLINK, 0x01, 0x30, 0, 1
    frame[5] = UPLINK_INFO
    for channel, mode in enumerate(list(reported_modes)[:4]):
        frame[9 + 9 * channel] = REPORTED_MODES.index(mode)
    frame[49] = checksum(frame[:49])
    return bytes(frame)


def volume_ml(high: int, low: int) -> Optional[float]:
    """A volume word in tenths of a mL; None for the null value 0xFFFF."""
    if high == 0xFF and low == 0xFF:
        return None
    return ((high << 8) | low) / 10.0


def calibration_ml(whole: int, fraction: int) -> Optional[float]:
    """A calibration volume ``[int mL, 2-digit fraction]``; None when omitted."""
    if whole == 0xFF and fraction == 0xFF:
        return None
    return whole + fraction / 100.0


def build_command(
    header: int, mode: int, params: Sequence[int], msg_id: int = 1
) -> bytes:
    """Encode an app frame (used by the tests and the console mode)."""
    frame = [header, 0x01, len(params) + 5, msg_id >> 8, msg_id & 0xFF, mode, *params]
    return bytes(frame + [checksum(frame)])
