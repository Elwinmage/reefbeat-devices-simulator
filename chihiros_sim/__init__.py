"""Simulated Chihiros dosing pumps (Bluetooth LE), for the chihiros integration.

protocol.py: frame layouts; pump.py: pump state and scheduler; ble.py: the
GATT server (BlueZ, optional). Entry point: chihiros-devices.py.
"""

from .protocol import build_command, parse_command
from .pump import MODELS, Pump

__all__ = ["MODELS", "Pump", "build_command", "parse_command"]
