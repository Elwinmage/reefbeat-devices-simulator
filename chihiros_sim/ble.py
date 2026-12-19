"""GATT server of a simulated pump: the Nordic UART service, over BlueZ.

The integration finds the pump by its advertised local name (``DYDOSE*``,
``DYNDOS*``...), connects, writes frames on RX (6E400002) and listens on TX
(6E400003). One Bluetooth adapter advertises one pump: give each simulated
pump its own adapter (``adapter`` in config/chihiros.json).

Requires Linux with BlueZ and the ``bless`` package (pip install bless).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Optional

from . import protocol as p
from .pump import Pump

_LOGGER = logging.getLogger("chihiros_sim")

# Scheduler step when nobody is connected (seconds of real time)
TICK_S = 1.0


class PumpPeripheral:
    """Advertises a pump and serves its UART characteristics."""

    def __init__(self, pump: Pump, adapter: Optional[str] = None) -> None:
        self.pump = pump
        self.adapter = adapter
        self._server: Any = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    async def start(self) -> None:
        # Imported here: the protocol and the tests must not need BlueZ
        import bless  # type: ignore  # optional, Linux/BlueZ only

        BlessServer = bless.BlessServer  # type: ignore
        GATTAttributePermissions = bless.GATTAttributePermissions  # type: ignore
        GATTCharacteristicProperties = bless.GATTCharacteristicProperties  # type: ignore

        self._loop = asyncio.get_running_loop()
        kwargs = {"adapter": self.adapter} if self.adapter else {}
        server = BlessServer(name=self.pump.name, loop=self._loop, **kwargs)
        server.write_request_func = self._on_write
        server.read_request_func = self._on_read
        await server.add_new_service(p.UART_SERVICE_UUID)
        await server.add_new_characteristic(
            p.UART_SERVICE_UUID,
            p.UART_RX_CHAR_UUID,
            GATTCharacteristicProperties.write
            | GATTCharacteristicProperties.write_without_response,
            None,
            GATTAttributePermissions.writeable,
        )
        await server.add_new_characteristic(
            p.UART_SERVICE_UUID,
            p.UART_TX_CHAR_UUID,
            GATTCharacteristicProperties.notify | GATTCharacteristicProperties.read,
            bytearray(),
            GATTAttributePermissions.readable,
        )
        await server.start()
        self._server = server
        _LOGGER.info(
            "%s (%s, %d heads) advertising on %s",
            self.pump.name,
            self.pump.model,
            self.pump.heads,
            self.adapter or "the default adapter",
        )

    async def stop(self) -> None:
        if self._server is not None:
            await self._server.stop()
            self._server = None

    async def run_scheduler(self) -> None:
        """Run the programs even while no client is connected."""
        while True:
            self.pump.tick()
            await asyncio.sleep(TICK_S)

    def _on_read(self, characteristic: Any, **_kwargs: Any) -> bytearray:
        return characteristic.value or bytearray()

    def _on_write(self, characteristic: Any, value: Any, **_kwargs: Any) -> None:
        if str(characteristic.uuid).upper() != p.UART_RX_CHAR_UUID:
            return
        data = bytes(value)
        _LOGGER.debug("%s <- %s", self.pump.name, data.hex(" "))
        for reply in self.pump.handle(data):
            self._notify(reply)

    def _notify(self, frame: bytes) -> None:
        if self._server is None:
            return
        _LOGGER.debug("%s -> %s", self.pump.name, frame.hex(" "))
        characteristic = self._server.get_characteristic(p.UART_TX_CHAR_UUID)
        characteristic.value = bytearray(frame)
        self._server.update_value(p.UART_SERVICE_UUID, p.UART_TX_CHAR_UUID)
