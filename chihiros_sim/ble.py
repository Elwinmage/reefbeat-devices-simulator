"""GATT server of a simulated pump: the Nordic UART service, over BlueZ.

The integration finds the pump by its advertised local name (``DYDOSE*``,
``DYNDOS*``...), connects, writes frames on RX (6E400002) and listens on TX
(6E400003). One Bluetooth adapter advertises one pump: give each simulated
pump its own adapter (``adapter`` in config/chihiros.json).

Requires Linux with BlueZ and the ``bless`` package (pip install bless).
"""

from __future__ import annotations

import asyncio
import sys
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
        try:
            import bless  # type: ignore  # optional, Linux/BlueZ only
        except ImportError as err:
            raise SystemExit(
                "The Chihiros simulator needs 'bless' (BLE peripheral over BlueZ) "
                f"in the Python running it ({sys.executable}): "
                f"{sys.executable} -m pip install bless"
            ) from err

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
        _advertise_name_only(server)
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
        try:
            replies = self.pump.handle(data)
        except Exception:  # noqa: BLE001 - a bad frame must not fail the GATT write
            _LOGGER.exception("%s: frame %s not handled", self.pump.name, data.hex(" "))
            return
        for reply in replies:
            try:
                self._notify(reply)
            except Exception:  # noqa: BLE001 - nor a notification that cannot go out
                _LOGGER.exception(
                    "%s: notification %s not sent", self.pump.name, reply.hex(" ")
                )

    def _notify(self, frame: bytes) -> None:
        if self._server is None:
            return
        _LOGGER.debug("%s -> %s", self.pump.name, frame.hex(" "))
        characteristic = self._server.get_characteristic(p.UART_TX_CHAR_UUID)
        characteristic.value = bytearray(frame)
        self._server.update_value(p.UART_SERVICE_UUID, p.UART_TX_CHAR_UUID)


# Legacy advertising data is 31 bytes: flags (3) + the 128-bit UART service
# (18) + the name (2 + len) only fits names of 8 characters, and BlueZ refuses
# the whole advertisement ("Failed to register advertisement") otherwise. The
# chihiros integration discovers pumps by their local name alone, so the
# simulator advertises the name and leaves the service to GATT discovery.
MAX_NAME_WITH_SERVICE = 31 - 3 - 18 - 2


def _advertise_name_only(server: Any) -> None:
    """Make bless (BlueZ backend) advertise the local name without the service UUID."""
    app_holder = server

    async def start_advertising(adapter: Any) -> None:
        from bless.backends.bluezdbus.dbus.advertisement import (  # type: ignore
            BlueZLEAdvertisement,
            Type,
        )

        app = app_holder.app
        await app.set_name(adapter, app.app_name)
        await _accept_pairing(app.bus, adapter)
        iface = adapter.get_interface("org.bluez.LEAdvertisingManager1")
        # Discoverable adds the usual Flags (LE General Discoverable, no
        # BR/EDR) to the advertising data, as a real pump does; an older
        # BlueZ that refuses the property gets the plain advertisement.
        for cls in (_discoverable_class(BlueZLEAdvertisement), BlueZLEAdvertisement):
            advertisement = cls(Type.PERIPHERAL, len(app.advertisements) + 1, app)
            if len(app.app_name) <= MAX_NAME_WITH_SERVICE:
                advertisement._service_uuids.append(p.UART_SERVICE_UUID)
            app.bus.export(advertisement.path, advertisement)
            try:
                await iface.call_register_advertisement(advertisement.path, {})
            except Exception as err:  # noqa: BLE001 - dbus error, retried plain
                app.bus.unexport(advertisement.path)
                if cls is BlueZLEAdvertisement:
                    raise
                _LOGGER.debug("Discoverable advertisement refused: %s", err)
                continue
            app.advertisements.append(advertisement)
            return

    original_start = server.start

    async def start(**kwargs: Any) -> bool:
        # The BlueZ application only exists once the server's setup ran
        await server.setup_task
        if hasattr(server.app, "start_advertising"):
            server.app.start_advertising = start_advertising
        return await original_start(**kwargs)

    server.start = start


def _discoverable_class(base: Any) -> Any:
    """A bless advertisement that also asks BlueZ for the discoverable flags."""
    from dbus_next.constants import PropertyAccess  # type: ignore
    from dbus_next.service import dbus_property  # type: ignore

    class DiscoverableAdvertisement(base):  # type: ignore[misc, valid-type]
        @dbus_property(access=PropertyAccess.READ)
        def Discoverable(self) -> "b":  # type: ignore  # noqa: F821, N802
            return True

    return DiscoverableAdvertisement


# A BlueZ older than 5.70 has no "[GATT] Client = false": once a central
# connects, bluetoothd also reads the central's own GATT database, and an
# attribute there that needs encryption makes it ask for pairing (Security
# Request). With no agent the Just Works confirmation is refused ("Numeric
# comparison failed"), the link drops and the central retries forever. The
# simulator therefore makes the adapter pairable and answers the pairing
# itself, as a NoInputNoOutput device (Just Works, no PIN).
AGENT_PATH = "/chihiros_sim/agent"
AGENT_CAPABILITY = "NoInputNoOutput"


async def _accept_pairing(bus: Any, adapter: Any) -> None:
    """Register an agent accepting Just Works pairing; best effort."""
    try:
        await adapter.get_interface("org.bluez.Adapter1").set_pairable(True)
        bus.export(AGENT_PATH, _agent_class()())
        introspection = await bus.introspect("org.bluez", "/org/bluez")
        manager = bus.get_proxy_object(
            "org.bluez", "/org/bluez", introspection
        ).get_interface("org.bluez.AgentManager1")
        await manager.call_register_agent(AGENT_PATH, AGENT_CAPABILITY)
        await manager.call_request_default_agent(AGENT_PATH)
    except Exception as err:  # noqa: BLE001 - not root, agent already there...
        _LOGGER.warning(
            "Pairing agent not registered (%s): a central asking to pair will "
            "be refused and keep reconnecting",
            err,
        )
        return
    _LOGGER.info("Pairing agent registered (%s, Just Works)", AGENT_CAPABILITY)


def _agent_class() -> Any:
    """A BlueZ Agent1 that accepts every pairing without a PIN."""
    from dbus_next.service import ServiceInterface, method  # type: ignore

    class AutoAcceptAgent(ServiceInterface):  # type: ignore[misc, valid-type]
        def __init__(self) -> None:
            super().__init__("org.bluez.Agent1")

        @method()
        def Release(self):  # noqa: N802
            _LOGGER.debug("Pairing agent released")

        @method()
        def RequestPinCode(self, device: "o") -> "s":  # type: ignore  # noqa: F821, N802
            return "0000"

        @method()
        def DisplayPinCode(self, device: "o", pincode: "s"):  # type: ignore  # noqa: F821, N802
            return None

        @method()
        def RequestPasskey(self, device: "o") -> "u":  # type: ignore  # noqa: F821, N802
            return 0

        @method()
        def DisplayPasskey(self, device: "o", passkey: "u", entered: "q"):  # type: ignore  # noqa: F821, N802
            return None

        @method()
        def RequestConfirmation(self, device: "o", passkey: "u"):  # type: ignore  # noqa: F821, N802
            _LOGGER.info("Pairing accepted for %s", device)

        @method()
        def RequestAuthorization(self, device: "o"):  # type: ignore  # noqa: F821, N802
            _LOGGER.info("Pairing accepted for %s", device)

        @method()
        def AuthorizeService(self, device: "o", uuid: "s"):  # type: ignore  # noqa: F821, N802
            return None

        @method()
        def Cancel(self):  # noqa: N802
            _LOGGER.debug("Pairing cancelled")

    return AutoAcceptAgent
