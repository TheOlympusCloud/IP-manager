"""A presence tracker per chosen host: home while its uptime check answers, or, without a check, while the router
has heard from it within IP Manager's offline_after setting."""

from __future__ import annotations

from typing import Any

from homeassistant.components.device_tracker import ScannerEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import IpManagerConfigEntry, IpManagerCoordinator
from .entity import IpManagerEntity


async def async_setup_entry(
    hass: HomeAssistant, entry: IpManagerConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    coordinator = entry.runtime_data
    async_add_entities(HostTracker(coordinator, h) for h in coordinator.chosen())


class HostTracker(IpManagerEntity, ScannerEntity):
    _attr_has_entity_name = False  # a tracker has no device of its own; Home Assistant links it by MAC

    def __init__(self, coordinator: IpManagerCoordinator, host_id: int) -> None:
        super().__init__(coordinator, "tracker", host_id)
        self._attr_name = self._host["hostname"]
        self._attr_mac_address = self._host["mac"]

    @property
    def _host(self) -> dict[str, Any]:
        return self.coordinator.data.hosts[self.host_id]

    @property
    def unique_id(self) -> str | None:
        return self._attr_unique_id  # ScannerEntity would use the MAC, which a static host may not have

    @property
    def entity_registry_enabled_default(self) -> bool:
        return True  # chosen in the options, so wanted even when no other integration knows the MAC

    @property
    def is_connected(self) -> bool:
        return self._host["online"] if self._host["up"] is None else self._host["up"]

    @property
    def ip_address(self) -> str | None:
        return self._host["ip"]

    @property
    def hostname(self) -> str | None:
        return self._host["hostname"]
