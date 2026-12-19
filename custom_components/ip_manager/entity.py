"""Base entity: one device for IP Manager itself and one per chosen host."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import IpManagerCoordinator


def device_id(entry_id: str, host_id: int | None = None) -> tuple[str, str]:
    return (DOMAIN, entry_id if host_id is None else f"{entry_id}_{host_id}")


class IpManagerEntity(CoordinatorEntity[IpManagerCoordinator]):
    _attr_has_entity_name = True

    def __init__(self, coordinator: IpManagerCoordinator, key: str, host_id: int | None = None) -> None:
        super().__init__(coordinator)
        entry_id = coordinator.config_entry.entry_id
        self.host_id = host_id
        self._attr_unique_id = f"{entry_id}_{key}" if host_id is None else f"{entry_id}_{host_id}_{key}"
        self._attr_device_info = DeviceInfo(identifiers={device_id(entry_id, host_id)})

    @property
    def available(self) -> bool:
        """Unavailable once the host is deleted in IP Manager."""
        return super().available and (self.host_id is None or self.host_id in self.coordinator.data.hosts)
