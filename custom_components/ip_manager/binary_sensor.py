"""Router sync: on (a problem) while changes wait to be applied, or the last apply failed."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import IpManagerConfigEntry, IpManagerCoordinator
from .entity import IpManagerEntity


async def async_setup_entry(
    hass: HomeAssistant, entry: IpManagerConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    async_add_entities([SyncSensor(entry.runtime_data)])


class SyncSensor(IpManagerEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_translation_key = "sync"

    def __init__(self, coordinator: IpManagerCoordinator) -> None:
        super().__init__(coordinator, "sync")

    @property
    def _sync(self) -> dict[str, Any]:
        return self.coordinator.data.status["sync"]

    @property
    def is_on(self) -> bool | None:
        """As the Overview's Router sync: unknown without a router."""
        if not self._sync["router"]:
            return None
        return self._sync["pending"] > 0 or (self._sync["last"] or {}).get("result") == "failed"

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        last = self._sync["last"] or {}
        return {
            "pending_changes": self._sync["pending"],
            "last_result": last.get("result"),
            "last_run": last.get("started_at"),
            "last_error": last.get("error") or None,
        }
