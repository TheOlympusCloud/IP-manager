"""Hosts down, devices in the inbox, and traffic over the last 24 hours for the internet link and each chosen host."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import UnitOfInformation
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import Data, IpManagerConfigEntry, IpManagerCoordinator
from .entity import IpManagerEntity


@dataclass(frozen=True, kw_only=True)
class IpManagerSensorDescription(SensorEntityDescription):
    value: Callable[[Data, int | None], int | None]  # from the data and the host ID (None: not a host's)


def _bytes(key: str, direction: str) -> IpManagerSensorDescription:
    return IpManagerSensorDescription(
        key=key,
        translation_key=key,
        device_class=SensorDeviceClass.DATA_SIZE,
        state_class=SensorStateClass.MEASUREMENT,  # a moving 24 h total, not a counter
        native_unit_of_measurement=UnitOfInformation.BYTES,
        suggested_unit_of_measurement=UnitOfInformation.GIGABYTES,
        suggested_display_precision=2,
        value=lambda data, host_id: data.bytes(host_id, direction),
    )


def _count(key: str) -> IpManagerSensorDescription:
    return IpManagerSensorDescription(
        key=key, translation_key=key, state_class=SensorStateClass.MEASUREMENT, value=lambda d, _: d.status[key]
    )


COUNTS = (_count("down"), _count("inbox"))
WAN = (_bytes("wan_rx", "rx"), _bytes("wan_tx", "tx"))
HOST = (_bytes("rx", "rx"), _bytes("tx", "tx"))


async def async_setup_entry(
    hass: HomeAssistant, entry: IpManagerConfigEntry, async_add_entities: AddConfigEntryEntitiesCallback
) -> None:
    coordinator = entry.runtime_data
    entities = [IpManagerSensor(coordinator, d) for d in COUNTS]
    if coordinator.data.traffic is not None:  # telemetry is on in IP Manager
        entities += [IpManagerSensor(coordinator, d) for d in WAN]
        entities += [IpManagerSensor(coordinator, d, h) for h in coordinator.chosen() for d in HOST]
    async_add_entities(entities)


class IpManagerSensor(IpManagerEntity, SensorEntity):
    entity_description: IpManagerSensorDescription

    def __init__(
        self, coordinator: IpManagerCoordinator, description: IpManagerSensorDescription, host_id: int | None = None
    ) -> None:
        super().__init__(coordinator, description.key, host_id)
        self.entity_description = description

    @property
    def native_value(self) -> int | None:
        return self.entity_description.value(self.coordinator.data, self.host_id)
