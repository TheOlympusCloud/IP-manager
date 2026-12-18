"""IP Manager: hosts as device trackers, traffic, inbox and uptime counts, and the router sync state."""

from __future__ import annotations

from homeassistant.const import CONF_TOKEN, CONF_URL, CONF_VERIFY_SSL, Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import IpManagerApi
from .coordinator import IpManagerConfigEntry, IpManagerCoordinator
from .entity import device_id

PLATFORMS = [Platform.BINARY_SENSOR, Platform.DEVICE_TRACKER, Platform.SENSOR]


async def async_setup_entry(hass: HomeAssistant, entry: IpManagerConfigEntry) -> bool:
    session = async_get_clientsession(hass, entry.data[CONF_VERIFY_SSL])
    coordinator = IpManagerCoordinator(hass, entry, IpManagerApi(session, entry.data[CONF_URL], entry.data[CONF_TOKEN]))
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator
    _update_devices(hass, entry, coordinator)
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: IpManagerConfigEntry) -> bool:
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


def _update_devices(hass: HomeAssistant, entry: IpManagerConfigEntry, coordinator: IpManagerCoordinator) -> None:
    """Add a device for each chosen host, before the platforms, so its tracker finds it by MAC; drop the devices
    and entities of hosts no longer chosen."""
    url, chosen = entry.data[CONF_URL], coordinator.chosen()
    devices = dr.async_get(hass)
    service = devices.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={device_id(entry.entry_id)},
        name="IP Manager",
        entry_type=dr.DeviceEntryType.SERVICE,
        configuration_url=url,
    )
    for host_id in chosen:
        host = coordinator.data.hosts[host_id]
        devices.async_get_or_create(
            config_entry_id=entry.entry_id,
            identifiers={device_id(entry.entry_id, host_id)},
            connections={(dr.CONNECTION_NETWORK_MAC, host["mac"])} if host["mac"] else set(),
            name=host["hostname"],
            configuration_url=f"{url}/hosts/{host_id}",
            via_device_id=service.id,
        )
    keep = {device_id(entry.entry_id)} | {device_id(entry.entry_id, i) for i in chosen}
    for device in dr.async_entries_for_config_entry(devices, entry.entry_id):
        if not device.identifiers & keep:
            devices.async_remove_device(device.id)  # a device belongs to one config entry, so this one is ours
    entities = er.async_get(hass)
    for entity in er.async_entries_for_config_entry(entities, entry.entry_id):
        head = entity.unique_id.removeprefix(f"{entry.entry_id}_").partition("_")[0]
        if head.isdigit() and int(head) not in chosen:  # a host's entity, see IpManagerEntity
            entities.async_remove(entity.entity_id)
