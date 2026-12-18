"""Polls IP Manager once a minute: the status counts, the hosts and the traffic totals."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import ApiError, AuthError, IpManagerApi
from .const import CONF_HOSTS, DOMAIN, LOGGER, SCAN_INTERVAL

IpManagerConfigEntry = ConfigEntry["IpManagerCoordinator"]


@dataclass
class Data:
    status: dict[str, Any]  # GET /status: down, inbox, sync
    hosts: dict[int, dict[str, Any]]  # every host, by ID
    traffic: dict[str, Any] | None  # GET /traffic over 24 h; None while telemetry is off

    def bytes(self, host_id: int | None, key: str) -> int | None:
        """``rx`` or ``tx`` over 24 h of a host, or of the internet link when ``host_id`` is None."""
        if self.traffic is None:
            return None
        if host_id is None:
            return (self.traffic["wan"] or {}).get(key)
        return next((h[key] for h in self.traffic["hosts"] if h["id"] == host_id), 0)  # listed only with traffic


class IpManagerCoordinator(DataUpdateCoordinator[Data]):
    config_entry: IpManagerConfigEntry

    def __init__(self, hass: HomeAssistant, entry: IpManagerConfigEntry, api: IpManagerApi) -> None:
        super().__init__(hass, LOGGER, config_entry=entry, name=DOMAIN, update_interval=SCAN_INTERVAL)
        self.api = api

    async def _async_update_data(self) -> Data:
        try:
            status = await self.api.get("/status")
            hosts = await self.api.get("/hosts")
            traffic = await self.api.get("/traffic?range=24h")
        except AuthError as e:
            raise ConfigEntryAuthFailed(str(e)) from e
        except ApiError as e:
            raise UpdateFailed(str(e)) from e
        return Data(status, {h["id"]: h for h in hosts["hosts"]}, traffic if traffic.get("enabled") else None)

    def chosen(self) -> list[int]:
        """The hosts chosen in the options that still exist in IP Manager."""
        return [int(i) for i in self.config_entry.options.get(CONF_HOSTS, []) if int(i) in self.data.hosts]
