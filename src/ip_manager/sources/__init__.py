"""Import sources: anything that can list the devices on the network.

A source returns a ``Report``: the devices it knows about, and the addresses it
heard from just now. ``ip_manager.inbox`` turns unknown devices into pending
ones, flags hosts a source stopped reporting, and updates "last seen".
Sources register in ``SOURCES``; see docs/import-sources.md.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from ..db import Settings
from ..sync import AdapterError, RouterAdapter, make_adapter


@dataclass(frozen=True)
class Device:
    ref: str  # stable ID within the source: the MAC for a lease, "qemu/101" for a Proxmox guest
    mac: str = ""
    ip: str = ""
    name: str = ""  # what the source calls it: the name a DHCP client asked for, the VM name
    label: str = ""  # where it was found, shown in the inbox: "VM 101 on pve1"
    dhcp: bool = False  # the device takes its address from DHCP, so it should become a reservation


@dataclass
class Report:
    devices: list[Device]  # everything the source knows about right now
    seen: list[tuple[str, str]] = field(default_factory=list)  # (mac, ip) heard from just now


class SourceError(Exception):
    pass


class Source:
    def scan(self) -> Report:
        """Raises SourceError."""
        raise NotImplementedError


@dataclass(frozen=True)
class Kind:
    label: str
    make: Callable[[Settings, RouterAdapter | None], Source | None]  # None when the source is not set up
    interval: str  # settings key: minutes between scheduled scans, 0 for on demand only
    tracks_removal: bool = False  # a device missing from a full report was deleted: flag its host


class RouterLeases(Source):
    """DHCP leases and the neighbour table, read through the router adapter."""

    def __init__(self, adapter: RouterAdapter):
        self.adapter = adapter

    def scan(self) -> Report:
        try:
            got = self.adapter.leases()
        except AdapterError as e:
            raise SourceError(str(e)) from e
        return Report([Device(x.mac, x.mac, x.ip, x.hostname, dhcp=True) for x in got.leases], got.seen)


def _leases(settings: Settings, adapter: RouterAdapter | None) -> Source | None:
    if not settings.get("leases.enabled"):
        return None
    adapter = adapter or make_adapter(settings)
    return RouterLeases(adapter) if adapter else None


def _proxmox(settings: Settings, adapter: RouterAdapter | None) -> Source | None:
    if not settings.get("proxmox.url"):
        return None
    from .proxmox import ProxmoxSource

    return ProxmoxSource.from_settings(settings)


# Keys are stored as hosts.source. When two sources report the same MAC, the inbox shows the first one's.
SOURCES: dict[str, Kind] = {
    "proxmox": Kind("Proxmox", _proxmox, "proxmox.interval", tracks_removal=True),
    "lease": Kind("Router leases", _leases, "leases.interval"),
}
