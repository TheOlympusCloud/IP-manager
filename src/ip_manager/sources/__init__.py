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
from ..sync import AdapterError, Lease, RouterAdapter, make_adapter


@dataclass(frozen=True)
class Device:
    ref: str  # stable ID within the source: the MAC for a lease, "qemu/101" for a Proxmox guest
    mac: str = ""
    ip: str = ""
    name: str = ""  # what the source calls it: the name a DHCP client asked for, the VM name
    label: str = ""  # where it was found, shown in the inbox: "VM 101 on pve1"
    dhcp: bool = False  # the device takes its address from DHCP, so it should become a reservation
    ipv6: str = ""  # an IPv6 address it has, if the source knows one


@dataclass
class Report:
    devices: list[Device]  # everything the source knows about right now
    seen: list[tuple[str, str]] = field(default_factory=list)  # (mac, ip) heard from just now
    prefixes: dict[str, str] | None = None  # the router's IPv6 /64 per interface, for tracked subnets


class SourceError(Exception):
    pass


class Source:
    def scan(self) -> Report:
        """Raises SourceError."""
        raise NotImplementedError


@dataclass(frozen=True)
class Kind:
    label: str
    enabled: Callable[[Settings], bool]  # the source is set up and turned on
    make: Callable[[Settings, RouterAdapter | None], Source]  # build it for a scan; may raise SourceError
    interval: str  # settings key: minutes between scheduled scans, 0 for on demand only
    tracks_removal: bool = False  # a device missing from a full report was deleted: flag its host
    reports_seen: bool = False  # its reports set "last seen", so a scan is when hosts go offline or come back


class RouterLeases(Source):
    """DHCP leases and the neighbour table, read through the router adapter."""

    def __init__(self, adapter: RouterAdapter):
        self.adapter = adapter

    def scan(self) -> Report:
        try:
            got = self.adapter.leases()
        except AdapterError as e:
            raise SourceError(str(e)) from e
        # One device per MAC, with its IPv4 lease and its first DHCPv6 lease.
        v4: dict[str, Lease] = {}
        v6: dict[str, Lease] = {}
        for x in got.leases:
            (v6 if ":" in x.ip else v4).setdefault(x.mac, x)
        devices = []
        for mac in dict.fromkeys([*v4, *v6]):
            a, b = v4.get(mac), v6.get(mac)
            name = (a and a.hostname) or (b and b.hostname) or ""
            devices.append(Device(mac, mac, a.ip if a else "", name, dhcp=True, ipv6=b.ip if b else ""))
        return Report(devices, got.seen, got.prefixes)


def _proxmox(settings: Settings, adapter: RouterAdapter | None) -> Source:
    from .proxmox import ProxmoxSource

    return ProxmoxSource.from_settings(settings)


# Keys are stored as hosts.source. When two sources report the same MAC, the inbox shows the first one's.
SOURCES: dict[str, Kind] = {
    "proxmox": Kind("Proxmox", lambda s: bool(s.get("proxmox.url")), _proxmox, "proxmox.interval", tracks_removal=True),
    "lease": Kind(
        "Router leases",
        lambda s: bool(s.get("leases.enabled") and s.get("router.host")),
        lambda s, adapter: RouterLeases(adapter or make_adapter(s)),
        "leases.interval",
        reports_seen=True,
    ),
}
