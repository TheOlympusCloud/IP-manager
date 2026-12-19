"""Import sources: anything that can list the devices on the network.

A source returns a ``Report``: the devices it knows about, and the addresses it
heard from just now. ``ip_manager.inbox`` turns unknown devices into pending
ones, flags hosts a source stopped reporting, and updates "last seen".
Sources register in ``SOURCES``; see docs/import-sources.md.
"""

from __future__ import annotations

import ipaddress
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from .. import validation as val
from ..db import Settings
from ..sync import AdapterError, Lease, RouterAdapter, Station, make_adapter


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
    wifi: list[Station] | None = None  # the router's Wi-Fi clients now, when read
    wifi_error: str = ""  # why reading them failed
    runs_on: dict[str, str] | None = None  # the machine each device runs on, by ref: a Proxmox guest's node
    seen_ips: dict[str, str] = field(default_factory=dict)  # IPv4 address: when it was last heard from (ISO)


class SourceError(Exception):
    pass


TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{8,512}")  # what an API key may hold; nothing that breaks a header


def secret(
    settings: Settings, key: str, default_name: str, env_name: str, env: Mapping[str, str] | None = None
) -> tuple[str, Path]:
    """An API key or token, as ``Config.secret`` reads it, that can go in a header."""
    env = os.environ if env is None else env
    try:
        value, path = settings.config.secret(key, default_name, env_name, env)
    except OSError as e:
        raise SourceError(f"Cannot read {e.filename}: {e.strerror}") from e
    if value and not TOKEN.fullmatch(value):
        raise SourceError(f"The secret in {env_name if env.get(env_name) else path} has unexpected characters.")
    return value, path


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
    """DHCP leases and the neighbour table, read through the router adapter; with ``wifi``, also the
    Wi-Fi clients. A failed Wi-Fi read is reported and does not fail the scan."""

    def __init__(self, adapter: RouterAdapter, wifi: bool = False):
        self.adapter = adapter
        self.wifi = wifi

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
        report = Report(devices, got.seen, got.prefixes)
        if self.wifi:
            try:
                report.wifi = self.adapter.wifi()
            except AdapterError as e:
                report.wifi_error = str(e)
            else:  # an access point drops a device it has not heard from in a few minutes
                report.seen = [*report.seen, *((st.mac, "") for st in report.wifi)]
        return report


class WireGuardPeers(Source):
    """The router's WireGuard peers, each with its tunnel address, read through the router adapter."""

    def __init__(self, adapter: RouterAdapter):
        self.adapter = adapter

    def scan(self) -> Report:
        try:
            peers = self.adapter.wireguard()
        except AdapterError as e:
            raise SourceError(str(e)) from e
        return Report(
            [
                Device(p.public_key, ip=p.ip, name=p.name, label=f"WireGuard peer on {p.interface}", ipv6=p.ipv6)
                for p in peers
            ]
        )


class DnsQueryLog(Source):
    """The DNS server's query log: when each client last asked for a name, for "last seen", and the
    clients that no host and no other source has, with the name the server knows them by."""

    def __init__(self, adapter, since: float, settings: Settings, label: str):
        self.adapter, self.since, self.settings, self.label = adapter, since, settings, label

    def scan(self) -> Report:
        try:
            got = self.adapter.queries(self.since)
        except AdapterError as e:
            raise SourceError(str(e)) from e
        latest: dict[str, tuple[float, str]] = {}
        for q in got:
            if ":" not in q.ip:  # hosts have one IPv4 address; an IPv6 client is not matched to them
                at, name = latest.get(q.ip, (0.0, ""))
                latest[q.ip] = (max(at, q.at), name or q.name)
        con = self.settings.con
        known = {
            r[0]
            for r in con.execute(
                "SELECT ip FROM hosts UNION SELECT ip FROM discoveries WHERE source != 'dnslog' AND ip != ''"
            )
        }
        nets = [val.network(s) for s in con.execute("SELECT cidr FROM subnets")]
        devices = []
        for ip, (_, name) in latest.items():
            try:
                addr = ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if ip in known or not any(addr in n and addr not in (n.network_address, n.broadcast_address) for n in nets):
                continue
            short = "" if name == ip else name.split(".")[0]  # Pi-hole names a client its rDNS name, or none
            devices.append(Device(ip, ip=ip, name=short, label=f"Asks {self.label} for names"))
        seen = {ip: datetime.fromtimestamp(at, UTC).isoformat(timespec="seconds") for ip, (at, _) in latest.items()}
        return Report(devices, seen_ips=seen)


def _dnslog(settings: Settings, adapter: RouterAdapter | None) -> Source:
    from ..sync.dns import make_dns_adapter, server_name

    # Back as far as the interval (or the offline time, when scanned on demand), plus a minute of overlap.
    minutes = settings.get("dns.interval") or settings.get("offline_after")
    since = time.time() - 60 * (minutes + 1)
    return DnsQueryLog(make_dns_adapter(settings), since, settings, server_name(settings))


def _proxmox(settings: Settings, adapter: RouterAdapter | None) -> Source:
    from .proxmox import ProxmoxSource

    return ProxmoxSource.from_settings(settings)


def _docker(settings: Settings, adapter: RouterAdapter | None) -> Source:
    from .docker import DockerSource

    return DockerSource.from_settings(settings)


def _discovery(settings: Settings, adapter: RouterAdapter | None) -> Source:
    from .discovery import DiscoverySource

    return DiscoverySource(settings)


def _tailscale(settings: Settings, adapter: RouterAdapter | None) -> Source:
    from .tailscale import TailscaleSource

    return TailscaleSource.from_settings(settings)


# Keys are stored as hosts.source. When two sources report the same MAC, the inbox shows the first one's.
SOURCES: dict[str, Kind] = {
    "proxmox": Kind("Proxmox", lambda s: bool(s.get("proxmox.url")), _proxmox, "proxmox.interval", tracks_removal=True),
    "lease": Kind(
        "Router leases",
        lambda s: bool(s.get("leases.enabled") and s.get("router.host")),
        lambda s, adapter: RouterLeases(adapter or make_adapter(s), s.get("wifi.enabled")),
        "leases.interval",
        reports_seen=True,
    ),
    "docker": Kind("Docker", lambda s: bool(s.get("docker.url")), _docker, "docker.interval", tracks_removal=True),
    "tailscale": Kind(
        "Tailscale", lambda s: bool(s.get("tailscale.enabled")), _tailscale, "tailscale.interval", tracks_removal=True
    ),
    "wireguard": Kind(
        "WireGuard peers",
        lambda s: bool(s.get("wireguard.enabled") and s.get("router.host")),
        lambda s, adapter: WireGuardPeers(adapter or make_adapter(s)),
        "wireguard.interval",
        tracks_removal=True,
    ),
    "discovery": Kind("mDNS and SSDP", lambda s: bool(s.get("discovery.enabled")), _discovery, "discovery.interval"),
    "dnslog": Kind(
        "DNS query log",
        lambda s: bool(s.get("dns.querylog") and s.get("dns.url")),
        _dnslog,
        "dns.interval",
        reports_seen=True,
    ),
}
