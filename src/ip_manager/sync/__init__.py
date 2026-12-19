"""Router sync: what the router should have, what it has, and applying the difference.

The core is router-agnostic. It turns the inventory into ``Entry`` values
(DHCP reservations and DNS records), asks an adapter for the router's current
entries, diffs them and tells the adapter to apply. Adapters live in this
package and register in ``ADAPTERS``; see docs/adapters.md.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from .. import audit, notify
from .. import validation as val
from ..config import write_private
from ..db import Settings, now


@dataclass(frozen=True, order=True)
class Entry:
    # "reservation" (DHCP + DNS), "dns" (DNS only), "dns6" (an IPv6 DNS record) or "cname" (an alias of another name)
    kind: str
    name: str  # hostname for reservations, FQDN for DNS records and aliases
    ip: str  # "" for an alias
    mac: str = ""
    target: str = ""  # an alias's host, as an FQDN
    hostid: str = ""  # a reservation's IPv6 interface ID in hex, for DHCPv6 ("10" is ::10)
    leasetime: str = ""  # a reservation's lease time as dnsmasq takes it (12h, infinite); "" for the pool's
    options: str = ""  # a reservation's DHCP options, "code,value" items (3,10.0.10.254) separated by spaces
    boot: str = ""  # a reservation's network boot file, then ",<next server>" when another server has it


@dataclass
class RouterState:
    entries: list[Entry]  # entries IP Manager manages
    foreign: list[tuple[str, Entry]] = field(default_factory=list)  # (router id, entry) managed by someone else
    backup: str = ""  # the router's config as it is, saved before an apply
    uncommitted: bool = False  # the router has staged changes someone else has not saved
    managed: list[tuple[str, Entry]] = field(default_factory=list)  # (router id, entry) for ``entries``, if known
    records: list[tuple[str, tuple]] = field(default_factory=list)  # (router id, record) for the adapters in api.py


@dataclass(frozen=True)
class Lease:
    mac: str
    ip: str
    hostname: str = ""  # the name the device asked for, if any


@dataclass
class Leases:
    leases: list[Lease]  # IPv4 and, when asked for, DHCPv6 leases; a device with both has one of each
    seen: list[tuple[str, str]]  # (mac, ip) of devices the router has exchanged traffic with just now
    prefixes: dict[str, str] | None = None  # IPv6 /64 per router interface, when read with the leases


@dataclass(frozen=True)
class Counter:
    mac: str  # "" when the router does not know it
    ip: str
    rx: int  # bytes the device received (download) since the counter started
    tx: int  # bytes it sent (upload)


@dataclass(frozen=True)
class Station:
    """A device connected to one of the router's Wi-Fi access points."""

    mac: str
    ifname: str  # the access point's interface, e.g. phy1-ap0
    radio: str = ""  # its radio, e.g. phy1
    ssid: str = ""
    band: str = ""  # "2.4 GHz", "5 GHz", "6 GHz" or "" when unknown
    channel: int | None = None
    signal: int | None = None  # dBm, as the access point hears the device
    rx_rate: int | None = None  # kbit/s of the last frame the device received (download)
    tx_rate: int | None = None  # kbit/s of the last frame it sent (upload)
    connected: int | None = None  # seconds since it connected
    inactive: int | None = None  # milliseconds since the access point last heard from it


@dataclass(frozen=True)
class Peer:
    """A WireGuard peer set up on the router, with its tunnel addresses."""

    interface: str  # the router's WireGuard interface, e.g. wg0
    public_key: str
    name: str = ""  # its description on the router, when the adapter can read it
    ip: str = ""  # its IPv4 tunnel address: the first single address (a /32) it may use
    ipv6: str = ""  # the same for IPv6 (a /128)


@dataclass
class Traffic:
    counters: list[Counter]  # per device and address; they may start again from zero at any time
    wan: tuple[int, int] | None = None  # bytes received and sent on the internet link, if known
    boot: str = ""  # changes when the router restarts


class AdapterError(Exception):
    def __init__(self, message: str, changed: bool = False):
        super().__init__(message)
        self.changed = changed  # True if the router config may have been modified before the error


class Unsupported(AdapterError):
    """The router cannot do this (e.g. report traffic)."""


class RouterAdapter:
    """What every router adapter implements."""

    label = "Router"
    config_path = ""  # shown above the raw diff

    def test(self) -> str:
        """Connect and return a short description of the router, e.g. its firmware version."""
        raise NotImplementedError

    def read(self) -> RouterState:
        raise NotImplementedError

    def render(self, entries: list[Entry]) -> str:
        """The managed part of the router config, in the router's own syntax, for the diff view."""
        raise NotImplementedError

    def apply(self, state: RouterState, desired: list[Entry], remove: list[str], dry_run: bool) -> list[str]:
        """Make the managed entries equal ``desired`` and delete the foreign entries in ``remove``.

        Returns the steps taken, for the history. Raises AdapterError.
        """
        raise NotImplementedError

    def leases(self) -> Leases:
        """Current DHCP leases and the devices heard from just now. Feeds the inbox and "last seen"."""
        raise Unsupported(f"{self.label} cannot report DHCP leases")

    def traffic(self) -> Traffic:
        """Byte counters per device and for the internet link. Feeds the telemetry; see docs/telemetry.md."""
        raise Unsupported(f"{self.label} cannot report traffic per host")

    def prefixes(self) -> dict[str, str]:
        """The global IPv6 /64 each router interface has now, by interface name. Feeds tracked subnets."""
        raise Unsupported(f"{self.label} cannot report its IPv6 prefixes")

    def wifi(self) -> list[Station]:
        """The devices connected to the router's Wi-Fi now. Feeds the Wi-Fi view and "last seen"."""
        raise Unsupported(f"{self.label} cannot list its Wi-Fi clients")

    def wireguard(self) -> list[Peer]:
        """The WireGuard peers set up on the router, with a tunnel address. Feeds the inbox."""
        raise Unsupported(f"{self.label} cannot list WireGuard peers")

    def wake(self, mac: str, ip: str) -> str:
        """Send a Wake-on-LAN magic packet for ``mac`` on the network ``ip`` is in. Returns how it was sent."""
        raise Unsupported(f"{self.label} cannot send Wake-on-LAN packets")


def secret(s: Settings, key: str, default_name: str, env_name: str, what: str, env=None) -> str:
    """A router login's password, as ``Config.secret`` reads it. Raises AdapterError when there is none."""
    try:
        value, path = s.config.secret(key, default_name, env_name, env)
    except OSError as e:
        raise AdapterError(f"Cannot read {e.filename}: {e.strerror}") from e
    if not value:
        raise AdapterError(f"No {what}: put it in {path} (readable by the service only) or set {env_name}.")
    return value


def _openwrt(settings: Settings) -> RouterAdapter:
    from .openwrt import OpenWrtAdapter, OpenWrtUbusAdapter

    args = settings.get("telemetry.wan_interface"), settings.get("leases.ipv6")
    transport = settings.get("router.transport")
    if transport == "ubus":
        from .ubus import UbusTransport

        return OpenWrtUbusAdapter(UbusTransport.from_settings(settings), *args)
    if transport != "ssh":
        raise AdapterError(f"Unknown router transport {transport!r}: use ssh or ubus")
    from .ssh import SSHTransport

    return OpenWrtAdapter(SSHTransport.from_settings(settings), *args)


def _mikrotik(settings: Settings) -> RouterAdapter:
    from .api import RestAPI
    from .mikrotik import MikroTikAdapter

    return MikroTikAdapter(RestAPI.from_settings(settings, "/rest"), settings.get("domain"))


def _opnsense(settings: Settings) -> RouterAdapter:
    from .api import RestAPI
    from .opnsense import BACKENDS, OPNsenseAdapter

    dhcp = settings.get("router.opnsense_dhcp")
    if dhcp not in BACKENDS:
        raise AdapterError(f"Unknown OPNsense DHCP server {dhcp!r}: use {' or '.join(BACKENDS)}")
    return OPNsenseAdapter(RestAPI.from_settings(settings, "/api"), settings.get("domain"), dhcp)


# A reservation's fields that only some routers can write; see the capability table in docs/adapters.md.
EXTRAS = ("hostid", "leasetime", "options", "boot")

# Type: (label, factory, the reservation fields it cannot write and so leaves out)
ADAPTERS: dict[str, tuple[str, Callable[[Settings], RouterAdapter], tuple[str, ...]]] = {
    "openwrt": ("OpenWrt (UCI over SSH or ubus)", _openwrt, ()),
    "opnsense": ("OPNsense (REST API)", _opnsense, EXTRAS),
    "mikrotik": ("MikroTik RouterOS 7 (REST API)", _mikrotik, EXTRAS),
}


def make_adapter(settings: Settings) -> RouterAdapter | None:
    if not settings.get("router.host"):
        return None
    kind = settings.get("router.adapter")
    if kind not in ADAPTERS:
        raise AdapterError(f"Unknown router adapter {kind!r}")
    return ADAPTERS[kind][1](settings)


def _dhcp_options(x: Mapping) -> dict[str, str]:
    """A host's or a subnet's DHCP options by option code: the gateway and DNS fields, then the others."""
    out = {"3": f"3,{x['dhcp_gateway']}"} if x.get("dhcp_gateway") else {}
    if x.get("dhcp_dns"):
        out["6"] = f"6,{x['dhcp_dns']}"
    return out | {val.option_code(o): o for o in (x.get("dhcp_options") or "").split()}


def _effective(host: Mapping, subnet: Mapping) -> tuple[dict[str, tuple[str, bool]], dict[str, tuple[str, bool]]]:
    """What a reservation gets, as (value, from the subnet): its lease time, boot file and boot server by field,
    and its options by code. The host's own value wins, and an option it sets replaces the subnet's same code."""
    fields = {
        k: (host.get(k) or subnet.get(k) or "", not host.get(k)) for k in ("dhcp_lease", "dhcp_boot", "dhcp_server")
    }
    opts = {c: (o, True) for c, o in _dhcp_options(subnet).items()}
    return fields, opts | {c: (o, False) for c, o in _dhcp_options(host).items()}


def dhcp_extras(host: Mapping, subnet: Mapping) -> dict[str, str]:
    """A reservation's lease time, DHCP options and boot entry, as ``Entry`` fields."""
    fields, opts = _effective(host, subnet)
    boot, server = fields["dhcp_boot"][0], fields["dhcp_server"][0]
    return {
        "leasetime": fields["dhcp_lease"][0],
        "options": " ".join(o for o, _ in opts.values()),
        "boot": f"{boot},{server}" if boot and server else boot,
    }


def dhcp_rows(host: Mapping, subnet: Mapping) -> list[tuple[str, str, bool]]:
    """What a reservation gets from DHCP besides its address, for its page: (label, value, from the subnet)."""
    fields, opts = _effective(host, subnet)
    rows = [("Lease time", *fields["dhcp_lease"])]
    for code, (o, inherited) in opts.items():
        label = {"3": "Gateway", "6": "DNS servers"}.get(code, f"Option {code}")
        rows.append((label, o.partition(",")[2] or "none", inherited))
    rows += [("Boot file", *fields["dhcp_boot"]), ("Boot server", *fields["dhcp_server"])]
    return [r for r in rows if r[1]]


def desired_entries(hosts: list[Mapping], domain: str, subnets: Mapping[int, Mapping]) -> list[Entry]:
    """A host's IPv6 record needs its subnet's prefix; a reservation's ``hostid`` does not, so DHCPv6
    keeps handing out the same interface ID while a tracked prefix is unknown. ``subnets`` (by id) give
    the defaults of their reservations' DHCP options."""
    out = []
    for h in hosts:
        fqdn = f"{h['hostname']}.{domain}"
        if h["type"] == "reservation":
            hostid = val.hostid(h["ipv6"]) if h.get("ipv6") else ""
            extras = dhcp_extras(h, subnets.get(h.get("subnet_id"), {}))
            out.append(Entry("reservation", h["hostname"], h["ip"], h["mac"], hostid=hostid, **extras))
        else:
            out.append(Entry("dns", fqdn, h["ip"]))
        if h.get("ipv6_address"):
            out.append(Entry("dns6", fqdn, h["ipv6_address"]))
        out += [Entry("cname", f"{a}.{domain}", "", target=fqdn) for a in (h.get("aliases") or "").split(",") if a]
    return sorted(out)


@dataclass
class Change:
    op: str  # add, remove, change
    old: Entry | None
    new: Entry | None

    @property
    def entry(self) -> Entry:
        return self.new or self.old


def diff(current: list[Entry], desired: list[Entry]) -> list[Change]:
    cur = {(e.kind, e.name): e for e in current}
    want = {(e.kind, e.name): e for e in desired}
    out = []
    for key in sorted(cur.keys() | want.keys(), key=lambda k: (k[1], k[0])):
        a, b = cur.get(key), want.get(key)
        if a == b:
            continue
        out.append(Change("add" if a is None else "remove" if b is None else "change", a, b))
    return out


def conflicts(
    foreign: list[tuple[str, Entry]], desired: list[Entry], full_names: bool = False
) -> list[tuple[str, Entry, Entry]]:
    """Foreign router entries that claim a hostname or alias a managed entry needs, or a foreign
    reservation that hands out a managed IP or matches a managed MAC. A foreign DNS
    record that only shares an IP is an alias, not a clash. A router answers a hostname under any
    domain, so names clash by their first label; with ``full_names`` (a DNS server) only whole names do."""

    def key(name: str) -> str:
        return name.lower() if full_names else name.split(".")[0].lower()

    out = []
    for rid, f in foreign:
        for d in desired:
            same_name = key(f.name) == key(d.name)
            if same_name or (f.kind == "reservation" and ((f.ip and f.ip == d.ip) or (f.mac and f.mac == d.mac))):
                out.append((rid, f, d))
                break
    return out


def fingerprint(entries: list[Entry], clashes: list[tuple[str, Entry, Entry]] = ()) -> str:
    """What an apply would do: the desired entries and the router entries it would remove."""
    data = [[asdict(e) for e in sorted(entries)], sorted(rid for rid, _, _ in clashes)]
    return hashlib.sha256(json.dumps(data).encode()).hexdigest()[:16]


def raw_diff(adapter: RouterAdapter, current: list[Entry], desired: list[Entry]) -> list[tuple[str, str]]:
    """Unified diff of the rendered config as (kind, line) pairs: kind is add, del or ctx."""
    a, b = adapter.render(current).splitlines(), adapter.render(desired).splitlines()
    out = []
    for line in difflib.unified_diff(a, b, lineterm="", n=2):
        if line.startswith(("---", "+++")):
            continue
        if line.startswith("@@"):
            out.append(("hunk", line))
        else:
            out.append(({"+": "add", "-": "del"}.get(line[:1], "ctx"), line[1:]))
    return out


_lock = threading.Lock()


@dataclass
class Preview:
    changes: list[Change]
    conflicts: list[tuple[str, Entry, Entry]]
    diff: list[tuple[str, str]]
    fingerprint: str
    uncommitted: bool


class Syncer:
    """Syncs the inventory to the router. ``DnsSyncer`` does the same for a DNS server; their runs share
    the history table, told apart by ``target``."""

    target = "router"
    place = "the router"  # in messages
    missing = "No router is connected. Add one in Settings."
    backup_name = "dhcp"
    full_names = False  # see conflicts

    def __init__(self, con, settings: Settings, adapter: RouterAdapter | None = None):
        from ..inventory import Inventory

        self.con = con
        self.settings = settings
        self.inventory = Inventory(con)
        self._adapter = adapter

    @property
    def adapter(self) -> RouterAdapter | None:
        if self._adapter is None:
            self._adapter = make_adapter(self.settings)
        return self._adapter

    def router_name(self) -> str:
        return self.settings.get("router.name") or self.settings.get("router.host") or "router"

    def desired(self) -> list[Entry]:
        subnets = {s["id"]: s for s in self.inventory.subnets()}
        entries = desired_entries(self.inventory.hosts(), self.settings.get("domain"), subnets)
        unwritten = ADAPTERS.get(self.settings.get("router.adapter"), ("", None, ()))[2]
        return [replace(e, **dict.fromkeys(unwritten, "")) for e in entries] if unwritten else entries

    def refresh_prefixes(self) -> None:
        """Read the router's IPv6 prefixes into the tracked subnets, if there are any. Raises AdapterError."""
        if any(s["ipv6_mode"] == "tracked" for s in self.inventory.subnets()):
            try:
                self.inventory.track_prefixes(self.adapter.prefixes())
            except AdapterError as e:
                raise AdapterError(f"Reading the router's IPv6 prefixes failed: {e}") from e

    def last_run(self, kinds: tuple[str, ...] = ("applied", "no_changes", "failed")) -> dict | None:
        marks = ",".join("?" * len(kinds))
        row = self.con.execute(
            f"SELECT * FROM sync_runs WHERE target = ? AND result IN ({marks}) ORDER BY id DESC LIMIT 1",  # noqa: S608
            (self.target, *kinds),
        ).fetchone()
        return dict(row) if row else None

    def pending(self) -> list[Change]:
        """Changes since the last successful apply, without contacting the router."""
        last = self.last_run(("applied", "no_changes"))
        applied = [Entry(**e) for e in json.loads(last["entries"])] if last else []
        return diff(applied, self.desired())

    def preview(self) -> Preview:
        """Compare with the router's live state. Raises AdapterError."""
        self._require_ready()
        self.refresh_prefixes()
        state = self.adapter.read()
        desired = self.desired()
        clash = conflicts(state.foreign, desired, self.full_names)
        return Preview(
            diff(state.entries, desired),
            clash,
            raw_diff(self.adapter, state.entries, desired),
            fingerprint(desired, clash),
            state.uncommitted,
        )

    def _require_ready(self) -> None:
        if not self.settings.get("domain"):
            raise AdapterError("Set the home domain in Settings first.")
        if self.adapter is None:
            raise AdapterError(self.missing)

    def run(self, actor: str, dry_run: bool, adopt: bool = False, expect: str | None = None) -> int:
        """Dry-run or apply, record it in the history and return the run id."""
        if not _lock.acquire(blocking=False):
            raise AdapterError("Another sync is running. Try again in a moment.")
        try:
            return self._run(actor, dry_run, adopt, expect)
        finally:
            _lock.release()

    def _run(self, actor: str, dry_run: bool, adopt: bool, expect: str | None) -> int:
        started, t0 = now(), time.monotonic()
        steps: list[str] = []
        changes: list[Change] = []
        raw: list[tuple[str, str]] = []
        desired: list[Entry] = []
        backup = ""
        error = ""
        try:
            self._require_ready()
            self.refresh_prefixes()
            desired = self.desired()
            state = self.adapter.read()
            changes = diff(state.entries, desired)
            raw = raw_diff(self.adapter, state.entries, desired)
            clash = conflicts(state.foreign, desired, self.full_names)
            if expect and expect != fingerprint(desired, clash):
                raise AdapterError(
                    f"The inventory or {self.place} changed since you opened this page. Review the changes again."
                )
            if clash and not adopt:
                names = ", ".join(sorted({f.name for _, f, _ in clash}))
                raise AdapterError(
                    f"{self.place[0].upper()}{self.place[1:]} has entries IP Manager does not manage that clash with "
                    f"the inventory: {names}. Remove them on {self.place}, or apply with “replace clashing entries”."
                )
            remove = [rid for rid, _, _ in clash]
            changes += [Change("remove", f, None) for _, f, _ in clash]
            if not changes:
                result = "dry_run" if dry_run else "no_changes"
                steps.append(f"Nothing to change; {self.place} was left as it is")
            else:
                if not dry_run:
                    backup = self._save_backup(state.backup)
                    steps.append(f"Backed up {self.place} config to {backup}")
                steps += self.adapter.apply(state, desired, remove, dry_run)
                result = "dry_run" if dry_run else "applied"
        except AdapterError as e:
            result, error = "failed", str(e)
            if not e.changed:
                error += f" · nothing was changed on {self.place}"
        run_id = self._record(started, t0, actor, dry_run, result, changes, raw, steps, desired, backup, error)
        if not dry_run:
            router = self.router_name()
            summary = {
                "applied": f"Applied {len(changes)} change{'s' if len(changes) != 1 else ''} to {router}",
                "no_changes": f"Synced {router}: nothing to change",
                "failed": f"Apply to {router} failed",
            }[result]
            after = {"run": run_id, "result": result, "changes": len(changes), "error": error}
            audit.record(self.con, "sync", "apply", router, summary, after=after, actor=actor)
        if result == "failed":
            router = self.router_name()
            what = "Dry run" if dry_run else "Apply"
            body = f"{what} started by {actor}: {error}"
            data = {"run": run_id, "router": router, "dry_run": dry_run, "actor": actor, "error": error}
            msg = notify.Message(
                "sync_failed", f"Sync with {router} failed", body, f"sync:{router}", high=True, data=data
            )
            notify.emit(self.con, self.settings, msg)
        return run_id

    def _save_backup(self, text: str) -> str:
        path = Path(self.settings.get("data_dir")).resolve() / "backups"
        path /= f"{self.backup_name}-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.conf"
        write_private(path, text)
        return str(path)

    def _record(self, started, t0, actor, dry_run, result, changes, raw, steps, desired, backup, error) -> int:
        summary = [
            {"op": c.op, "old": asdict(c.old) if c.old else None, "new": asdict(c.new) if c.new else None}
            for c in changes
        ]
        router = self.router_name()
        with self.con:
            return self.con.execute(
                "INSERT INTO sync_runs (target, router, kind, result, actor, started_at, duration, changes, summary,"
                " diff, steps, entries, backup, error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    self.target,
                    router,
                    "dry_run" if dry_run else "apply",
                    result,
                    actor,
                    started,
                    round(time.monotonic() - t0, 1),
                    len(changes),
                    json.dumps(summary),
                    json.dumps(raw),
                    json.dumps(steps),
                    json.dumps([asdict(e) for e in desired]) if result in ("applied", "no_changes") else None,
                    backup,
                    error,
                ),
            ).lastrowid


class DnsSyncer(Syncer):
    """Syncs the inventory's DNS names to a DNS server (Pi-hole, AdGuard Home), for networks where the
    router hands out the addresses and another server answers the names. See docs/dns-servers.md."""

    target = "dns"
    place = "the DNS server"
    missing = "No DNS server is set up. Add one in Settings."
    backup_name = "dns"
    full_names = True

    @property
    def adapter(self) -> RouterAdapter | None:
        if self._adapter is None:
            from .dns import make_dns_adapter

            self._adapter = make_dns_adapter(self.settings)
        return self._adapter

    def router_name(self) -> str:
        from .dns import server_name

        return server_name(self.settings)

    def desired(self) -> list[Entry]:
        """The router's entries as DNS records: a reservation is an A record of its full name."""
        domain = self.settings.get("domain")
        subnets = {s["id"]: s for s in self.inventory.subnets()}
        entries = desired_entries(self.inventory.hosts(), domain, subnets)
        return sorted(Entry("dns", f"{e.name}.{domain}", e.ip) if e.kind == "reservation" else e for e in entries)

    def refresh_prefixes(self) -> None:
        """A DNS server has no IPv6 prefixes: AAAA records use the prefixes last read from the router."""
