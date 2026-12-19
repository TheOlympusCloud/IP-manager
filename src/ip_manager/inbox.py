"""The inbox: devices that import sources found and the inventory does not have yet.

``scan`` runs the sources and hands each report to ``Inbox.record``, which:

- keeps unknown devices as pending until they are approved, merged or ignored
  (an ignored device stays ignored when it shows up again);
- drops pending devices the source no longer reports;
- flags hosts that a removal-tracking source (Proxmox) stopped reporting,
  without ever deleting or changing them;
- sets "last seen" on hosts the router heard from, or that asked the DNS server for a name.

A device is known when a host has its source reference or its MAC address. ``scan`` also
sends the notifications for new devices and for hosts that went offline or came back.
"""

from __future__ import annotations

import ipaddress
import logging
import sqlite3
import threading
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import audit, db, devices, notify, sources, wifi
from . import validation as val
from .config import Config
from .db import Settings, now
from .inventory import Inventory
from .notify import Message
from .sources import Device, Report, SourceError, discovery
from .sync import AdapterError, RouterAdapter

log = logging.getLogger(__name__)
_lock = threading.Lock()


def _label(d: Mapping) -> str:
    return d["name"] or d["mac"] or d["ref"]


def _tracks_removal(source: str) -> bool:
    kind = sources.SOURCES.get(source)
    return bool(kind and kind.tracks_removal)


def subnet_of(ip: str, subnets: list[dict], ipv6: str = "") -> dict | None:
    """Where a device goes: the network of its IPv4 address ``ip`` (``val.subnet_of``), or, when it has none, the
    subnet whose IPv6 prefix holds ``ipv6``."""
    try:
        ipaddress.IPv4Address(ip)
        return val.subnet_of(ip, subnets)
    except ValueError:
        pass
    try:
        addr6 = ipaddress.IPv6Address(ipv6)
    except ValueError:
        return None
    return next((s for s in subnets if s["ipv6_prefix"] and addr6 in ipaddress.IPv6Network(s["ipv6_prefix"])), None)


def _suggest_ipv6(d: Mapping, subnet: dict | None, hosts: list[dict]) -> str:
    """The interface ID of the device's IPv6 address, if that is in the subnet's prefix and free there."""
    if not (subnet and subnet["ipv6_prefix"] and d.get("ipv6")):
        return ""
    addr = ipaddress.IPv6Address(d["ipv6"])
    if addr not in ipaddress.IPv6Network(subnet["ipv6_prefix"]):
        return ""
    iid = str(ipaddress.IPv6Address(int(addr) & ((1 << val.IID_BITS) - 1)))
    return "" if any(h["subnet_id"] == subnet["id"] and h["ipv6"] == iid for h in hosts) else iid


def mark_online(hosts: list[dict], minutes: int, at: datetime | None = None) -> list[dict]:
    """Set ``online`` on each host: heard from within ``minutes`` before ``at`` (default now)."""
    since = ((at or datetime.now(UTC)) - timedelta(minutes=minutes)).isoformat(timespec="seconds")
    for h in hosts:
        h["online"] = bool(h["last_seen"] and h["last_seen"] >= since)  # same ISO format, so strings compare
    return hosts


def suggest(d: Mapping, subnets: list[dict], hosts: list[dict]) -> dict:
    """What Approve saves for a pending device, and whether it can be saved as is.

    The device keeps its own address when that is free and outside the DHCP pool; otherwise
    it gets the next free one. It becomes a reservation when it takes its address from DHCP or
    has to move, and has a MAC to reserve for. Its guessed type (``kind``), if any, becomes a tag.
    """
    base = val.suggest_hostname(d["name"]) or ("device-" + d["mac"].replace(":", "")[-4:] if d["mac"] else "device")
    names = {h["hostname"] for h in hosts} | {a for h in hosts for a in val.split_aliases(h.get("aliases"))}
    hostname, n = base, 2
    while hostname in names:
        hostname, n = f"{base[:59]}-{n}", n + 1
    subnet = subnet_of(d["ip"], subnets, d.get("ipv6", ""))
    ip, moved = "", False
    if subnet:
        used = {h["ip"] for h in hosts}
        system, pools = val.reserved(subnet, subnets)
        if (
            not d["ip"]  # found only by its IPv6 address
            or d["ip"] in used
            or int(ipaddress.IPv4Address(d["ip"])) in system
            or any(val.in_pool(s, d["ip"]) for s in pools)
        ):
            ip, moved = val.next_free(subnet, used, subnets) or "", True
        else:
            ip = d["ip"]
    form = {
        "hostname": hostname,
        "subnet_id": subnet["id"] if subnet else "",
        "ip": ip,
        "ipv6": _suggest_ipv6(d, subnet, hosts),
        "type": "reservation" if d["mac"] and (d["dhcp"] or moved) else "static",
        "mac": d["mac"],
        "tags": d.get("kind", ""),
    }
    _, problems = val.validate_host(form, {s["id"]: s for s in subnets}, hosts)
    duplicate = next((h for h in hosts if h["hostname"] == base), None)
    return {**form, "duplicate": duplicate, "problems": problems, "ok": not val.errors(problems)}


class Inbox:
    def __init__(self, con: sqlite3.Connection):
        self.con = con
        self.inv = Inventory(con)

    def record(self, source: str, report: Report, ts: str | None = None) -> list[Device]:
        """Store one successful scan of ``source``. Returns the devices that are new in the inbox."""
        ts = ts or now()
        if report.prefixes is not None:
            self.inv.track_prefixes(report.prefixes)
        tracks = _tracks_removal(source)
        hosts = [dict(r) for r in self.con.execute("SELECT id, mac, source_ref FROM hosts")]
        by_ref: dict[str, list[dict]] = {}
        for h in hosts:
            if h["source_ref"]:
                by_ref.setdefault(h["source_ref"], []).append(h)
        by_mac = {h["mac"]: h for h in hosts if h["mac"]}
        before = {r[0] for r in self.con.execute("SELECT ref FROM discoveries WHERE source = ?", (source,))}
        reported = {f"{source}:{d.ref}" for d in report.devices}
        confirmed: set[int] = set()  # linked hosts this report shows are still there
        waiting: set[str] = set()
        new: list[Device] = []
        with self.con:
            for d in report.devices:
                ref = f"{source}:{d.ref}"
                # Proxmox gives a new guest the ID of a deleted one, so a host linked to this ID is only this
                # device if their MACs agree. A device without a MAC (its node is down) keeps the link.
                same = [h for h in by_ref.get(ref, []) if not (d.mac and h["mac"] and h["mac"] != d.mac)]
                host = same[0] if same else by_mac.get(d.mac)
                if host:
                    linked = host["source_ref"]
                    # Link it, note that it is back, or follow it to a new ID when its old one is gone
                    # (a guest restored from a backup under another ID keeps its MAC).
                    if tracks and (linked in ("", ref) or (linked.startswith(source + ":") and linked not in reported)):
                        self.con.execute(
                            "UPDATE hosts SET source_ref = ?, missing_since = NULL WHERE id = ?", (ref, host["id"])
                        )
                        host["source_ref"] = ref
                    if host["source_ref"] == ref:
                        confirmed.add(host["id"])
                    self.con.execute("DELETE FROM discoveries WHERE source = ? AND ref = ?", (source, d.ref))
                    continue
                if d.ref not in before:
                    new.append(d)
                waiting.add(d.ref)
                # A failed lookup (a Proxmox node that is down) reports no MAC or IP: keep the last known ones.
                self.con.execute(
                    "INSERT INTO discoveries (source, ref, mac, ip, ipv6, name, label, dhcp, first_seen, last_seen)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (source, ref) DO UPDATE SET"
                    " mac = COALESCE(NULLIF(excluded.mac, ''), mac), ip = COALESCE(NULLIF(excluded.ip, ''), ip),"
                    " ipv6 = COALESCE(NULLIF(excluded.ipv6, ''), ipv6), name = excluded.name,"
                    " label = excluded.label, dhcp = excluded.dhcp, last_seen = excluded.last_seen",
                    (source, d.ref, d.mac, d.ip, d.ipv6, d.name, d.label, d.dhcp, ts, ts),
                )
            for (ref,) in self.con.execute(
                "SELECT ref FROM discoveries WHERE source = ? AND status = 'pending'", (source,)
            ).fetchall():
                if ref not in waiting:
                    self.con.execute("DELETE FROM discoveries WHERE source = ? AND ref = ?", (source, ref))
            if tracks:
                for h in hosts:
                    if h["source_ref"].startswith(source + ":") and h["id"] not in confirmed:
                        self.con.execute(
                            "UPDATE hosts SET missing_since = ? WHERE id = ? AND missing_since IS NULL", (ts, h["id"])
                        )
            for mac, ip in report.seen:
                self.con.execute("UPDATE hosts SET last_seen = ? WHERE mac = ?", (ts, mac))
                if ip:  # "" for a Wi-Fi client, known by its MAC only
                    self.con.execute("UPDATE hosts SET last_seen = ? WHERE mac IS NULL AND ip = ?", (ts, ip))
                self.con.execute("UPDATE discoveries SET last_seen = ? WHERE mac = ?", (ts, mac))
            for ip, at in report.seen_ips.items():  # never back in time: the router may have heard it later
                self.con.execute(
                    "UPDATE hosts SET last_seen = ? WHERE ip = ? AND (last_seen IS NULL OR last_seen < ?)", (at, ip, at)
                )
        return new

    def grouped(self, status: str) -> list[dict]:
        """Rows with ``status``, one per MAC: the row from the first source in SOURCES wins, and a
        missing address or DHCP hint is taken from the others."""
        order = list(sources.SOURCES)
        rows = [dict(r) for r in self.con.execute("SELECT * FROM discoveries WHERE status = ?", (status,))]
        rows.sort(key=lambda r: (order.index(r["source"]) if r["source"] in order else len(order), r["id"]))
        out: list[dict] = []
        by_mac: dict[str, dict] = {}
        for r in rows:
            first = by_mac.get(r["mac"]) if r["mac"] else None
            if first:
                first["ip"] = first["ip"] or r["ip"]
                first["ipv6"] = first["ipv6"] or r["ipv6"]
                first["dhcp"] = first["dhcp"] or r["dhcp"]
                continue
            if r["mac"]:
                by_mac[r["mac"]] = r
            out.append(r)
        return out

    def pending(self, oui: Path) -> list[dict]:
        """Pending devices, newest first, each with its vendor (from the list at ``oui``, normally
        ``devices.oui_path(config)``), what it announced over mDNS or SSDP (``announced``; its name
        stands in for a missing one), a guess at its type (``kind``) and its ``suggestion``."""
        rows = self.grouped("pending")
        subnets, hosts = self.inv.subnets(), self.inv.hosts()
        announced = discovery.heard(self.con)
        for r in rows:
            a = r["announced"] = announced.get(r["ip"])
            if a and not r["name"]:
                r["name"] = a["name"] or a["host"]
            holders = val.containing(r["ip"], subnets)
            r["subnet"] = holders[0] if holders else subnet_of(r["ip"], subnets, r["ipv6"])
            r["in_pool"] = any(val.in_pool(s, r["ip"]) for s in holders)
            r["vendor"] = devices.vendor(r["mac"], oui)
            hint = " ".join(x for x in (r["name"], a and a["model"]) if x)
            r["kind"] = devices.guess(hint, r["vendor"], r["source"], r["ref"])
            r["suggestion"] = suggest(r, subnets, hosts)
        return sorted(rows, key=lambda r: (r["first_seen"], r["id"]), reverse=True)

    def ignored(self) -> list[dict]:
        return sorted(self.grouped("ignored"), key=lambda r: (r["ignored_at"] or "", r["id"]), reverse=True)

    def pending_count(self) -> int:
        return len(self.grouped("pending"))

    def counts(self) -> dict[str, int]:
        return {"pending": self.pending_count(), "ignored": len(self.grouped("ignored"))}

    def get(self, discovery_id: int, status: str = "pending") -> dict | None:
        row = self.con.execute(
            "SELECT * FROM discoveries WHERE id = ? AND status = ?", (discovery_id, status)
        ).fetchone()
        return dict(row) if row else None

    def _forget(self, d: Mapping) -> None:
        """The device is a host now: drop its rows from every source."""
        with self.con:
            self.con.execute("DELETE FROM discoveries WHERE id = ? OR (mac != '' AND mac = ?)", (d["id"], d["mac"]))

    def approve(self, discovery_id: int, form: Mapping) -> tuple[dict | None, list[val.Problem]]:
        """Save the device as a host with the hostname, subnet, IP, type and tags in ``form``."""
        d = self.get(discovery_id)
        if d is None:
            return None, [val.Problem("hostname", "This device is no longer in the inbox.")]
        fields = {k: form.get(k, "") for k in ("hostname", "subnet_id", "ip", "ipv6", "type", "tags")}
        ref = f"{d['source']}:{d['ref']}" if _tracks_removal(d["source"]) else ""
        host, problems = self.inv.save_host({**fields, "mac": d["mac"]}, source=d["source"], source_ref=ref)
        if host:
            self._forget(d)
            self._log(d, "approve", f"Approved {_label(d)} from the inbox as host {host['hostname']}")
        return host, problems

    def merge(self, discovery_id: int, host_id: int) -> tuple[dict | None, list[val.Problem]]:
        """The device is ``host`` (say, with a new network card): keep the host, take the device's MAC."""
        d, host = self.get(discovery_id), self.inv.host(host_id)
        if d is None or host is None:
            return None, [val.Problem("host_id", "This device or host is gone. Reload the page.")]
        saved, problems = self.inv.save_host({**host, "mac": d["mac"] or host["mac"]}, host_id)
        if saved is None:
            return None, problems
        if _tracks_removal(d["source"]):
            with self.con:
                self.con.execute(
                    "UPDATE hosts SET source_ref = ?, missing_since = NULL WHERE id = ?",
                    (f"{d['source']}:{d['ref']}", host_id),
                )
        self._forget(d)
        self._log(d, "merge", f"Merged {_label(d)} from the inbox into host {saved['hostname']}")
        return self.inv.host(host_id), problems

    def _log(self, d: Mapping, action: str, summary: str) -> None:
        device = {k: d[k] for k in ("source", "mac", "ip", "ipv6", "name")}
        audit.record(self.con, "inbox", action, _label(d), summary, before=device)

    def _set_status(self, discovery_id: int, old: str, new: str) -> None:
        d = self.get(discovery_id, old)
        if d is None:
            return
        with self.con:
            self.con.execute(
                "UPDATE discoveries SET status = ?, ignored_at = ? WHERE status = ? AND (id = ? OR"
                " (mac != '' AND mac = (SELECT mac FROM discoveries WHERE id = ?)))",
                (new, now() if new == "ignored" else None, old, discovery_id, discovery_id),
            )
        if new == "ignored":
            self._log(d, "ignore", f"Ignored {_label(d)} in the inbox")
        else:
            self._log(d, "restore", f"Put {_label(d)} back in the inbox")

    def ignore(self, discovery_id: int) -> None:
        self._set_status(discovery_id, "pending", "ignored")

    def restore(self, discovery_id: int) -> None:
        self._set_status(discovery_id, "ignored", "pending")


def scan(
    con: sqlite3.Connection, settings: Settings, adapter: RouterAdapter | None = None, only: str | None = None
) -> dict[str, dict]:
    """Run every source that is set up (or only ``only``) and record each outcome in the settings
    state ``scan.<name>``. Returns the outcomes by source name. Raises SourceError if a scan is running."""
    if not _lock.acquire(blocking=False):
        raise SourceError("A scan is already running. Try again in a moment.")
    try:
        results: dict[str, dict] = {}
        for name, kind in sources.SOURCES.items():
            if only and name != only:
                continue
            if not kind.enabled(settings):
                continue
            try:
                report = kind.make(settings, adapter).scan()
                new = Inbox(con).record(name, report)
                if report.wifi is not None or report.wifi_error:
                    wifi.save(settings, report.wifi, report.wifi_error)
                if report.runs_on is not None:
                    settings.set_state(f"runs_on.{name}", report.runs_on)
                result = {"ok": True, "found": len(report.devices), "new": len(new)}
                notify_new(con, settings, kind.label, new)
                if kind.reports_seen:
                    notify_presence(con, settings)
            except (SourceError, AdapterError) as e:
                result = {"ok": False, "error": str(e)}
            except Exception as e:  # a bug in one source must not break the page or the other sources
                log.exception("Scanning %s failed", name)
                result = {"ok": False, "error": f"Unexpected error: {e}"}
            results[name] = {**result, "at": now()}
            settings.set_state(f"scan.{name}", results[name])
        return results
    finally:
        _lock.release()


def notify_new(con: sqlite3.Connection, settings: Settings, source: str, devices: list[Device]) -> None:
    """One message per scan: the device, or the list when there are several (the first scan finds them all)."""
    if not devices:
        return

    def line(d: Device) -> str:
        return " · ".join(x for x in (d.name or "no name", d.ip, d.ipv6, d.mac, d.label) if x)

    if len(devices) == 1:
        d = devices[0]
        title, key = f"New device: {d.name or d.mac or d.ref}", f"device:{d.mac or source + ':' + d.ref}"
    else:
        title, key = f"{len(devices)} new devices", ""
    shown = [line(d) for d in devices[:10]] + ([f"and {len(devices) - 10} more"] if len(devices) > 10 else [])
    body = "\n".join(shown) + f"\nFound by {source}. Approve or ignore in the inbox."
    data = {"source": source, "devices": [{"mac": d.mac, "ip": d.ip, "ipv6": d.ipv6, "name": d.name} for d in devices]}
    notify.emit(con, settings, Message("new_device", title, body, key, data=data))


def notify_presence(con: sqlite3.Connection, settings: Settings, at: datetime | None = None) -> None:
    """Send the hosts that went offline or came back since they were last reported, in one message.

    Runs after a source that sets "last seen" scanned successfully, so a router that cannot be
    reached does not make every host look offline. ``notify.online`` keeps the state each host was
    last reported in, so a change that was skipped (quiet hours, a repeat) goes out at a later check
    if it still holds. A host seen for the first time, at the first check or when it starts being
    watched, only takes note.
    """
    at = at or datetime.now(UTC)
    tag = settings.get("notify.watch_tag")
    hosts = [h for h in Inventory(con).hosts() if not tag or tag in h["tags"].split(",")]
    mark_online(hosts, settings.get("offline_after"), at)
    known = settings.state("notify.online") or {}
    state = {str(h["id"]): known.get(str(h["id"]), h["online"]) for h in hosts}
    changed = [h for h in hosts if state[str(h["id"])] != h["online"]]
    if changed and notify.emit(con, settings, _presence_message(changed), at):
        state.update({str(h["id"]): h["online"] for h in changed})
    settings.set_state("notify.online", state)


def _presence_message(hosts: list[dict]) -> Message:
    """One message for every change, so a switch taking 30 hosts down does not use up the hourly limit."""

    def where(h: dict) -> str:
        if h["online"]:
            return f"{h['ip']} in {h['subnet_name']}"
        seen = datetime.fromisoformat(h["last_seen"]).astimezone().strftime("%d %b, %H:%M") if h["last_seen"] else ""
        return f"{h['ip']} in {h['subnet_name']}, last seen {seen or 'never'}"

    def state(h: dict) -> str:
        return "back online" if h["online"] else "offline"

    down = sum(not h["online"] for h in hosts)
    if len(hosts) == 1:
        title, body = f"{hosts[0]['hostname']} is {state(hosts[0])}", where(hosts[0]) + "."
    else:
        counts = [(down, "offline"), (len(hosts) - down, "back online")]
        title = ", ".join(f"{n} host{'s' if n != 1 else ''} {label}" for n, label in counts if n)
        body = "\n".join(f"{h['hostname']} {state(h)}: {where(h)}" for h in hosts)
    key = "presence:" + ",".join(f"{h['id']}{'+' if h['online'] else '-'}" for h in hosts)
    data = {"hosts": [{k: h[k] for k in ("id", "hostname", "ip", "online")} for h in hosts]}
    return Message("presence", title, body, key, high=bool(down), data=data)


def due(settings: Settings, at: datetime) -> list[str]:
    """Sources that are turned on and whose interval has passed since their last scan."""
    out = []
    for name, kind in sources.SOURCES.items():
        minutes = settings.get(kind.interval)
        last = settings.state(f"scan.{name}")
        if (
            minutes > 0
            and kind.enabled(settings)
            and (not last or at - datetime.fromisoformat(last["at"]) >= timedelta(minutes=minutes))
        ):
            out.append(name)
    return out


def run_scheduler(config: Config, stop: threading.Event, tick: float = 30) -> None:
    """Every ``tick`` seconds, scan the sources that are due, until ``stop`` is set."""
    while not stop.wait(tick):
        con = db.connect(config.database)
        try:
            settings = Settings(con, config)
            for name in due(settings, datetime.now(UTC)):
                scan(con, settings, only=name)
        except SourceError:
            pass  # a scan started from the inbox is running; the source is still due at the next tick
        except Exception:  # keep the schedule alive whatever one scan does
            log.exception("Scheduled scan failed")
        finally:
            con.close()


def start_scheduler(config: Config) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=run_scheduler, args=(config, stop), name="ipm-scan", daemon=True).start()
    return stop
