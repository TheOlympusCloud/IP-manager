"""Telemetry: per-host traffic read from the router and kept in the app's own database.

Every ``telemetry.interval`` seconds the poller asks the router adapter for its byte
counters (``RouterAdapter.traffic``) and stores what moved since the previous reading.
The counters only ever grow, except when they start again from zero or from an older
value, so a reading counts only when it can be compared with the one before:

- the first reading, a router restart (new boot id) and a pause longer than
  ``max_gap`` only set a new baseline;
- a counter that went down is skipped for that interval (nlbwmon began a new
  accounting period or restored an older snapshot) and counted from its new value on.

Bytes are kept per device: its MAC, or its address when the router does not know the
MAC, and ``WAN`` for the internet link. Each delta is spread over the minutes it covers
and added to the per-minute, hourly and daily rows at once, so downsampling needs no
separate job; each resolution is pruned after its own number of days. Devices are
matched to hosts when the data is read, so history follows a device into the inventory.

After each reading, a device that moved more than ``notify.spike_mbps`` (and, when
``notify.spike_factor`` is set, that many times its usual rate) gets a spike notification.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import NamedTuple

from . import audit, db, notify
from .config import Config
from .db import Settings
from .inventory import Inventory
from .sync import AdapterError, RouterAdapter, Traffic, Unsupported, make_adapter
from .validation import subnet_of

log = logging.getLogger(__name__)
STEPS = {60: "telemetry.minute_days", 3600: "telemetry.hourly_days", 86400: "telemetry.daily_days"}
WAN = "wan"
MIN_INTERVAL = 10
BASELINE_DAYS = 7  # a device's usual rate is its average over the hours it was active in this many days


class Range(NamedTuple):
    span: int  # seconds shown
    point: int  # seconds per chart point
    chart_step: int  # the rows the chart reads
    totals_step: int  # the rows totals read: hourly for a day, as the hosts page totals a day on every load


RANGES = {
    "1h": Range(3600, 60, 60, 60),
    "24h": Range(86400, 900, 60, 3600),
    "7d": Range(7 * 86400, 3600, 3600, 3600),
    "30d": Range(30 * 86400, 3600, 3600, 3600),
    "1y": Range(365 * 86400, 86400, 86400, 86400),
}
_lock = threading.Lock()
UPSERT = (
    "INSERT INTO traffic (step, at, dev, ip, rx, tx) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (step, at, dev) DO UPDATE"
    " SET rx = rx + excluded.rx, tx = tx + excluded.tx, ip = COALESCE(NULLIF(excluded.ip, ''), ip)"
)


def max_gap(interval: int) -> int:
    """Seconds after which a pause in readings (app stopped, router unreachable) is not counted."""
    return max(3600, 3 * interval)


def advance(state: dict | None, reading: Traffic, at: float, interval: int) -> tuple[dict, dict]:
    """What moved since the reading in ``state``, as {device: (IPv4, rx, tx)}, and the state for the next one."""
    new = {
        "boot": reading.boot,
        "at": at,
        "rows": {f"{c.mac}|{c.ip}": [c.rx, c.tx] for c in reading.counters},
        "wan": list(reading.wan) if reading.wan else None,
    }
    moved: dict[str, tuple[str, int, int]] = {}
    if not state or state["boot"] != reading.boot or not 0 < at - state["at"] <= max_gap(interval):
        return moved, new

    def add(dev: str, ip: str, old, cur) -> None:
        rx, tx = cur[0] - old[0], cur[1] - old[1]
        if rx < 0 or tx < 0 or not (rx or tx):  # a counter that went down started again
            return
        _, rx0, tx0 = moved.get(dev, ("", 0, 0))
        moved[dev] = (ip, rx0 + rx, tx0 + tx)

    ipv4 = {c.mac: c.ip for c in reading.counters if c.mac and "." in c.ip}
    for c in reading.counters:
        ip = ipv4.get(c.mac, "") if c.mac else c.ip if "." in c.ip else ""
        add(c.mac or c.ip, ip, state["rows"].get(f"{c.mac}|{c.ip}", (0, 0)), (c.rx, c.tx))
    if reading.wan and state["wan"]:
        add(WAN, "", state["wan"], reading.wan)
    return moved, new


def _split(n: int, shares: list[float]) -> list[int]:
    parts = [int(n * s) for s in shares]
    parts[-1] += n - sum(parts)
    return parts


def store(con: sqlite3.Connection, moved: dict, t0: float, t1: float) -> None:
    """Add what moved between ``t0`` and ``t1`` to every resolution, spread over the minutes it covers.

    Does not commit: ``poll`` commits the rows together with the new baseline.
    """
    minutes, shares, t = [], [], t0
    while t < t1:
        start = int(t // 60 * 60)
        end = min(start + 60, t1)
        minutes.append(start)
        shares.append((end - t) / (t1 - t0))
        t = end
    rows = []
    for dev, (ip, rx, tx) in moved.items():
        for minute, r, x in zip(minutes, _split(rx, shares), _split(tx, shares), strict=True):
            if r or x:
                rows += [(step, minute - minute % step, dev, ip, r, x) for step in STEPS]
    con.executemany(UPSERT, rows)


def prune(con: sqlite3.Connection, settings: Settings, at: float) -> None:
    with con:
        for step, key in STEPS.items():
            con.execute("DELETE FROM traffic WHERE step = ? AND at < ?", (step, at - settings.get(key) * 86400))


def poll(con: sqlite3.Connection, settings: Settings, adapter: RouterAdapter | None = None, at=None) -> dict:
    """Take one reading from the router, store what moved and record the outcome in the state ``telemetry.status``."""
    if not _lock.acquire(timeout=120):
        raise AdapterError("Another traffic reading is still running.")
    try:
        at = time.time() if at is None else at
        try:
            adapter = adapter or make_adapter(settings)
            if adapter is None:
                raise AdapterError("No router is connected.")
            reading = adapter.traffic()
            before = settings.state("telemetry.baseline")
            moved, baseline = advance(before, reading, at, settings.get("telemetry.interval"))
            if moved:
                store(con, moved, before["at"], at)
            settings.set_state("telemetry.baseline", baseline)  # commits the rows too: one transaction
            settings.set_state("telemetry.latest", {"at": at, "from": before["at"] if moved else at, "moved": moved})
            prune(con, settings, at)
            if moved:
                spikes(con, settings, moved, before["at"], at)
            status = {"ok": True, "devices": len(reading.counters), "wan": reading.wan is not None}
        except AdapterError as e:
            status = {"ok": False, "unsupported": isinstance(e, Unsupported), "error": str(e)}
        except Exception as e:  # a locked database or a bug: record it, or the poller retries every tick
            con.rollback()  # no half-written rows; the old baseline counts this interval next time
            log.exception("Reading traffic failed")
            status = {"ok": False, "unsupported": False, "error": f"Unexpected error: {e}"}
        status["at"] = datetime.fromtimestamp(at, UTC).isoformat(timespec="seconds")
        settings.set_state("telemetry.status", status)
        return status
    finally:
        _lock.release()


def usual_rate(con: sqlite3.Connection, dev: str, before: float) -> float:
    """A device's average bits per second over the hours it moved data in the BASELINE_DAYS before
    the hour ``before`` falls in; 0 when it has no history."""
    hour = int(before) - int(before) % 3600
    total, hours = con.execute(
        "SELECT SUM(rx + tx), COUNT(*) FROM traffic WHERE step = 3600 AND dev = ? AND at >= ? AND at < ?",
        (dev, hour - BASELINE_DAYS * 86400, hour),
    ).fetchone()
    return total * 8 / (hours * 3600) if hours else 0.0


def spikes(con: sqlite3.Connection, settings: Settings, moved: dict, t0: float, t1: float) -> None:
    """Send a traffic spike notification for every device whose rate between ``t0`` and ``t1`` is too high."""
    limit, factor = settings.get("notify.spike_mbps") * 1e6, settings.get("notify.spike_factor")
    if not limit or t1 <= t0:
        return
    owner, secs = None, t1 - t0
    for dev, (ip, rx, tx) in moved.items():
        rate = (rx + tx) * 8 / secs
        if dev == WAN or rate <= limit:
            continue
        usual = usual_rate(con, dev, t1) if factor else 0
        if usual and rate < factor * usual:
            continue
        owner = owner or Owners(Inventory(con).hosts())
        host = owner(dev, ip)
        name = host["hostname"] if host else ip or dev
        body = f"{rate / 1e6:.1f} Mbit/s over the last {round(secs)} s: "
        body += f"{rx * 8 / secs / 1e6:.1f} down, {tx * 8 / secs / 1e6:.1f} up."
        if usual:
            body += f" Usually {usual / 1e6:.1f} Mbit/s."
        data = {"device": dev, "ip": ip, "host": host["hostname"] if host else None, "bits_per_second": round(rate)}
        notify.emit(
            con, settings, notify.Message("traffic_spike", f"Traffic spike: {name}", body, f"spike:{dev}", data=data)
        )


def delete_all(con: sqlite3.Connection, settings: Settings) -> None:
    with con:
        con.execute("DELETE FROM traffic")
    settings.set_state("telemetry.baseline", None)
    settings.set_state("telemetry.latest", None)
    audit.record(con, "settings", "delete", "traffic", "Deleted the collected traffic")


class Owners:
    """Whose traffic a device's is: the host with its MAC, else the host with its address."""

    def __init__(self, hosts: list[dict]):
        self.by_mac = {h["mac"]: h for h in hosts if h["mac"]}
        self.by_ip = {h["ip"]: h for h in hosts}

    def __call__(self, dev: str, ip: str) -> dict | None:
        return self.by_mac.get(dev) or self.by_ip.get(ip or dev)


def rates(settings: Settings, hosts: list[dict], now: float) -> dict[int, tuple[float, float]]:
    """Bits per second (down, up) by host id between the last two readings; empty once the last one is more
    than three intervals old, so a router that stopped answering does not look busy."""
    latest = settings.state("telemetry.latest")
    if not latest or now - latest["at"] > 3 * interval(settings):
        return {}
    owner, out = Owners(hosts), {}
    for dev, (ip, rx, tx) in latest["moved"].items():
        host = owner(dev, ip) if dev != WAN else None
        if host:
            down, up = out.get(host["id"], (0, 0))
            bits = 8 / (latest["at"] - latest["from"])
            out[host["id"]] = (down + rx * bits, up + tx * bits)
    return out


def summary(con: sqlite3.Connection, hosts: list[dict], subnets: list[dict], range_: str, now: float) -> dict:
    """Totals over ``range_`` (a key of RANGES), from the buckets that overlap it: per host id, the busiest
    devices (hosts and unknown ones, unknown ones linked to their pending row in the inbox), per subnet, and
    the internet link."""
    span, step = RANGES[range_].span, RANGES[range_].totals_step
    rows = con.execute(
        "SELECT dev, ip, MAX(at), SUM(rx), SUM(tx) FROM traffic WHERE step = ? AND at > ? GROUP BY dev",
        (step, now - span - step),
    ).fetchall()  # SQLite takes ``ip`` from the row with MAX(at): the device's latest address
    owner = Owners(hosts)
    pending = dict(
        con.execute("SELECT mac, MIN(id) FROM discoveries WHERE status = 'pending' AND mac != '' GROUP BY mac")
    )
    per_host: dict[int, tuple[int, int]] = {}
    unknown, wan = [], None
    for dev, ip, _, rx, tx in rows:
        host = owner(dev, ip)
        if dev == WAN:
            wan = (rx, tx)
        elif host:
            rx0, tx0 = per_host.get(host["id"], (0, 0))
            per_host[host["id"]] = (rx0 + rx, tx0 + tx)
        else:
            unknown.append({"host": None, "dev": dev, "ip": ip, "rx": rx, "tx": tx, "discovery": pending.get(dev)})
    by_id = {h["id"]: h for h in hosts}
    top = [{"host": by_id[i], "dev": "", "ip": by_id[i]["ip"], "rx": rx, "tx": tx} for i, (rx, tx) in per_host.items()]
    top = sorted(top + unknown, key=lambda e: e["rx"] + e["tx"], reverse=True)
    by_subnet = {s["id"]: s for s in subnets}
    nets: dict[int, dict] = {}
    for e in top:
        subnet = by_subnet.get(e["host"]["subnet_id"]) if e["host"] else subnet_of(e["ip"], subnets)
        if subnet:
            n = nets.setdefault(subnet["id"], {"subnet": subnet, "rx": 0, "tx": 0})
            n["rx"], n["tx"] = n["rx"] + e["rx"], n["tx"] + e["tx"]
    return {
        "hosts": per_host,
        "top": top,
        "subnets": sorted(nets.values(), key=lambda n: n["rx"] + n["tx"], reverse=True),
        "wan": wan,
    }


@dataclass
class Chart:
    points: list[tuple[int, int, int]]  # (bucket start, bytes received, bytes sent), oldest first
    bucket: int  # seconds per point
    now: float

    @property
    def rx(self) -> int:
        return sum(p[1] for p in self.points)

    @property
    def tx(self) -> int:
        return sum(p[2] for p in self.points)

    def rates(self) -> list[tuple[int, float, float]]:
        """Bits per second per point; the last, unfinished bucket over the part that has passed."""
        out = []
        for t, rx, tx in self.points:
            seconds = max(min(self.bucket, self.now - t), 1)
            out.append((t, rx * 8 / seconds, tx * 8 / seconds))
        return out

    def peak(self) -> tuple[float, int]:
        """The highest rate in either direction, and when."""
        return max(((max(rx, tx), t) for t, rx, tx in self.rates()), default=(0.0, 0))


def series(con: sqlite3.Connection, range_: str, now: float, host: dict | None = None, hosts=()) -> Chart:
    """Traffic over ``range_`` for ``host`` (matched as in ``summary``, so ``hosts`` is every host), or for
    the internet link when ``host`` is None."""
    span, bucket, step, _ = RANGES[range_]
    last = int(now) - int(now) % bucket
    start = last - (span // bucket - 1) * bucket
    sql = "SELECT at, dev, ip, rx, tx FROM traffic WHERE step = ? AND at >= ? AND "
    if host:
        sql += "(dev = ? OR dev = ? OR ip = ?)"
        args: tuple = (host["mac"] or "", host["ip"], host["ip"])
    else:
        sql += "dev = ?"
        args = (WAN,)
    owner = Owners(list(hosts))
    sums = [[0, 0] for _ in range(span // bucket)]
    for at, dev, ip, rx, tx in con.execute(sql, (step, start, *args)):
        if host and (owner(dev, ip) or {}).get("id") != host["id"]:
            continue
        i = (at - start) // bucket
        if i < len(sums):
            sums[i][0] += rx
            sums[i][1] += tx
    return Chart([(start + i * bucket, rx, tx) for i, (rx, tx) in enumerate(sums)], bucket, now)


def enabled(settings: Settings) -> bool:
    return bool(settings.get("telemetry.enabled") and settings.get("router.host"))


def interval(settings: Settings) -> int:
    """Seconds between readings."""
    return max(settings.get("telemetry.interval"), MIN_INTERVAL)


def due(settings: Settings, now: float) -> bool:
    if not enabled(settings):
        return False
    last = settings.state("telemetry.status")
    return not last or now - datetime.fromisoformat(last["at"]).timestamp() >= interval(settings)


def run_poller(config: Config, stop: threading.Event, tick: float = 5) -> None:
    """Take a reading whenever one is due, until ``stop`` is set."""
    con = db.connect(config.database)
    try:
        while not stop.wait(tick):
            try:
                settings = Settings(con, config)
                if due(settings, time.time()):
                    poll(con, settings)
            except Exception:  # keep collecting whatever one reading does
                log.exception("Reading traffic from the router failed")
    finally:
        con.close()


def start_poller(config: Config) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=run_poller, args=(config, stop), name="ipm-traffic", daemon=True).start()
    return stop
