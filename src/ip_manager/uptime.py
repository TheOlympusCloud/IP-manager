"""Uptime checks: every ``uptime.interval`` seconds, each host that asks for it is pinged, has its
TCP ports tried, or both.

A host's check runs the ping, then each port in turn, and stops at the first one that does not
answer: the host is up when all of them answered. Its latency is the first one's (the ping round
trip, or the first port's connect time). Ping uses an unprivileged ICMP socket. That needs no root
and no capability, only the service's group inside the sysctl ``net.ipv4.ping_group_range``, which
systemd opens to every group; where it is closed, ping is skipped and the ports alone decide.

A host's state changes only once ``uptime.flap_threshold`` results in a row disagree with it; its
first result sets it at once. Changes go out as the ``uptime`` notification, all those of one round
in one message. The state is remembered as it was last sent, so a change that was skipped (a
repeat within the cooldown, the hourly limit, every channel failing) goes out at a later round if
it still holds. In quiet hours nothing is tried: the changes wait until the quiet hours end.

Results are added up per minute and per hour (checks, answers, latency), each kept for its own
number of days, like telemetry.
"""

from __future__ import annotations

import logging
import random
import socket
import sqlite3
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime

from . import db, notify
from .config import Config
from .db import Settings
from .inventory import Inventory

log = logging.getLogger(__name__)
STEPS = {60: "uptime.minute_days", 3600: "uptime.hourly_days"}
MIN_INTERVAL = 10
SAVE_STATE = (
    "INSERT OR REPLACE INTO uptime_state (host_id, up, since, streak, streak_at, sent, checked_at, latency, error)"
    " VALUES (:host_id, :up, :since, :streak, :streak_at, :sent, :checked_at, :latency, :error)"
)
RANGES = {"24 h": (86400, 60), "7 d": (7 * 86400, 3600), "30 d": (30 * 86400, 3600)}  # seconds shown, rows read
PING_HELP = (
    "This server may not send pings: allow it with the sysctl net.ipv4.ping_group_range (see the uptime docs),"
    " or check a TCP port instead."
)
UPSERT = (
    "INSERT INTO uptime (host_id, step, at, checks, up, latency) VALUES (?, ?, ?, 1, ?, ?) ON CONFLICT (host_id,"
    " step, at) DO UPDATE SET checks = checks + 1, up = up + excluded.up, latency = latency + excluded.latency"
)


class Unavailable(Exception):
    """This server cannot run the check at all, so it says nothing about the host."""


@dataclass
class Result:
    up: bool | None  # None: nothing could be checked
    latency: float | None = None  # milliseconds
    error: str = ""


def _icmp() -> socket.socket:
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError as e:
        raise Unavailable(PING_HELP) from e


def can_ping() -> bool:
    try:
        _icmp().close()
    except Unavailable:
        return False
    return True


def ping(ip: str, timeout: float) -> float:
    """Milliseconds for one ICMP echo to ``ip`` and back. Raises Unavailable when this process may not
    send pings, TimeoutError when no answer comes in time, OSError when the network refuses."""
    with _icmp() as sock:
        seq = random.getrandbits(16)
        start = time.monotonic()
        # An echo request. The kernel sets the identifier and the checksum, and passes back only replies to it.
        sock.sendto(struct.pack("!BBHHH", 8, 0, 0, 0, seq) + b"ip-manager", (ip, 0))
        while (left := start + timeout - time.monotonic()) > 0:
            sock.settimeout(left)
            data, addr = sock.recvfrom(1024)
            if addr[0] == ip and data[:1] == b"\0" and data[6:8] == struct.pack("!H", seq):
                return (time.monotonic() - start) * 1000
        raise TimeoutError


def tcp(ip: str, port: int, timeout: float) -> float:
    """Milliseconds to open a TCP connection to ``ip``:``port``. Raises OSError (TimeoutError,
    ConnectionRefusedError…) when it cannot."""
    start = time.monotonic()
    with socket.create_connection((ip, port), timeout=timeout):
        return (time.monotonic() - start) * 1000


def ports(host) -> list[int]:
    return [int(p) for p in host["check_ports"].split(",") if p]


def checked(host) -> bool:
    return bool(host["check_ping"] or host["check_ports"])


def check(host, timeout: float) -> Result:
    """Run the host's checks: the ping first, then each port, up to the first that does not answer."""
    latency, note = None, ""
    for port in ([None] if host["check_ping"] else []) + ports(host):
        what = "ping" if port is None else f"port {port}"
        try:
            ms = ping(host["ip"], timeout) if port is None else tcp(host["ip"], port, timeout)
        except Unavailable as e:
            note = str(e)
            continue
        except TimeoutError:
            return Result(False, error=f"{what}: no answer within {timeout} s")
        except ConnectionRefusedError:
            return Result(False, error=f"{what}: connection refused")
        except OSError as e:
            return Result(False, error=f"{what}: {e.strerror or e}")
        latency = ms if latency is None else latency
    return Result(None if latency is None else True, latency, note)


def _check(host, timeout: float) -> Result:
    try:
        return check(host, timeout)
    except Exception as e:  # a bug must not mark the host down, nor stop the other checks
        log.exception("Checking %s failed", host["hostname"])
        return Result(None, error=f"Unexpected error: {e}")


def advance(state: dict | None, result: Result, at: str, threshold: int) -> dict:
    """A host's state after ``result``, checked at ``at``.

    ``up`` is set by the first result, then changes only when ``threshold`` results in a row
    disagree with it (``streak`` of them, the first at ``streak_at``, which becomes ``since``).
    ``sent`` is the state last announced; the first result counts as announced."""
    s = {"up": None, "since": None, "streak": 0, "streak_at": None, "sent": None, **(state or {})}
    s.update(checked_at=at, latency=result.latency, error=result.error)
    if result.up is None:
        return s
    if s["up"] is None:
        s.update(up=result.up, since=at, sent=result.up, streak=0, streak_at=None)
    elif bool(s["up"]) == result.up:
        s.update(streak=0, streak_at=None)
    else:
        s.update(streak=s["streak"] + 1, streak_at=s["streak_at"] or at)
        if s["streak"] >= threshold:
            s.update(up=result.up, since=s["streak_at"], streak=0, streak_at=None)
    return s


def states(con: sqlite3.Connection) -> dict[int, dict]:
    return {r["host_id"]: dict(r) for r in con.execute("SELECT * FROM uptime_state")}


def run_round(con: sqlite3.Connection, settings: Settings, at: float | None = None) -> dict:
    """Check every host that has checks, store the results, send the changes, and record the outcome
    in the state ``uptime.status``, which it returns."""
    at = time.time() if at is None else at
    stamp = datetime.fromtimestamp(at, UTC).isoformat(timespec="seconds")
    hosts = [h for h in Inventory(con).hosts() if checked(h)]
    timeout, threshold = settings.get("uptime.timeout"), settings.get("uptime.flap_threshold")
    with ThreadPoolExecutor(max(1, min(settings.get("uptime.concurrency"), len(hosts)))) as pool:
        results = list(pool.map(lambda h: _check(h, timeout), hosts))
    old, left = states(con), {r[0] for r in con.execute("SELECT id FROM hosts")}
    with con:
        for h, r in zip(hosts, results, strict=True):
            if h["id"] not in left:  # deleted while it was being checked
                continue
            if r.up is not None:
                rows = [(h["id"], step, int(at) - int(at) % step, r.up, r.latency or 0) for step in STEPS]
                con.executemany(UPSERT, rows)
            new = advance(old.get(h["id"]), r, stamp, threshold)
            con.execute(SAVE_STATE, {**new, "host_id": h["id"]})
        con.execute(
            "DELETE FROM uptime_state WHERE host_id IN (SELECT id FROM hosts WHERE NOT check_ping AND check_ports = '')"
        )
    _notify(con, settings, datetime.fromtimestamp(at, UTC))
    if settings.state("uptime.pruned") != int(at) // 3600:  # once an hour is enough
        prune(con, settings, at)
        settings.set_state("uptime.pruned", int(at) // 3600)
    status = {"ok": True, "at": stamp, "hosts": len(hosts), "down": sum(s["up"] == 0 for s in states(con).values())}
    if any(h["check_ping"] for h in hosts):
        status["ping"] = can_ping()
    settings.set_state("uptime.status", status)
    return status


def prune(con: sqlite3.Connection, settings: Settings, at: float) -> None:
    with con:
        for step, key in STEPS.items():
            con.execute("DELETE FROM uptime WHERE step = ? AND at < ?", (step, at - settings.get(key) * 86400))


def _notify(con: sqlite3.Connection, settings: Settings, at: datetime) -> None:
    rows = [
        dict(r)
        for r in con.execute(
            "SELECT u.*, h.hostname, h.ip, s.name AS subnet_name FROM uptime_state u JOIN hosts h ON h.id = u.host_id"
            " JOIN subnets s ON s.id = h.subnet_id WHERE u.up != u.sent ORDER BY h.hostname"
        )
    ]
    if not rows or notify.is_quiet(settings, at.astimezone()):
        return  # in quiet hours the changes wait, rather than fill the history with skipped messages
    if notify.emit(con, settings, _message(rows), at):
        with con:
            con.executemany(
                "UPDATE uptime_state SET sent = ? WHERE host_id = ?", [(r["up"], r["host_id"]) for r in rows]
            )


def _message(rows: list[dict]) -> notify.Message:
    """One message for every change, so a switch taking 30 hosts down does not use up the hourly limit."""

    def state(r: dict) -> str:
        return "back up" if r["up"] else "down"

    def where(r: dict) -> str:
        if not r["up"]:
            return f"{r['ip']} in {r['subnet_name']}, {r['error'] or 'no answer'}"
        return f"{r['ip']} in {r['subnet_name']} answers again" + (
            f", {r['latency']:.1f} ms" if r["latency"] is not None else ""
        )

    down = sum(not r["up"] for r in rows)
    if len(rows) == 1:
        title, body = f"{rows[0]['hostname']} is {state(rows[0])}", where(rows[0]) + "."
    else:
        counts = [(down, "down"), (len(rows) - down, "back up")]
        title = ", ".join(f"{n} host{'s' if n != 1 else ''} {label}" for n, label in counts if n)
        body = "\n".join(f"{r['hostname']} {state(r)}: {where(r)}" for r in rows)
    key = "uptime:" + ",".join(f"{r['host_id']}{'+' if r['up'] else '-'}" for r in rows)
    data = {
        "hosts": [
            {"id": r["host_id"], "hostname": r["hostname"], "ip": r["ip"], "up": bool(r["up"]), "since": r["since"]}
            | ({} if r["up"] else {"error": r["error"]})
            for r in rows
        ]
    }
    return notify.Message("uptime", title, body, key, high=bool(down), data=data)


def percent(con: sqlite3.Connection, host_id: int, range_: str, now: float) -> float | None:
    """The share of checks that passed over ``range_`` (a key of RANGES), from the rows that overlap it."""
    span, step = RANGES[range_]
    checks, up = con.execute(
        "SELECT SUM(checks), SUM(up) FROM uptime WHERE host_id = ? AND step = ? AND at > ?",
        (host_id, step, now - span - step),
    ).fetchone()
    return up * 100 / checks if checks else None


def spark(con: sqlite3.Connection, host_id: int, now: float, span: int = 86400, bucket: int = 900) -> list[dict]:
    """Per ``bucket`` seconds over the last ``span``, oldest first: checks, answers, and the average latency."""
    last = int(now) - int(now) % bucket
    start = last - (span // bucket - 1) * bucket
    sums = [[0, 0, 0.0] for _ in range(span // bucket)]
    for at, checks, up, ms in con.execute(
        "SELECT at, checks, up, latency FROM uptime WHERE host_id = ? AND step = 60 AND at >= ?", (host_id, start)
    ):
        i = (at - start) // bucket
        if i < len(sums):  # not a row from after ``now``, should the clock go back
            sums[i] = [sums[i][0] + checks, sums[i][1] + up, sums[i][2] + ms]
    return [
        {"at": start + i * bucket, "checks": c, "up": u, "latency": ms / u if u else None}
        for i, (c, u, ms) in enumerate(sums)
    ]


def spark_view(points: list[dict]) -> dict:
    """What the sparkline draws in a 100 x 100 box: the latency line, broken where nothing answered,
    and a band for each bucket with a failed check; plus the numbers for its label."""
    n, lat = len(points), [p["latency"] for p in points if p["latency"] is not None]
    top, path, pen = max(lat, default=0) or 1, [], "M"
    for i, p in enumerate(points):
        if p["latency"] is None:
            pen = "M"
            continue
        path.append(f"{pen}{(i + 0.5) * 100 / n:.2f} {96 - p['latency'] / top * 88:.2f}")
        pen = "L"
    return {
        "line": " ".join(path),
        "bands": [round(i * 100 / n, 3) for i, p in enumerate(points) if p["checks"] > p["up"]],
        "width": round(100 / n, 3),
        "avg": sum(lat) / len(lat) if lat else None,
        "max": max(lat, default=None),
        "down": sum(p["checks"] > p["up"] for p in points),
        "checked": sum(p["checks"] > 0 for p in points),
    }


def due(settings: Settings, now: float) -> bool:
    interval = settings.get("uptime.interval")
    if interval <= 0:
        return False
    last = settings.state("uptime.status")
    return not last or now - datetime.fromisoformat(last["at"]).timestamp() >= max(interval, MIN_INTERVAL)


def run_checker(config: Config, stop: threading.Event, tick: float = 5) -> None:
    """Run a round whenever one is due, until ``stop`` is set."""
    con = db.connect(config.database)
    settings = Settings(con, config)
    try:
        while not stop.wait(tick):
            try:
                if due(settings, time.time()):
                    run_round(con, settings)
            except Exception as e:  # record it, so the pages do not show the last good round as current
                con.rollback()
                log.exception("Uptime checks failed")
                try:  # the failure's time makes the next round wait for the interval
                    settings.set_state(
                        "uptime.status", {"ok": False, "error": f"Unexpected error: {e}", "at": db.now()}
                    )
                except sqlite3.Error:  # the database itself fails: not again at every tick
                    stop.wait(60)
    finally:
        con.close()


def start_checker(config: Config) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=run_checker, args=(config, stop), name="ipm-uptime", daemon=True).start()
    return stop
