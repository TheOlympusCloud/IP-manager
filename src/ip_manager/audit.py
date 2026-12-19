"""The audit log: who changed what and when, with the values before and after.

The code that saves a change calls ``record`` (or ``change``) once the change is committed.
The person comes from ``ACTOR``: the web app sets it to the signed-in user for each request
and the command line to "cli"; background jobs keep the default, "system". The service
deletes entries older than ``audit.days`` (see ``backup.run_scheduler``).
"""

from __future__ import annotations

import json
import sqlite3
from contextvars import ContextVar
from datetime import UTC, date, datetime, time, timedelta

ACTOR: ContextVar[str] = ContextVar("ipm_actor", default="system")
AREAS = {
    "host": "Hosts",
    "subnet": "Subnets",
    "inbox": "Inbox",
    "sync": "Sync",
    "settings": "Settings",
    "user": "Users",
    "backup": "Backup",
    "token": "API tokens",
}
# Bookkeeping that changes on every save, and secrets: never stored in the log.
HIDDEN = {"id", "subnet_id", "created_at", "updated_at", "last_seen", "missing_since"}
HIDDEN |= {"password_hash", "session_version", "last_active", "hash", "last_used"}
HIDDEN |= {"ipv6_address"}  # a host's prefix plus its interface ID; a prefix change is logged on the subnet


def _stamp(at: datetime) -> str:
    return at.astimezone(UTC).isoformat(timespec="seconds")


def _json(values: dict | None) -> str | None:
    return None if values is None else json.dumps({k: v for k, v in values.items() if k not in HIDDEN}, default=str)


def record(
    con: sqlite3.Connection,
    area: str,
    action: str,
    target: str,
    summary: str,
    before: dict | None = None,
    after: dict | None = None,
    actor: str | None = None,
) -> None:
    with con:
        con.execute(
            "INSERT INTO audit (at, actor, area, action, target, summary, before, after) VALUES (?,?,?,?,?,?,?,?)",
            (
                _stamp(datetime.now(UTC)),
                actor or ACTOR.get(),
                area,
                action,
                target,
                summary,
                _json(before),
                _json(after),
            ),
        )


def diff(before: dict | None, after: dict | None) -> list[tuple[str, object, object]]:
    """(field, old, new) for every field whose value differs; None and "" count as empty."""
    b, a = before or {}, after or {}
    out = []
    for k in dict.fromkeys([*b, *a]):
        if k in HIDDEN:
            continue
        old, new = b.get(k), a.get(k)
        if (old if old is not None else "") != (new if new is not None else ""):
            out.append((k, old, new))
    return out


def change(con: sqlite3.Connection, area: str, noun: str, name: str, before: dict | None, after: dict | None) -> None:
    """Record adding (no ``before``), changing or deleting (no ``after``) the ``noun`` called ``name``.
    A save that changed nothing is not recorded."""
    if before is None:
        action, summary = "add", f"Added {noun} {name}"
    elif after is None:
        action, summary = "delete", f"Deleted {noun} {name}"
    else:
        fields = [k for k, _, _ in diff(before, after)]
        if not fields:
            return
        action, summary = "update", f"Changed {noun} {name}: {', '.join(fields)}"
    record(con, area, action, name, summary, before, after)


def prune(con: sqlite3.Connection, days: int, at: datetime | None = None) -> None:
    with con:
        con.execute("DELETE FROM audit WHERE at < ?", (_stamp((at or datetime.now(UTC)) - timedelta(days=days)),))


def _day_start(day: str) -> str:
    """The UTC stamp at which the server's local day ``YYYY-MM-DD`` starts."""
    return _stamp(datetime.combine(date.fromisoformat(day), time()).astimezone())


def entries(
    con: sqlite3.Connection,
    area: str = "",
    actor: str = "",
    q: str = "",
    since: str = "",
    until: str = "",
    before_id: int | None = None,
    limit: int = 100,
) -> list[dict]:
    """Newest first. ``since`` and ``until`` are local days, both included. Raises ValueError for a bad day."""
    where, args = [], []
    for cond, value in (
        ("area = ?", area),
        ("actor = ?", actor),
        ("instr(lower(target || ' ' || summary), lower(?)) > 0", q),
        ("at >= ?", since and _day_start(since)),
        ("at < ?", until and _day_start((date.fromisoformat(until) + timedelta(days=1)).isoformat())),
        ("id < ?", before_id),
    ):
        if value:
            where.append(cond)
            args.append(value)
    sql = "SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"  # noqa: S608
    rows = [dict(r) for r in con.execute(sql, (*args, limit))]
    for r in rows:
        r["before"], r["after"] = (json.loads(r[k]) if r[k] else None for k in ("before", "after"))
        r["changes"] = diff(r["before"], r["after"])
    return rows


def actors(con: sqlite3.Connection) -> list[str]:
    return [r[0] for r in con.execute("SELECT DISTINCT actor FROM audit ORDER BY actor")]
