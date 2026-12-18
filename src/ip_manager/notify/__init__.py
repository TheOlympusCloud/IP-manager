"""Notifications: events sent to channels such as ntfy, Gotify, a webhook or email.

Where something happens (a scan finds a new device or sees a host go offline, a sync
fails, a host's traffic spikes) the code calls ``emit``. It sends the message to every
channel that is turned on and subscribed to the event, unless:

- it is quiet hours (``notify.quiet_start`` to ``notify.quiet_end``);
- the same key (the same event about the same thing) went out on that channel within
  ``notify.cooldown`` minutes, so a flapping device does not spam;
- the channel already tried ``notify.max_per_hour`` messages in the last hour.

Every attempt is kept in the history with its outcome, for ``notify.history_days``.
``emit`` never raises: a notification must not break the scan, sync or reading behind it.
Channel kinds live in ``channels`` and register in ``KINDS``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .. import audit
from ..db import Settings
from ..validation import Problem
from .channels import KINDS, Channel, Message, NotifyError, check_params

__all__ = ["EVENTS", "KINDS", "Channel", "Message", "NotifyError", "emit"]
log = logging.getLogger(__name__)
EVENTS = {
    "new_device": "New device in the inbox",
    "presence": "Host offline or back online",
    "uptime": "Uptime check: host down or back up",
    "sync_failed": "Sync failed",
    "traffic_spike": "Traffic spike",
    "backup_failed": "Scheduled backup failed",
}
NAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
TIME_RE = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d")


def _stamp(at: datetime) -> str:
    return at.astimezone(UTC).isoformat(timespec="seconds")


def _row(r: sqlite3.Row | None) -> dict | None:
    if r is None:
        return None
    d = dict(r)
    d["params"], d["events"] = json.loads(d["params"]), json.loads(d["events"])
    return d


def channels(con: sqlite3.Connection) -> list[dict]:
    return [_row(r) for r in con.execute("SELECT * FROM notify_channels ORDER BY name")]


def channel(con: sqlite3.Connection, channel_id: int) -> dict | None:
    return _row(con.execute("SELECT * FROM notify_channels WHERE id = ?", (channel_id,)).fetchone())


def save_channel(
    con: sqlite3.Connection, form: Mapping, events: list[str], channel_id: int | None = None
) -> tuple[dict | None, list[Problem]]:
    """Add a channel of ``form["kind"]``, or update ``channel_id`` (its kind stays). Returns it, or the problems:
    one on ``id`` when the channel is gone, one on ``kind`` for an unknown type, else per form field."""
    old = channel(con, channel_id) if channel_id else None
    if channel_id and old is None:
        return None, [Problem("id", "This channel no longer exists.")]
    kind = KINDS.get(old["kind"] if old else form.get("kind", ""))
    if kind is None:
        return None, [Problem("kind", "Unknown channel type.")]
    name = str(form.get("name", "")).strip().lower()
    problems = [] if NAME_RE.fullmatch(name) else [Problem("name", "Name: lowercase letters, digits and -, up to 32.")]
    params, more = check_params(kind.params, form)
    problems += more or kind.check(params)
    if problems:
        return None, problems
    values = (name, json.dumps(params), json.dumps([e for e in EVENTS if e in events]), bool(form.get("enabled")))
    try:
        with con:
            if old:
                con.execute(
                    "UPDATE notify_channels SET name = ?, params = ?, events = ?, enabled = ? WHERE id = ?",
                    (*values, old["id"]),
                )
            else:
                channel_id = con.execute(
                    "INSERT INTO notify_channels (name, params, events, enabled, kind, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (*values, form["kind"], _stamp(datetime.now(UTC))),
                ).lastrowid
    except sqlite3.IntegrityError:
        return None, [Problem("name", "Another channel has this name.")]
    new = channel(con, channel_id)
    audit.change(con, "settings", "notification channel", name, _flat(old), _flat(new))
    return new, []


def _flat(c: dict | None) -> dict | None:
    """A channel as the audit log shows it: its settings next to its name."""
    return c and {
        "name": c["name"],
        "kind": c["kind"],
        "enabled": bool(c["enabled"]),
        "events": c["events"],
        **c["params"],
    }


def delete_channel(con: sqlite3.Connection, channel_id: int) -> None:
    old = channel(con, channel_id)
    with con:
        con.execute("DELETE FROM notify_channels WHERE id = ?", (channel_id,))
    if old:
        audit.change(con, "settings", "notification channel", old["name"], _flat(old), None)


def secret_env(name: str) -> str:
    return "IPM_NOTIFY_" + name.upper().replace("-", "_") + "_SECRET"


def secret_path(settings: Settings, name: str) -> Path:
    return settings.config.data_path("notify.secret_dir", "notify") / name


def secret(settings: Settings, name: str, env: Mapping[str, str] | None = None) -> tuple[str, str]:
    """A channel's secret and where it came from: IPM_NOTIFY_<NAME>_SECRET, else the file
    ``<notify.secret_dir>/<name>``. ("", "") when there is none."""
    env = os.environ if env is None else env
    if env.get(secret_env(name), "").strip():
        return env[secret_env(name)].strip(), secret_env(name)
    path = secret_path(settings, name)
    try:
        return path.read_text().strip(), str(path)
    except FileNotFoundError:
        return "", ""
    except OSError as e:
        raise NotifyError(f"Cannot read {path}: {e.strerror}") from e


def make(settings: Settings, row: Mapping, env: Mapping[str, str] | None = None) -> Channel:
    """The channel for a stored row, with its secret. Raises NotifyError."""
    kind = KINDS.get(row["kind"])
    if kind is None:
        raise NotifyError(f"Unknown channel type {row['kind']!r}.")
    value, _ = secret(settings, row["name"], env)
    if kind.credential_required and not value:
        raise NotifyError(
            f"No {kind.credential.lower()}: put it in {secret_path(settings, row['name'])} "
            f"(readable by the service only) or set {secret_env(row['name'])}."
        )
    return kind(row["params"], value, settings.get("notify.timeout"))


def is_quiet(settings: Settings, local: datetime) -> bool:
    """Whether ``local`` (the server's local time) falls in quiet hours. Wrong or equal times mean none."""
    start, end = settings.get("notify.quiet_start"), settings.get("notify.quiet_end")
    if not (TIME_RE.fullmatch(start) and TIME_RE.fullmatch(end)) or start == end:
        return False
    t = local.strftime("%H:%M")
    return start <= t < end if start < end else (t >= start or t < end)  # the second one runs past midnight


def _record(con, at: datetime, row: Mapping, msg: Message, status: str, note: str = "") -> None:
    with con:
        con.execute(
            "INSERT INTO notifications (at, event, key, channel_id, channel, status, title, body, note)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (_stamp(at), msg.event, msg.key, row["id"], row["name"], status, msg.title, msg.body, note),
        )


def _deliver(settings: Settings, row: Mapping, msg: Message) -> tuple[str, str]:
    try:
        make(settings, row).send(msg)
        return "sent", ""
    except NotifyError as e:
        return "failed", str(e)
    except Exception as e:  # a bug in one channel must not stop the others
        log.exception("Notification channel %s failed", row["name"])
        return "failed", f"Unexpected error: {e}"


def _clean(msg: Message) -> Message:
    # Device names come from the network (DHCP): no line breaks in a title or an email subject.
    return Message(msg.event, " ".join(msg.title.split())[:200], msg.body.strip(), msg.key, msg.high, msg.data)


def emit(con: sqlite3.Connection, settings: Settings, msg: Message, at: datetime | None = None) -> bool:
    """Send ``msg`` to the channels subscribed to its event, within the rules above. Never raises.

    Returns whether it went out on a channel, or no channel takes the event; False when every
    channel skipped it (quiet hours, a repeat, the hourly limit) or failed."""
    try:
        return _emit(con, settings, _clean(msg), at or datetime.now(UTC))
    except Exception:
        log.exception("Sending the %s notification failed", msg.event)
        return False


def _emit(con: sqlite3.Connection, settings: Settings, msg: Message, at: datetime) -> bool:
    targets = [c for c in channels(con) if c["enabled"] and msg.event in c["events"]]
    if not targets:
        return True
    sent = False
    cooldown = settings.get("notify.cooldown")
    since, hour_ago = _stamp(at - timedelta(minutes=cooldown)), _stamp(at - timedelta(hours=1))
    quiet = is_quiet(settings, at.astimezone())
    for c in targets:
        if quiet:
            status, note = "skipped", "Quiet hours"
        elif (
            msg.key
            and con.execute(
                "SELECT 1 FROM notifications WHERE channel_id = ? AND key = ? AND status = 'sent' AND at > ?",
                (c["id"], msg.key, since),
            ).fetchone()
        ):
            status, note = "skipped", f"Already sent in the last {cooldown} min"
        elif con.execute(
            "SELECT COUNT(*) FROM notifications WHERE channel_id = ? AND status IN ('sent', 'failed') AND at > ?",
            (c["id"], hour_ago),
        ).fetchone()[0] >= settings.get("notify.max_per_hour"):
            status, note = "skipped", "Hourly limit reached"
        else:
            status, note = _deliver(settings, c, msg)
        _record(con, at, c, msg, status, note)
        sent = sent or status == "sent"
    with con:
        con.execute(
            "DELETE FROM notifications WHERE at < ?",
            (_stamp(at - timedelta(days=settings.get("notify.history_days"))),),
        )
    return sent


def send_test(con: sqlite3.Connection, settings: Settings, row: Mapping) -> str | None:
    """Send a test message to one channel now, whatever the rules say. Returns the error, or None."""
    msg = Message(
        "test",
        f"Test from {settings.get('instance_name')}",
        f"The {row['name']} channel works. IP Manager sends its notifications here.",
    )
    status, note = _deliver(settings, row, msg)
    _record(con, datetime.now(UTC), row, msg, status, note)
    return note or None


def history(con: sqlite3.Connection, limit: int = 200) -> list[dict]:
    return [dict(r) for r in con.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (limit,))]


def last_results(con: sqlite3.Connection) -> dict[int, dict]:
    """The latest sent or failed attempt per channel id."""
    rows = con.execute(
        "SELECT * FROM notifications WHERE id IN (SELECT MAX(id) FROM notifications"
        " WHERE status IN ('sent', 'failed') AND channel_id IS NOT NULL GROUP BY channel_id)"
    )
    return {r["channel_id"]: dict(r) for r in rows}
