"""SQLite storage. Migrations are applied in order and tracked with PRAGMA user_version."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import audit
from .config import FIELDS, Config

MIGRATIONS = [
    """
    CREATE TABLE subnets (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        cidr TEXT NOT NULL UNIQUE,
        vlan INTEGER,
        gateway TEXT NOT NULL DEFAULT '',
        dhcp_start TEXT NOT NULL DEFAULT '',
        dhcp_end TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE hosts (
        id INTEGER PRIMARY KEY,
        hostname TEXT NOT NULL UNIQUE,
        subnet_id INTEGER NOT NULL REFERENCES subnets(id) ON DELETE RESTRICT,
        ip TEXT NOT NULL UNIQUE,
        mac TEXT UNIQUE,
        type TEXT NOT NULL CHECK (type IN ('static', 'reservation')),
        tags TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'manual',
        source_ref TEXT NOT NULL DEFAULT '',
        last_seen TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX hosts_subnet ON hosts(subnet_id);
    CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
        session_version INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        last_active TEXT
    );
    CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE TABLE sync_runs (
        id INTEGER PRIMARY KEY,
        router TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('apply', 'dry_run')),
        result TEXT NOT NULL CHECK (result IN ('applied', 'no_changes', 'dry_run', 'failed')),
        actor TEXT NOT NULL,
        started_at TEXT NOT NULL,
        duration REAL NOT NULL,
        changes INTEGER NOT NULL,
        summary TEXT NOT NULL,
        diff TEXT NOT NULL DEFAULT '',
        steps TEXT NOT NULL DEFAULT '[]',
        entries TEXT,
        backup TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT ''
    );
    """,
    # Devices found by import sources that are not hosts yet, and hosts whose source stopped reporting them.
    """
    CREATE TABLE discoveries (
        id INTEGER PRIMARY KEY,
        source TEXT NOT NULL,
        ref TEXT NOT NULL,
        mac TEXT NOT NULL DEFAULT '',
        ip TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL DEFAULT '',
        label TEXT NOT NULL DEFAULT '',
        dhcp INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ignored')),
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        ignored_at TEXT,
        UNIQUE (source, ref)
    );
    CREATE INDEX discoveries_mac ON discoveries(mac);
    ALTER TABLE hosts ADD COLUMN missing_since TEXT;
    """,
    # Bytes moved per device, added up per minute, hour and day (see ip_manager.telemetry).
    """
    CREATE TABLE traffic (
        step INTEGER NOT NULL,
        at INTEGER NOT NULL,
        dev TEXT NOT NULL,
        ip TEXT NOT NULL DEFAULT '',
        rx INTEGER NOT NULL DEFAULT 0,
        tx INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (step, at, dev)
    ) WITHOUT ROWID;
    """,
    # Notification channels and every attempt to send to them (see ip_manager.notify).
    """
    CREATE TABLE notify_channels (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        params TEXT NOT NULL DEFAULT '{}',
        events TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL
    );
    CREATE TABLE notifications (
        id INTEGER PRIMARY KEY,
        at TEXT NOT NULL,
        event TEXT NOT NULL,
        key TEXT NOT NULL DEFAULT '',
        channel_id INTEGER REFERENCES notify_channels(id) ON DELETE SET NULL,
        channel TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('sent', 'failed', 'skipped')),
        title TEXT NOT NULL,
        body TEXT NOT NULL DEFAULT '',
        note TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX notifications_channel ON notifications(channel_id, at);
    CREATE INDEX notifications_at ON notifications(at);
    """,
    # Extra DNS names (CNAMEs) per host, comma separated like tags.
    "ALTER TABLE hosts ADD COLUMN aliases TEXT NOT NULL DEFAULT '';",
    # Who changed what and when, with the values before and after (see ip_manager.audit).
    """
    CREATE TABLE audit (
        id INTEGER PRIMARY KEY,
        at TEXT NOT NULL,
        actor TEXT NOT NULL,
        area TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL DEFAULT '',
        summary TEXT NOT NULL,
        before TEXT,
        after TEXT
    );
    CREATE INDEX audit_at ON audit(at);
    """,
    # Personal API tokens; only a SHA-256 hash of each token is kept (see ip_manager.tokens).
    """
    CREATE TABLE api_tokens (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        prefix TEXT NOT NULL,
        hash TEXT NOT NULL UNIQUE,
        scopes TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT,
        last_used TEXT,
        UNIQUE (user_id, name)
    );
    """,
    # Uptime checks per host: what to check, each host's state, and the results per minute and hour
    # (see ip_manager.uptime). ``latency`` adds up the milliseconds of the checks that answered.
    """
    ALTER TABLE hosts ADD COLUMN check_ping INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE hosts ADD COLUMN check_ports TEXT NOT NULL DEFAULT '';
    CREATE TABLE uptime_state (
        host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
        up INTEGER,
        since TEXT,
        streak INTEGER NOT NULL DEFAULT 0,
        streak_at TEXT,
        sent INTEGER,
        checked_at TEXT NOT NULL,
        latency REAL,
        error TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE uptime (
        host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
        step INTEGER NOT NULL,
        at INTEGER NOT NULL,
        checks INTEGER NOT NULL,
        up INTEGER NOT NULL,
        latency REAL NOT NULL,
        PRIMARY KEY (host_id, step, at)
    ) WITHOUT ROWID;
    """,
    # IPv6 (see docs/ipv6.md). A subnet's /64 prefix is fixed (static or ULA) or tracked from a router
    # interface's delegated prefix. A host keeps only its interface ID (the last 64 bits, as "::10"),
    # so its address follows the prefix when the ISP changes it.
    """
    ALTER TABLE subnets ADD COLUMN ipv6_mode TEXT NOT NULL DEFAULT ''
        CHECK (ipv6_mode IN ('', 'static', 'ula', 'tracked'));
    ALTER TABLE subnets ADD COLUMN ipv6_prefix TEXT NOT NULL DEFAULT '';
    ALTER TABLE subnets ADD COLUMN ipv6_iface TEXT NOT NULL DEFAULT '';
    ALTER TABLE hosts ADD COLUMN ipv6 TEXT NOT NULL DEFAULT '';
    CREATE UNIQUE INDEX hosts_ipv6 ON hosts(subnet_id, ipv6) WHERE ipv6 != '';
    ALTER TABLE discoveries ADD COLUMN ipv6 TEXT NOT NULL DEFAULT '';
    """,
    # What devices announced about themselves over mDNS and SSDP, by IPv4 address (see sources/discovery.py).
    """
    CREATE TABLE announcements (
        ip TEXT PRIMARY KEY,
        host TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL DEFAULT '',
        model TEXT NOT NULL DEFAULT '',
        via TEXT NOT NULL DEFAULT '',
        last_heard TEXT NOT NULL
    );
    """,
    # What a reservation gets from DHCP besides its address (see docs/dhcp-options.md). A subnet's values are
    # the defaults of its reservations. The options are one per line, as dnsmasq takes them (42,10.0.10.1).
    """
    ALTER TABLE subnets ADD COLUMN dhcp_lease TEXT NOT NULL DEFAULT '';
    ALTER TABLE subnets ADD COLUMN dhcp_gateway TEXT NOT NULL DEFAULT '';
    ALTER TABLE subnets ADD COLUMN dhcp_dns TEXT NOT NULL DEFAULT '';
    ALTER TABLE subnets ADD COLUMN dhcp_boot TEXT NOT NULL DEFAULT '';
    ALTER TABLE subnets ADD COLUMN dhcp_server TEXT NOT NULL DEFAULT '';
    ALTER TABLE subnets ADD COLUMN dhcp_options TEXT NOT NULL DEFAULT '';
    ALTER TABLE hosts ADD COLUMN dhcp_lease TEXT NOT NULL DEFAULT '';
    ALTER TABLE hosts ADD COLUMN dhcp_gateway TEXT NOT NULL DEFAULT '';
    ALTER TABLE hosts ADD COLUMN dhcp_dns TEXT NOT NULL DEFAULT '';
    ALTER TABLE hosts ADD COLUMN dhcp_boot TEXT NOT NULL DEFAULT '';
    ALTER TABLE hosts ADD COLUMN dhcp_server TEXT NOT NULL DEFAULT '';
    ALTER TABLE hosts ADD COLUMN dhcp_options TEXT NOT NULL DEFAULT '';
    """,
    # Which sync a run was: the router's, or the DNS server's (Pi-hole, AdGuard Home; see docs/dns-servers.md).
    "ALTER TABLE sync_runs ADD COLUMN target TEXT NOT NULL DEFAULT 'router' CHECK (target IN ('router', 'dns'));",
]


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def connect(path: Path | str) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=10, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA journal_mode = WAL")
    migrate(con)
    return con


def migrate(con: sqlite3.Connection) -> None:
    version = con.execute("PRAGMA user_version").fetchone()[0]
    for i, sql in enumerate(MIGRATIONS[version:], start=version + 1):
        con.executescript(f"BEGIN; {sql}; PRAGMA user_version = {i}; COMMIT;")


class Settings:
    """Effective settings: config file or environment (locked) > database > default."""

    def __init__(self, con: sqlite3.Connection, config: Config):
        self.con = con
        self.config = config

    def locked(self, key: str) -> bool:
        return key in self.config.locked

    def get(self, key: str) -> Any:
        if self.locked(key) or not FIELDS[key].ui:
            return self.config.get(key)
        row = self.con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value"]) if row else FIELDS[key].default

    def set(self, key: str, value: Any) -> None:
        if not FIELDS[key].ui or self.locked(key):
            raise PermissionError(f"{key} is set in the config file")
        old = self.get(key)
        with self.con:
            self.con.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )
        if value != old:
            audit.record(self.con, "settings", "update", key, f"Changed setting {key}", {key: old}, {key: value})

    def state(self, key: str, default: Any = None) -> Any:
        """Internal app state kept in the settings table (keys starting with '_')."""
        row = self.con.execute("SELECT value FROM settings WHERE key = ?", ("_" + key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def set_state(self, key: str, value: Any) -> None:
        with self.con:
            self.con.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                ("_" + key, json.dumps(value)),
            )
