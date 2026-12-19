"""Personal API tokens for the REST API (see docs/api.md).

Each user makes their own on the Account page. A token has scopes (``read``, ``write``, ``sync``)
and an optional expiry, and acts as its user: a write or sync scope works only while the user is
an admin. The token is shown once; the database keeps a SHA-256 hash of it, which is enough for
a random 256-bit secret, plus its first characters so people can tell their tokens apart.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta

from . import audit
from .db import now

SCOPES = {
    "read": "Read everything: subnets, hosts, the inbox, pending changes, traffic",
    "write": "Change subnets, hosts and aliases, and approve, merge or ignore inbox devices",
    "sync": "Compare with the router, dry run and apply",
}
EXPIRY = {30: "30 days", 90: "90 days", 365: "1 year", 0: "Never"}  # days: label
PREFIX = "ipm_"
SHOWN = 12  # characters kept in clear to recognise a token: "ipm_" and 8 of the secret


class TokenError(ValueError):
    pass


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


class Tokens:
    def __init__(self, con: sqlite3.Connection):
        self.con = con

    def _rows(self, where: str = "", args: tuple = ()) -> list[dict]:
        sql = "SELECT t.*, u.username, u.role FROM api_tokens t JOIN users u ON u.id = t.user_id"
        rows = self.con.execute(sql + where + " ORDER BY u.username, t.name", args)
        return [{**dict(r), "scopes": r["scopes"].split(","), "expired": _expired(r["expires_at"])} for r in rows]

    def all(self) -> list[dict]:
        return self._rows()

    def of(self, user_id: int) -> list[dict]:
        return self._rows(" WHERE t.user_id = ?", (user_id,))

    def get(self, token_id: int) -> dict | None:
        return next(iter(self._rows(" WHERE t.id = ?", (token_id,))), None)

    def create(self, user: dict, name: str, scopes: list[str], days: int) -> tuple[dict, str]:
        """Returns the token's record and the token itself, which is not stored anywhere."""
        name = name.strip()
        if not 1 <= len(name) <= 64:
            raise TokenError("Give the token a name of up to 64 characters, such as home-assistant.")
        if not scopes or not set(scopes) <= set(SCOPES):
            raise TokenError("Choose at least one scope.")
        if user["role"] != "admin" and set(scopes) - {"read"}:
            raise TokenError("Read-only users can make read tokens only.")
        if days not in EXPIRY:
            raise TokenError("Choose when the token expires.")
        if any(t["name"] == name for t in self.of(user["id"])):
            raise TokenError(f"You already have a token called {name}.")
        secret = PREFIX + secrets.token_urlsafe(32)
        expires = (datetime.now(UTC) + timedelta(days=days)).isoformat(timespec="seconds") if days else None
        with self.con:
            token_id = self.con.execute(
                "INSERT INTO api_tokens (user_id, name, prefix, hash, scopes, created_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    user["id"],
                    name,
                    secret[:SHOWN],
                    digest(secret),
                    ",".join(s for s in SCOPES if s in scopes),
                    now(),
                    expires,
                ),
            ).lastrowid
        token = self.get(token_id)
        audit.record(self.con, "token", "add", _label(token), f"Created API token {_label(token)}", after=_log(token))
        return token, secret

    def revoke(self, token_id: int) -> None:
        token = self.get(token_id)
        if token is None:
            return
        with self.con:
            self.con.execute("DELETE FROM api_tokens WHERE id = ?", (token_id,))
        audit.record(self.con, "token", "revoke", _label(token), f"Revoked API token {_label(token)}", _log(token))

    def check(self, secret: str) -> dict | None:
        """The token's record, with its user's name and role, while it exists and has not expired."""
        token = next(iter(self._rows(" WHERE t.hash = ?", (digest(secret),))), None)
        return None if token is None or token["expired"] else token

    def touch(self, token: dict) -> None:
        """Record use, at most once a minute."""
        if (token["last_used"] or "")[:16] != now()[:16]:
            with self.con:
                self.con.execute("UPDATE api_tokens SET last_used = ? WHERE id = ?", (now(), token["id"]))


def _expired(expires_at: str | None) -> bool:
    return bool(expires_at and expires_at <= now())  # same ISO format, so strings compare


def _label(token: dict) -> str:
    return f"{token['username']}/{token['name']}"


def _log(token: dict) -> dict:
    return {k: token[k] for k in ("username", "name", "prefix", "scopes", "expires_at")}
