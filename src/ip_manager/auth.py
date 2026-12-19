"""Local users, password hashing, CSRF tokens and login throttling.

Single sign-on plugs in through ``LOGIN_PROVIDERS``: a provider registers a
Flask blueprint that authenticates the user any way it likes, then calls
``login_user`` with a local user record. The sign-in page shows one button
per registered provider. See docs/configuration.md.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque

from flask import session

from . import audit
from .db import now

MIN_PASSWORD = 12
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{1,32}$")
ROLES = {"admin": "Admin", "viewer": "Read only"}
# scrypt cost: about 50 ms and 16 MB per check on a small LXC.
N, R, P = 2**14, 8, 1

# (label, endpoint) pairs shown as buttons on the sign-in page.
LOGIN_PROVIDERS: list[tuple[str, str]] = []


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, dklen=32)
    b64 = base64.b64encode
    return f"scrypt${N}${R}${P}${b64(salt).decode()}${b64(digest).decode()}"


def check_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(
            password.encode(),
            salt=base64.b64decode(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=32,
            maxmem=2**26,
        )
        return hmac.compare_digest(got, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def new_session_version() -> int:
    """A random start for a user's session version. A session is checked by user ID and version, and
    SQLite gives a deleted user's ID to the next user added: a random start keeps the old cookie from
    matching. A restore sets new ones too, for the same reason."""
    return secrets.randbelow(2**62)


# Spent on unknown usernames so a failed login takes as long either way.
_DUMMY = hash_password(secrets.token_hex(8))


class UserError(ValueError):
    pass


class Users:
    def __init__(self, con: sqlite3.Connection):
        self.con = con

    def count(self) -> int:
        return self.con.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def all(self) -> list[dict]:
        return [dict(r) for r in self.con.execute("SELECT * FROM users ORDER BY username")]

    def get(self, user_id: int) -> dict | None:
        row = self.con.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None

    def by_name(self, username: str) -> dict | None:
        row = self.con.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
        return dict(row) if row else None

    def authenticate(self, username: str, password: str) -> dict | None:
        user = self.by_name(username)
        ok = check_password(password, user["password_hash"] if user else _DUMMY)
        return user if user and ok else None

    @staticmethod
    def check_new_password(password: str, repeat: str | None = None) -> None:
        if len(password) < MIN_PASSWORD:
            raise UserError(f"Use at least {MIN_PASSWORD} characters.")
        if repeat is not None and password != repeat:
            raise UserError("The two passwords are different.")

    def add(self, username: str, password: str, role: str = "admin") -> dict:
        username = username.strip().lower()
        if not USERNAME_RE.fullmatch(username):
            raise UserError("Usernames use lowercase letters, digits, dots, hyphens and underscores.")
        if role not in ROLES:
            raise UserError("Unknown role.")
        if self.by_name(username):
            raise UserError(f"{username} already exists.")
        self.check_new_password(password)
        with self.con:
            self.con.execute(
                "INSERT INTO users (username, password_hash, role, session_version, created_at) VALUES (?, ?, ?, ?, ?)",
                (username, hash_password(password), role, new_session_version(), now()),
            )
        user = self.by_name(username)
        audit.change(self.con, "user", "user", username, None, user)
        return user

    def set_password(self, user_id: int, password: str) -> None:
        """Also signs the user out everywhere."""
        self.check_new_password(password)
        with self.con:
            self.con.execute(
                "UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
                (hash_password(password), user_id),
            )
        user = self.get(user_id)
        if user:
            audit.record(self.con, "user", "password", user["username"], f"Changed the password of {user['username']}")

    def set_role(self, user_id: int, role: str) -> None:
        if role not in ROLES:
            raise UserError("Unknown role.")
        if role != "admin" and self._last_admin(user_id):
            raise UserError("Keep at least one admin.")
        old = self.get(user_id)
        with self.con:
            self.con.execute(
                "UPDATE users SET role = ?, session_version = session_version + 1 WHERE id = ?",
                (role, user_id),
            )
        if old:
            audit.change(self.con, "user", "user", old["username"], old, self.get(user_id))

    def delete(self, user_id: int) -> None:
        if self._last_admin(user_id):
            raise UserError("Keep at least one admin.")
        old = self.get(user_id)
        with self.con:
            self.con.execute("DELETE FROM users WHERE id = ?", (user_id,))
        if old:
            audit.change(self.con, "user", "user", old["username"], old, None)

    def _last_admin(self, user_id: int) -> bool:
        admins = [u["id"] for u in self.all() if u["role"] == "admin"]
        return admins == [user_id]

    def touch(self, user: dict) -> None:
        """Record activity, at most once every ten minutes."""
        if not user["last_active"] or now()[:15] != user["last_active"][:15]:
            with self.con:
                self.con.execute("UPDATE users SET last_active = ? WHERE id = ?", (now(), user["id"]))


def login_user(user: dict) -> None:
    session.clear()
    session.permanent = True
    session["uid"] = user["id"]
    session["ver"] = user["session_version"]
    session["csrf"] = secrets.token_urlsafe(32)


def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def csrf_ok(token: str | None) -> bool:
    expected = session.get("csrf")
    return bool(expected and token and hmac.compare_digest(expected, token))


class Throttle:
    """At most ``limit`` failed sign-ins per client address in ``window`` seconds."""

    def __init__(self, limit: int = 10, window: int = 900):
        self.limit, self.window = limit, window
        self.fails: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def _trim(self, key: str) -> deque:
        q = self.fails[key]
        while q and q[0] < time.monotonic() - self.window:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        with self.lock:
            n = len(self._trim(key))
            if not n:
                del self.fails[key]
            return n >= self.limit

    def fail(self, key: str) -> None:
        with self.lock:
            if len(self.fails) > 1024:  # forget addresses whose failures have all expired
                for k in [k for k in self.fails if not self._trim(k)]:
                    del self.fails[k]
            self._trim(key).append(time.monotonic())

    def reset(self, key: str) -> None:
        with self.lock:
            self.fails.pop(key, None)
