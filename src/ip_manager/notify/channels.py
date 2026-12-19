"""Channel kinds: where notifications go.

A kind lists its settings in ``params`` and sends a ``Message``. Register it in
``KINDS`` and the Settings page form, the checks, the secret lookup and the
Send test button work for it; see docs/notifications.md.
"""

from __future__ import annotations

import json
import re
import smtplib
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any

from .. import http_client
from ..validation import Problem

EMAIL_RE = re.compile(r"[^@\s,<>\"]+@[^@\s,<>\"]+")


@dataclass(frozen=True)
class Message:
    event: str  # a key of notify.EVENTS, or "test"
    title: str
    body: str
    key: str = ""  # what it is about ("offline:12"): one key is not sent twice on a channel within notify.cooldown
    high: bool = False  # ask the channel to make it stand out (ntfy and Gotify priority)
    data: dict[str, Any] = field(default_factory=dict)  # details for the webhook


class NotifyError(Exception):
    pass


@dataclass(frozen=True)
class Param:
    name: str
    label: str
    type: str = "text"  # text, url, port, select, email, emails
    default: str = ""
    placeholder: str = ""
    hint: str = ""
    required: bool = True
    options: tuple[tuple[str, str], ...] = ()  # (value, label) of a select
    pattern: str = ""  # a text value must match it


def _problem(p: Param, v: str) -> str | None:
    if p.type == "url":
        u = urllib.parse.urlsplit(v)
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or " " in v:
            return f"{p.label}: an http:// or https:// address, without a user name or password in it."
    elif p.type == "port" and not (v.isdigit() and 1 <= int(v) <= 65535):
        return f"{p.label}: a whole number from 1 to 65535."
    elif p.type == "select" and v not in dict(p.options):
        return f"{p.label}: pick one of the options."
    elif p.type == "email" and not EMAIL_RE.fullmatch(v):
        return f"{p.label}: an email address such as name@example.org."
    elif p.type == "emails" and not all(EMAIL_RE.fullmatch(x.strip()) for x in v.split(",")):
        return f"{p.label}: email addresses separated by commas."
    elif p.pattern and not re.fullmatch(p.pattern, v):
        return f"{p.label}: {p.hint or 'not a valid value.'}"
    return None


def check_params(params: tuple[Param, ...], form: Mapping) -> tuple[dict[str, str], list[Problem]]:
    """The cleaned values of ``params`` from ``form``, and what is wrong with them."""
    values, problems = {}, []
    for p in params:
        v = str(form.get(p.name, "")).strip()
        values[p.name] = v
        if not v and p.required:
            problems.append(Problem(p.name, f"{p.label}: required."))
        elif v and (msg := _problem(p, v)):
            problems.append(Problem(p.name, msg))
    return values, problems


class Channel:
    """What every channel kind implements. ``params`` holds the checked values of the kind's ``params``."""

    label = ""
    params: tuple[Param, ...] = ()
    credential = ""  # what its secret is ("Access token"), or "" when the kind takes none
    credential_required = False

    def __init__(self, params: Mapping[str, str], secret: str = "", timeout: float = 10):
        self.p = params
        self.secret = secret
        self.timeout = timeout

    @classmethod
    def check(cls, values: Mapping[str, str]) -> list[Problem]:
        """Problems between fields, once each field passed its own check."""
        return []

    def target(self) -> str:
        """Where messages go, shown on the Settings page."""
        raise NotImplementedError

    def send(self, msg: Message) -> None:
        """Deliver ``msg``. Raises NotifyError."""
        raise NotImplementedError

    def _bearer(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.secret}"} if self.secret else {}


_opener = http_client.opener()


def post_json(url: str, payload: dict, headers: Mapping[str, str], timeout: float) -> None:
    """POST ``payload`` as JSON. Raises NotifyError."""
    # check_params allows only http:// and https:// addresses
    req = urllib.request.Request(  # noqa: S310
        url,
        json.dumps(payload).encode(),
        {"Content-Type": "application/json", "User-Agent": "ip-manager", **headers},
        method="POST",
    )
    try:
        with _opener.open(req, timeout=timeout) as r:
            r.read()
    except urllib.error.HTTPError as e:
        raise NotifyError(f"{e.code} {e.reason}") from e
    except OSError as e:  # URLError, timeouts, TLS failures
        raise NotifyError(str(getattr(e, "reason", None) or e)) from e


def _host(url: str) -> str:
    return urllib.parse.urlsplit(url).netloc


class Ntfy(Channel):
    label = "ntfy"
    params = (
        Param("server", "Server", "url", default="https://ntfy.sh", hint="ntfy.sh, or your own ntfy server."),
        Param(
            "topic",
            "Topic",
            placeholder="home-network-7f3a9c",
            pattern=r"[A-Za-z0-9_-]{1,64}",
            hint="Letters, digits, - and _. On ntfy.sh anyone who knows the topic can read it: make it hard to guess.",
        ),
    )
    credential = "Access token"

    def target(self) -> str:
        return f"{_host(self.p['server'])}/{self.p['topic']}"

    def send(self, msg: Message) -> None:
        body = {"topic": self.p["topic"], "title": msg.title, "message": msg.body, "priority": 4 if msg.high else 3}
        post_json(self.p["server"].rstrip("/") + "/", body, self._bearer(), self.timeout)


class Gotify(Channel):
    label = "Gotify"
    params = (Param("server", "Server", "url", placeholder="https://gotify.example.org"),)
    credential = "Application token"
    credential_required = True

    def target(self) -> str:
        return _host(self.p["server"])

    def send(self, msg: Message) -> None:
        body = {"title": msg.title, "message": msg.body, "priority": 8 if msg.high else 5}
        post_json(self.p["server"].rstrip("/") + "/message", body, {"X-Gotify-Key": self.secret}, self.timeout)


class Webhook(Channel):
    label = "Webhook (JSON)"
    params = (Param("url", "Address", "url", placeholder="https://automation.example.org/hooks/ip-manager"),)
    credential = "Bearer token"

    def target(self) -> str:
        return _host(self.p["url"])

    def send(self, msg: Message) -> None:
        body = {
            "event": msg.event,
            "title": msg.title,
            "message": msg.body,
            "key": msg.key,
            "high": msg.high,
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "data": msg.data,
        }
        post_json(self.p["url"], body, self._bearer(), self.timeout)


class Email(Channel):
    label = "Email (SMTP)"
    params = (
        Param("host", "SMTP server", placeholder="smtp.example.org"),
        Param("port", "Port", "port", default="587"),
        Param(
            "security",
            "Encryption",
            "select",
            default="starttls",
            options=(("starttls", "STARTTLS (port 587)"), ("tls", "TLS (port 465)"), ("none", "None (LAN relay only)")),
        ),
        Param("username", "User name", required=False, hint="Empty when the server takes mail without signing in."),
        Param("sender", "From", "email", placeholder="ip-manager@example.org"),
        Param("to", "To", "emails", placeholder="me@example.org", hint="Separate several addresses with commas."),
    )
    credential = "Password"

    @classmethod
    def check(cls, values: Mapping[str, str]) -> list[Problem]:
        if values["username"] and values["security"] == "none":
            return [
                Problem("security", "Encryption: signing in needs STARTTLS or TLS, or the password goes out in clear.")
            ]
        return []

    def target(self) -> str:
        return self.p["to"]

    def send(self, msg: Message) -> None:
        if self.p["username"] and not self.secret:
            raise NotifyError("The SMTP server needs a password for this user name, and none is set.")
        m = EmailMessage()
        m["Subject"], m["From"], m["To"] = msg.title, self.p["sender"], self.p["to"]
        m.set_content(msg.body)
        ctx = ssl.create_default_context()
        try:
            if self.p["security"] == "tls":
                smtp = smtplib.SMTP_SSL(self.p["host"], int(self.p["port"]), timeout=self.timeout, context=ctx)
            else:
                smtp = smtplib.SMTP(self.p["host"], int(self.p["port"]), timeout=self.timeout)
            with smtp:
                if self.p["security"] == "starttls":
                    smtp.starttls(context=ctx)
                if self.p["username"]:
                    smtp.login(self.p["username"], self.secret)
                smtp.send_message(m)
        except (smtplib.SMTPException, OSError) as e:
            raise NotifyError(f"SMTP: {e}") from e


# Keys are stored in notify_channels.kind.
KINDS: dict[str, type[Channel]] = {"ntfy": Ntfy, "gotify": Gotify, "webhook": Webhook, "email": Email}
