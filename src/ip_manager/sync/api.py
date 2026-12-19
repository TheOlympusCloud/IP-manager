"""What the adapters for routers and DNS servers with an HTTP API share (MikroTik RouterOS, OPNsense,
Pi-hole, AdGuard Home).

``RestAPI`` sends JSON with HTTP basic auth. ``ApiAdapter`` turns entries into records, the rows the
router's API adds and deletes one call at a time. These routers have no staged changes to try and
throw away, so a dry run only reads the router. An apply deletes the records IP Manager wrote that are
no longer wanted, adds the missing ones, makes them take effect where the router needs a call for
that, and reads the router again to check.
"""

from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from .. import http_client
from ..db import Settings
from . import AdapterError, Entry, RouterAdapter, RouterState, secret

Record = tuple[str, dict[str, str]]  # (where the router keeps it, its fields as the API takes them)
MARK = "ipm"  # in the comment or description of every record IP Manager writes
EXAMPLE = "https://192.168.88.1"


class Refused(AdapterError):
    """The router turned the request down (an HTTP 4xx answer, or an API's own "failed"), so the
    request changed nothing. A 5xx or no answer at all is a plain AdapterError: the router may have
    carried the request out before failing."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class RestAPI:
    """JSON over HTTP(S) with basic auth. ``base`` is the address plus the API's path (/rest, /api)."""

    name = "the router"  # who answers, in error messages
    login_hint = "Check the API user and secret."
    rights_hint = "Give the login the rights in docs/adapters.md."

    def __init__(self, base: str, user: str, password: str, verify: bool = True, ca_file: str = "", timeout: int = 10):
        problem = http_client.check_url(base, "API", EXAMPLE)
        if problem:
            raise AdapterError(problem)
        self.base, self.timeout = base.rstrip("/"), timeout
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": self.auth}
        try:
            self.opener = http_client.opener(http_client.tls_context(verify, ca_file))
        except (OSError, ssl.SSLError) as e:
            raise AdapterError(f"Cannot read the CA file {ca_file}: {e}") from e

    @classmethod
    def from_settings(cls, s: Settings, path: str, env: Mapping[str, str] | None = None) -> RestAPI:
        url = s.get("router.api_url") or http_client.default_url(s.get("router.host"))
        what = "password or secret for the router's API"
        return cls(
            url.rstrip("/") + path,
            s.get("router.api_user"),
            secret(s, "router.api_secret_file", "router-api-secret", "IPM_ROUTER_API_SECRET", what, env),
            s.get("router.api_verify_tls"),
            s.get("router.api_ca_file"),
            int(s.get("router.timeout")),
        )

    def send(self, method: str, path: str, body: Any = None) -> bytes:
        """Send ``body`` as JSON to ``path`` and return the answer as it came. Raises AdapterError."""
        headers = {**self.headers, "Accept": "application/json"}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        # check_url allows only http(s) addresses
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)  # noqa: S310
        what = _what(method, path)
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise Refused(f"{what}: {self.name} refused the login. {self.login_hint}", 401) from e
            if e.code == 403:
                raise Refused(f"{what}: not allowed. {self.rights_hint}", 403) from e
            message = f"{what}: {e.code} {e.reason}{_detail(e.read())}"
            raise (Refused(message, e.code) if 400 <= e.code < 500 else AdapterError(message)) from e
        except OSError as e:  # URLError, timeouts, TLS failures
            raise AdapterError(f"{what}: {getattr(e, 'reason', None) or e}") from e

    def request(self, method: str, path: str, body: Any = None) -> Any:
        """``send``, and return the decoded JSON answer (None when empty). Raises AdapterError."""
        raw = self.send(method, path, body)
        try:
            return json.loads(raw) if raw.strip() else None
        except ValueError as e:
            raise AdapterError(
                f"{_what(method, path)}: {self.name} did not answer with JSON. Is {self.base} its API address?"
            ) from e


def _what(method: str, path: str) -> str:
    """A call as messages name it: the method and the path without its query."""
    return f"{method} {path.split('?')[0]}"


def _detail(raw: bytes) -> str:
    """What the server said about a refused request: RouterOS's detail or message, OPNsense's message,
    Pi-hole's error message, or AdGuard Home's line of plain text."""
    try:
        doc = json.loads(raw)
    except ValueError:
        text = raw.decode(errors="replace").strip()
        return f": {text[:300]}" if text and not text.startswith("<") else ""  # not an HTML error page
    msg = ""
    if isinstance(doc, dict):
        error = doc.get("error")
        msg = doc.get("detail") or doc.get("message") or (error.get("message") if isinstance(error, dict) else "")
    return f": {str(msg)[:300]}" if msg else ""


def split(fqdn: str) -> tuple[str, str]:
    """A DNS name as (host, domain)."""
    host, _, domain = fqdn.partition(".")
    return host, domain


class ApiAdapter(RouterAdapter):
    """A router whose API adds and deletes one record per call. ``records`` turns entries into records
    and ``entries`` turns them back; ``_records`` reads the router: the records IP Manager wrote (each
    with its router id) in the same form, the foreign entries and the raw copy for the backup."""

    place = "the router"  # in the steps and errors of an apply

    def __init__(self, api, domain: str):
        self.api, self.domain = api, domain

    def records(self, entries: list[Entry]) -> list[Record]:
        raise NotImplementedError

    def entries(self, records: list[Record]) -> list[Entry]:
        raise NotImplementedError

    def _records(self) -> tuple[list[tuple[str, Record]], list[tuple[str, Entry]], str]:
        raise NotImplementedError

    def _add(self, record: Record) -> None:
        raise NotImplementedError

    def _delete(self, rid: str) -> None:
        raise NotImplementedError

    def _commit(self) -> list[str]:
        """Make the written records take effect, where the router needs a call for that. Returns the steps."""
        return []

    def read(self) -> RouterState:
        mine, foreign, backup = self._records()
        entries = sorted(set(self.entries([r for _, r in mine])))
        return RouterState(entries, foreign, backup, records=mine)

    def render(self, entries: list[Entry]) -> str:
        return "".join(f"{where} {' '.join(f'{k}={v}' for k, v in f.items())}\n" for where, f in self.records(entries))

    def apply(self, state: RouterState, desired: list[Entry], remove: list[str], dry_run: bool) -> list[str]:
        want = self.records(desired)
        kept: list[Record] = []
        deletes = list(remove)
        for rid, r in state.records:
            if r in want and r not in kept:
                kept.append(r)
            else:  # no longer wanted, changed, or a second copy
                deletes.append(rid)
        adds = [r for r in want if r not in kept]
        if dry_run:
            return [
                f"Would delete {len(deletes)} and add {len(adds)} records. {self.label} cannot stage changes, "
                "so nothing was sent to it"
            ]
        done = 0
        try:
            for rid in deletes:
                self._delete(rid)
                done += 1
            for r in adds:
                self._add(r)
                done += 1
        except AdapterError as e:
            changed = done > 0 or not isinstance(e, Refused)  # a call that timed out may still have been done
            hint = " Apply again to finish, or restore the backup." if changed else ""
            n = len(deletes) + len(adds)
            raise AdapterError(f"Writing the changes failed after {done} of {n} records: {e}.{hint}", changed) from e
        steps = [f"Deleted {len(deletes)} and added {len(adds)} records"]
        try:
            steps += self._commit()
        except AdapterError as e:
            raise AdapterError(f"The records were written but applying them failed: {e}", changed=True) from e
        try:
            got = self.read().entries
        except AdapterError as e:
            raise AdapterError(f"The records were written but reading them back failed: {e}", changed=True) from e
        if got != sorted(desired):
            raise AdapterError(f"After the apply, {self.place}'s entries do not match the inventory", changed=True)
        steps.append(f"Checked {self.place} matches the inventory")
        return steps
