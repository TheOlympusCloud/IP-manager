"""What the adapters for routers with an HTTP API share (MikroTik RouterOS, OPNsense).

``RestAPI`` sends JSON with HTTP basic auth. ``ApiAdapter`` turns entries into records, the rows the
router's API adds and deletes one call at a time. These routers have no staged changes to try and
throw away, so a dry run only reads the router. An apply deletes the records IP Manager wrote that are
no longer wanted, adds the missing ones, makes them take effect where the router needs a call for
that, and reads the router again to check.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .. import http_client
from ..db import Settings
from . import AdapterError, Entry, RouterAdapter, RouterState

Record = tuple[str, dict[str, str]]  # (where the router keeps it, its fields as the API takes them)
MARK = "ipm"  # in the comment or description of every record IP Manager writes
SECRET_ENV = "IPM_ROUTER_API_SECRET"  # noqa: S105  the variable's name, not a secret


def check_url(url: str) -> str | None:
    """Why ``url`` cannot be the router's API address, or None."""
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("https", "http") or not p.hostname or p.username or p.password or p.query:
        return "The API address must start with https:// (or http://), for example https://192.168.88.1."
    return None


def default_url(host: str) -> str:
    return f"https://[{host}]" if ":" in host else f"https://{host}"


def secret(s: Settings, env: Mapping[str, str] | None = None) -> str:
    """The API password or secret: IPM_ROUTER_API_SECRET, else the file in router.api_secret_file."""
    env = os.environ if env is None else env
    if env.get(SECRET_ENV):
        return env[SECRET_ENV]
    path = Path(s.get("router.api_secret_file") or Path(s.get("data_dir")) / "router-api-secret")
    try:
        return path.read_text().strip()
    except OSError as e:
        raise AdapterError(
            f"No secret for the router's API: put it in {path} (readable by the service only) or set {SECRET_ENV}."
        ) from e


class RestAPI:
    """JSON over HTTP(S) with basic auth. ``base`` is the address plus the API's path (/rest, /api)."""

    def __init__(self, base: str, user: str, password: str, verify=True, ca_file="", timeout=10):
        problem = check_url(base)
        if problem:
            raise AdapterError(problem)
        self.base, self.timeout = base.rstrip("/"), timeout
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        try:
            ctx = ssl.create_default_context(cafile=ca_file or None)
        except (OSError, ssl.SSLError) as e:
            raise AdapterError(f"Cannot read the CA file {ca_file}: {e}") from e
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = http_client.opener(ctx)  # a redirect would send the password elsewhere: fail instead

    @classmethod
    def from_settings(cls, s: Settings, path: str, env: Mapping[str, str] | None = None) -> RestAPI:
        url = s.get("router.api_url") or default_url(s.get("router.host"))
        return cls(
            url.rstrip("/") + path,
            s.get("router.api_user"),
            secret(s, env),
            s.get("router.api_verify_tls"),
            s.get("router.api_ca_file"),
            int(s.get("router.timeout")),
        )

    def request(self, method: str, path: str, body: Any = None) -> Any:
        """Send ``body`` as JSON to ``path`` and return the decoded answer (None when empty). Raises AdapterError."""
        headers = {"Authorization": self.auth, "Accept": "application/json"}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        # check_url allows only http(s) addresses
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)  # noqa: S310
        what = f"{method} {path.split('?')[0]}"
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise AdapterError(f"{what}: the router refused the login. Check the API user and secret.") from e
            if e.code == 403:
                raise AdapterError(f"{what}: not allowed. Give the login the rights in docs/adapters.md.") from e
            raise AdapterError(f"{what}: {e.code} {e.reason}{_detail(e.read())}") from e
        except OSError as e:  # URLError, timeouts, TLS failures
            raise AdapterError(f"{what}: {getattr(e, 'reason', None) or e}") from e
        try:
            return json.loads(raw) if raw.strip() else None
        except ValueError as e:
            raise AdapterError(f"{what}: the router did not answer with JSON. Is {self.base} its API address?") from e


def _detail(raw: bytes) -> str:
    """What the router said about a refused request: RouterOS's detail or message, OPNsense's message."""
    try:
        doc = json.loads(raw)
    except ValueError:
        return ""
    msg = (doc.get("detail") or doc.get("message")) if isinstance(doc, dict) else ""
    return f": {str(msg)[:300]}" if msg else ""


def split(fqdn: str) -> tuple[str, str]:
    """A DNS name as (host, domain)."""
    host, _, domain = fqdn.partition(".")
    return host, domain


class ApiAdapter(RouterAdapter):
    """A router whose API adds and deletes one record per call. ``records`` turns entries into records
    and ``entries`` turns them back; ``_records`` reads the router: the records IP Manager wrote (each
    with its router id) in the same form, the foreign entries and the raw copy for the backup."""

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
            raise AdapterError(
                f"Writing the changes failed after {done} of {len(deletes) + len(adds)} records: {e}. "
                "Apply again to finish, or restore the backup.",
                changed=True,
            ) from e
        steps = [f"Deleted {len(deletes)} and added {len(adds)} records"]
        try:
            steps += self._commit()
        except AdapterError as e:
            raise AdapterError(f"The records were written but applying them failed: {e}", changed=True) from e
        if self.read().entries != sorted(desired):
            raise AdapterError("After the apply, the router's entries do not match the inventory", changed=True)
        steps.append("Checked the router matches the inventory")
        return steps
