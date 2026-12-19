"""DNS servers that hold the inventory's DNS names while the router keeps DHCP: Pi-hole v6 and AdGuard Home.

Both get every host's name, never a DHCP reservation: a reservation becomes an A record of its full
name, an IPv6 address an AAAA record and an alias a CNAME. Neither server has a comment or tag to
mark a record with, so IP Manager remembers the records it wrote (``Owned``) and treats every other
record as the user's own: left alone unless it clashes with the inventory and the apply is told to
replace it. Both can also hand over their query log: which client asked for a name and when.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
import urllib.parse
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime

from .. import http_client
from ..db import Settings
from . import AdapterError, Entry, secret
from .api import ApiAdapter, Record, Refused, RestAPI

MAX_QUERIES = 5000  # read per query log scan, newest first
PAGE = 500  # AdGuard Home's query log page


@dataclass(frozen=True)
class Query:
    ip: str  # the client that asked
    name: str  # what the server calls the client, "" when it has no name for it
    at: float  # when, as a Unix time


class Owned:
    """The records IP Manager wrote to one DNS server, kept in the app state. Every change reads the
    state again, so two requests that each add a record keep both."""

    def __init__(self, settings: Settings, server: str):
        self.settings, self.name = settings, f"dns.owned {server}"

    def keys(self) -> set[str]:
        return set(self.settings.state(self.name, []))

    def add(self, key: str) -> None:
        self.settings.set_state(self.name, sorted(self.keys() | {key}))

    def discard(self, key: str) -> None:
        self.settings.set_state(self.name, sorted(self.keys() - {key}))


def _key(record: Record) -> str:
    return json.dumps(record, sort_keys=True)


class DnsAdapter(ApiAdapter):
    """A DNS server that adds and deletes one record per call. Subclasses implement ``records`` and
    ``entries`` (for ``dns``, ``dns6`` and ``cname`` entries only), ``_items``, ``_write``, ``_erase``
    and ``queries``. Writes take effect at once on both servers, so there is nothing to commit."""

    place = "the DNS server"

    def __init__(self, api, owned: Owned):
        super().__init__(api, "")
        self.owned = owned
        self._mine: dict[str, str] = {}  # record id: owned key, of the records the last read found

    def _items(self) -> tuple[list[tuple[str, Record | None, list[Entry]]], str]:
        """The server's records as (id, the record as IP Manager would have written it or None, its
        entries), and the raw copy for the backup."""
        raise NotImplementedError

    def _write(self, record: Record) -> None:
        raise NotImplementedError

    def _erase(self, rid: str) -> None:
        raise NotImplementedError

    def queries(self, since: float) -> list[Query]:
        """The query log from the Unix time ``since`` on, newest first, at most MAX_QUERIES."""
        raise NotImplementedError

    def _records(self):
        items, backup = self._items()
        owned = self.owned.keys()
        mine, foreign = [], []
        self._mine = {}
        for rid, record, entries in items:
            if record is not None and _key(record) in owned:
                mine.append((rid, record))
                self._mine[rid] = _key(record)
            else:
                foreign += [(rid, e) for e in entries]
        return mine, foreign, backup

    def _add(self, record: Record) -> None:
        self.owned.add(_key(record))  # first: a write that gets no answer may still have been done
        try:
            self._write(record)
        except Refused:
            self.owned.discard(_key(record))
            raise

    def _delete(self, rid: str) -> None:
        self._erase(rid)
        if rid in self._mine:
            self.owned.discard(self._mine.pop(rid))


def _address(answer: str) -> str:
    """``answer`` as an IP address, "" when it is a name."""
    try:
        return str(ipaddress.ip_address(answer))
    except ValueError:
        return ""


def _entry(name: str, answer: str) -> Entry:
    """A record of ``name``: an address (A or AAAA) or another name (CNAME)."""
    ip = _address(answer)
    if not ip:
        return Entry("cname", name, "", target=answer)
    return Entry("dns6" if ":" in ip else "dns", name, ip)


# Pi-hole v6: its local DNS records and CNAME records are two lists in its config, dns.hosts and
# dns.cnameRecords, changed one item at a time. Items read "10.0.10.10 nas.home.arpa" and
# "media.home.arpa,nas.home.arpa"; IP Manager writes one name per item. dnsmasq reads a host record
# as soon as FTL writes it to its hosts folder, but a CNAME record only when FTL restarts.
HOSTS, CNAMES = "/config/dns/hosts", "/config/dns/cnameRecords"


class PiholeAPI(RestAPI):
    """Pi-hole's REST API (/api). ``session`` signs in with the password for the calls inside it and
    out again after them: Pi-hole keeps only a few sessions (webserver.api.max_sessions, 16)."""

    name = "Pi-hole"
    login_hint = "Check the password in the DNS server secret."
    rights_hint = (
        "An app password may only change settings with webserver.api.app_sudo on (Settings › All settings › "
        "Webserver and API); see docs/dns-servers.md."
    )

    def __init__(self, base: str, password: str, verify: bool = True, ca_file: str = "", timeout: int = 10):
        super().__init__(base, "", "", verify, ca_file, timeout)
        self.password, self.depth = password, 0
        self.headers = {}  # no basic auth: Pi-hole takes the password only to open a session

    def sign_in(self) -> None:
        got = self.request("POST", "/auth", {"password": self.password})
        session = got.get("session") if isinstance(got, dict) else None
        if not isinstance(session, dict) or not session.get("valid"):
            raise AdapterError("POST /auth: Pi-hole did not open a session. Is this its address?")
        self.headers = {"X-FTL-SID": str(session["sid"])} if session.get("sid") else {}  # no sid: no password

    @contextmanager
    def session(self) -> Iterator[None]:
        if self.depth == 0:
            self.sign_in()
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1
            if self.depth == 0 and self.headers:
                try:
                    self.request("DELETE", "/auth")
                except AdapterError:
                    pass  # the session ends by itself after webserver.session.timeout
                self.headers = {}


def _version(doc, part: str) -> str:
    v = doc.get("version", {}).get(part, {}).get("local", {}) if isinstance(doc, dict) else {}
    return str(v.get("version") or "?") if isinstance(v, dict) else "?"


class PiholeAdapter(DnsAdapter):
    label = "Pi-hole"
    config_path = "dns.hosts, dns.cnameRecords"
    pause, settle, timeout = 1.0, 10.0, 60.0  # seconds, after a restart: between tries, to see it stop, to come back
    restart = False  # a CNAME record was written or deleted, and FTL has not restarted since

    def _value(self, record: Record) -> str:
        where, f = record
        return f"{f['ip']} {f['name']}" if where == HOSTS else f"{f['name']},{f['target']}"

    def test(self) -> str:
        with self.api.session():
            doc = self.api.request("GET", "/info/version")
            self._items()  # checks the password can read the config
        return f"Pi-hole {_version(doc, 'core')}, FTL {_version(doc, 'ftl')}"

    def read(self):
        with self.api.session():
            return super().read()

    def apply(self, state, desired, remove, dry_run):
        self.restart = False
        with self.api.session():
            try:
                return super().apply(state, desired, remove, dry_run)
            except AdapterError:
                if self.restart:  # stopped after writing CNAME records: they still need the restart
                    with suppress(AdapterError):
                        self._commit()
                raise

    def _commit(self) -> list[str]:
        """Restart FTL once for all the CNAME records written with restart=false."""
        if not self.restart:
            return []
        self.restart = False  # once, whatever happens next
        try:
            self.api.request("POST", "/action/restartdns")
        except Refused as e:
            if e.status != 403:
                raise
            raise AdapterError(
                "Pi-hole may not restart (webserver.api.allow_destructive is off), so the CNAME records take "
                "effect at its next restart"
            ) from e
        except AdapterError:
            pass  # FTL may stop before it answers
        self._back()
        return ["Restarted Pi-hole's DNS server for the CNAME records"]

    def _back(self) -> None:
        """Wait until FTL has stopped and answers again, and sign in again if the restart lost the session.
        An FTL that never stops did not restart (say, it answered the restart with a 5xx)."""
        start, stopped = time.monotonic(), False
        while True:
            time.sleep(self.pause)
            try:
                self.api.request("GET", "/config/dns")
            except Refused as e:
                if e.status != 401:
                    raise
                self.api.sign_in()  # sessions are not restored (webserver.session.restore off)
                return
            except AdapterError as e:
                stopped = True
                if time.monotonic() - start > self.timeout:
                    raise AdapterError(
                        f"Pi-hole did not come back within {self.timeout:.0f} s of its restart: {e}"
                    ) from e
                continue
            if stopped:
                return
            if time.monotonic() - start > self.settle:
                raise AdapterError("Pi-hole did not restart, so the CNAME records take effect at its next restart")

    def render(self, entries: list[Entry]) -> str:
        return "".join(self._value(r) + "\n" for r in self.records(entries))  # the items as Pi-hole lists them

    def records(self, entries: list[Entry]) -> list[Record]:
        out: list[Record] = []
        for e in sorted(entries):
            out.append(
                (CNAMES, {"name": e.name, "target": e.target})
                if e.kind == "cname"
                else (HOSTS, {"ip": e.ip, "name": e.name})
            )
        return out

    def entries(self, records: list[Record]) -> list[Entry]:
        return [_entry(f["name"], f["ip"] if where == HOSTS else f["target"]) for where, f in records]

    def _items(self):
        doc = self.api.request("GET", "/config/dns")
        dns = doc.get("config", {}).get("dns") if isinstance(doc, dict) else None
        if not isinstance(dns, dict) or not all(isinstance(dns.get(k), list) for k in ("hosts", "cnameRecords")):
            raise AdapterError("Unexpected answer from Pi-hole for /config/dns")
        items = []
        for where, values in ((HOSTS, dns["hosts"]), (CNAMES, dns["cnameRecords"])):
            for v in map(str, values):
                rid = f"{where}/{urllib.parse.quote(v, safe='')}"
                if where == HOSTS:
                    ip, *names = v.split() or [""]
                    record = (HOSTS, {"ip": ip, "name": names[0]}) if len(names) == 1 else None
                    entries = [_entry(n, ip) for n in names]
                else:
                    parts = v.split(",")  # alias,target or alias,target,TTL
                    record = (CNAMES, {"name": parts[0], "target": parts[1]}) if len(parts) == 2 else None
                    entries = [_entry(parts[0], parts[1])] if len(parts) > 1 else []
                if record and self._value(record) != v:  # written by hand, with other spacing
                    record = None
                items.append((rid, record, entries))
        backup = json.dumps({"dns.hosts": dns["hosts"], "dns.cnameRecords": dns["cnameRecords"]}, indent=1)
        return items, backup

    def _call(self, method: str, path: str) -> None:
        """A CNAME change takes restart=false: _commit restarts FTL once, after all of them."""
        if path.startswith(CNAMES + "/"):
            self.restart = True  # before the call: one that gets no answer may still be done
            path += "?restart=false"
        self.api.request(method, path)

    def _write(self, record: Record) -> None:
        self._call("PUT", f"{record[0]}/{urllib.parse.quote(self._value(record), safe='')}")

    def _erase(self, rid: str) -> None:
        try:
            self._call("DELETE", rid)
        except Refused as e:
            if e.status != 404:  # 404: someone deleted it since the read, which is what was wanted
                raise

    def queries(self, since: float) -> list[Query]:
        with self.api.session():
            doc = self.api.request("GET", f"/queries?from={int(since)}&length={MAX_QUERIES}")
        rows = doc.get("queries") if isinstance(doc, dict) else None
        if not isinstance(rows, list):
            raise AdapterError("Unexpected answer from Pi-hole for /queries")
        out = []
        for q in rows:
            client = q.get("client") if isinstance(q, dict) else None
            if isinstance(client, dict) and client.get("ip") and isinstance(q.get("time"), int | float):
                out.append(Query(str(client["ip"]), str(client.get("name") or ""), float(q["time"])))
        return out


# AdGuard Home: DNS rewrites, each a domain and its answer (an address, or a name for a CNAME), added
# and deleted with their whole content. Newer versions can turn a rewrite off ("enabled": false).
REWRITE = "rewrite"
NANOS = re.compile(r"(\.\d{6})\d+")


class AdGuardAPI(RestAPI):
    name = "AdGuard Home"
    login_hint = "Check the user and the password in the DNS server secret."
    rights_hint = "Is the user one of AdGuard Home's users?"


class AdGuardAdapter(DnsAdapter):
    label = "AdGuard Home"
    config_path = "Filters › DNS rewrites"

    def test(self) -> str:
        doc = self.api.request("GET", "/status")
        self._items()
        version = doc.get("version", "?") if isinstance(doc, dict) else "?"
        return f"AdGuard Home {version}"

    def records(self, entries: list[Entry]) -> list[Record]:
        return [(REWRITE, {"domain": e.name, "answer": e.ip or e.target}) for e in sorted(entries)]

    def entries(self, records: list[Record]) -> list[Entry]:
        return [_entry(f["domain"], f["answer"]) for _, f in records]

    def _items(self):
        got = self.api.request("GET", "/rewrite/list")
        if not isinstance(got, list) or not all(isinstance(r, dict) for r in got):
            raise AdapterError("Unexpected answer from AdGuard Home for /rewrite/list")
        items = []
        for r in got:
            domain, answer = str(r.get("domain", "")), str(r.get("answer", ""))
            # "A" and "AAAA" keep the upstream answer for that type: an exception, not a record
            entries = [] if answer in ("A", "AAAA") else [_entry(domain, answer)]
            on = r.get("enabled") is not False  # one turned off in AdGuard Home is the user's now
            record = (REWRITE, {"domain": domain, "answer": answer}) if on and entries else None
            items.append((json.dumps(r, sort_keys=True), record, entries))  # deleted as listed, "enabled" too
        return items, json.dumps(got, indent=1)

    def _write(self, record: Record) -> None:
        self.api.send("POST", "/rewrite/add", record[1])  # answers 200 with no JSON

    def _erase(self, rid: str) -> None:
        self.api.send("POST", "/rewrite/delete", json.loads(rid))  # deleting one that is gone is no error

    def queries(self, since: float) -> list[Query]:
        out: list[Query] = []
        older = ""
        while len(out) < MAX_QUERIES:
            q = f"?limit={PAGE}" + (f"&older_than={urllib.parse.quote(older)}" if older else "")
            doc = self.api.request("GET", "/querylog" + q)
            rows = doc.get("data") if isinstance(doc, dict) else None
            if not isinstance(rows, list):
                raise AdapterError("Unexpected answer from AdGuard Home for /querylog")
            for r in rows:
                try:  # RFC 3339 with nanoseconds; Python 3.11 reads at most microseconds
                    at = datetime.fromisoformat(NANOS.sub(r"\1", str(r["time"]))).timestamp()
                except (KeyError, TypeError, ValueError):
                    continue
                if at < since:
                    return out
                info = r.get("client_info")
                name = info.get("name") if isinstance(info, dict) else ""
                if r.get("client"):
                    out.append(Query(str(r["client"]), str(name or ""), at))
            last, older = older, str(doc.get("oldest") or "")
            if len(rows) < PAGE or not older or older == last:
                return out
        return out


def _url(s: Settings) -> str:
    return s.get("dns.url").rstrip("/")


def _api(s: Settings, cls: type[RestAPI], path: str, *login: str) -> RestAPI:
    url = _url(s)
    problem = http_client.check_url(url, "DNS server", "http://10.0.10.53")
    if problem:
        raise AdapterError(problem)
    password = secret(s, "dns.secret_file", "dns-secret", "IPM_DNS_SECRET", "password for the DNS server")
    return cls(url + path, *login, password, s.get("dns.verify_tls"), s.get("dns.ca_file"), int(s.get("dns.timeout")))


def _pihole(s: Settings) -> DnsAdapter:
    return PiholeAdapter(_api(s, PiholeAPI, "/api"), Owned(s, f"pihole {_url(s)}"))


def _adguard(s: Settings) -> DnsAdapter:
    if not s.get("dns.user"):
        raise AdapterError("No AdGuard Home user: enter it under Settings › DNS server.")
    return AdGuardAdapter(_api(s, AdGuardAPI, "/control", s.get("dns.user")), Owned(s, f"adguard {_url(s)}"))


# Type: (label, factory)
DNS_ADAPTERS: dict[str, tuple[str, Callable[[Settings], DnsAdapter]]] = {
    "pihole": ("Pi-hole v6", _pihole),
    "adguard": ("AdGuard Home", _adguard),
}


def server_name(settings: Settings) -> str:
    """The DNS server's label: its name in the settings, else its type."""
    return settings.get("dns.name") or DNS_ADAPTERS.get(settings.get("dns.adapter"), ("DNS server",))[0]


def make_dns_adapter(settings: Settings) -> DnsAdapter | None:
    if not settings.get("dns.url"):
        return None
    kind = settings.get("dns.adapter")
    if kind not in DNS_ADAPTERS:
        raise AdapterError(f"Unknown DNS server type {kind!r}: use {' or '.join(DNS_ADAPTERS)}")
    return DNS_ADAPTERS[kind][1](settings)
