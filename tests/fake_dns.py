"""In-memory stand-ins for the APIs of Pi-hole v6 and AdGuard Home.

Each answers what ``sync.dns`` sends, with the shapes their documentation gives: Pi-hole keeps
``dns.hosts`` ("IP NAME [NAME…]") and ``dns.cnameRecords`` ("ALIAS,TARGET[,TTL]") as lists in its
config, adds and deletes one URL-encoded item per call, refuses an item it has (400) or lacks (404),
and answers only inside a session. AdGuard Home lists rewrites as ``{domain, answer, enabled}``, adds
and deletes them with a JSON body and answers those with an empty 200.
"""

from __future__ import annotations

import copy
import ipaddress
import urllib.parse
from contextlib import contextmanager

from ip_manager.sync import AdapterError
from ip_manager.sync.api import Refused

LISTS = {"/config/dns/hosts": "hosts", "/config/dns/cnameRecords": "cnameRecords"}


class FakePihole:
    def __init__(self):
        self.dns = {"hosts": [], "cnameRecords": [], "upstreams": ["9.9.9.9"]}
        self.queries: list[dict] = []  # newest first, as Pi-hole lists them
        self.calls: list[tuple[str, str]] = []
        self.logins = self.logouts = 0
        self.open = 0
        self.fail_on: tuple[str, str] | None = None  # (method, path) that fails
        self.fail_with: type[AdapterError] = Refused
        self.keep_failed_write = False  # a failed write that the server did carry out (no answer came)

    @contextmanager
    def session(self):
        if not self.open:
            self.logins += 1
        self.open += 1
        try:
            yield
        finally:
            self.open -= 1
            if not self.open:
                self.logouts += 1

    def writes(self) -> list[tuple[str, str]]:
        return [c for c in self.calls if c[0] in ("PUT", "DELETE")]

    def request(self, method: str, path: str, body=None):
        if not self.open:
            raise Refused(f"{method} {path}: Pi-hole refused the login.", 401)
        self.calls.append((method, path))
        if method == "GET" and path == "/info/version":
            return {"version": {"core": {"local": {"version": "v6.1.4"}}, "ftl": {"local": {"version": "v6.2.3"}}}}
        if method == "GET" and path == "/config/dns":
            return {"config": {"dns": copy.deepcopy(self.dns)}, "took": 0.001}
        if method == "GET" and path.startswith("/queries?"):
            q = urllib.parse.parse_qs(path.partition("?")[2])
            since, length = float(q["from"][0]), int(q["length"][0])
            return {"queries": [x for x in self.queries if x["time"] >= since][:length], "recordsTotal": 0}
        where, _, item = path.rpartition("/")
        if where in LISTS and method in ("PUT", "DELETE"):
            return self._change(method, path, LISTS[where], urllib.parse.unquote(item))
        raise Refused(f"{method} {path}: 404 Not Found", 404)

    def _change(self, method: str, path: str, key: str, item: str):
        items = self.dns[key]
        if self.fail_on == (method, path):
            if self.keep_failed_write:
                items.append(item)
            raise self.fail_with(f"{method} {path}: 400 Bad Request: fake")
        if method == "DELETE":
            if item not in items:
                raise Refused(f"DELETE {path}: 404 Not Found: Item not found", 404)
            items.remove(item)
            return None
        if item in items:
            raise Refused(f"PUT {path}: 400 Bad Request: Item already present", 400)
        if key == "hosts":
            ipaddress.ip_address(item.split()[0])  # Pi-hole checks the address
        items.append(item)
        return {"took": 0.001}


class FakeAdGuard:
    def __init__(self, enabled_field: bool = True):
        self.rewrites: list[dict] = []
        self.log: list[dict] = []  # newest first
        self.calls: list[tuple[str, str]] = []
        self.enabled_field = enabled_field  # v0.107.56 and later list "enabled"
        self.fail_on: tuple[str, str] | None = None

    def add(self, domain: str, answer: str, enabled: bool = True) -> None:
        """A rewrite made in AdGuard Home itself."""
        self.rewrites.append({"domain": domain, "answer": answer, "enabled": enabled})

    def writes(self) -> list[tuple[str, str]]:
        return [c for c in self.calls if c[0] == "POST"]

    def _listed(self, r: dict) -> dict:
        return r if self.enabled_field else {"domain": r["domain"], "answer": r["answer"]}

    def request(self, method: str, path: str, body=None):
        self.calls.append((method, path))
        if method == "GET" and path == "/status":
            return {"version": "v0.107.57", "running": True, "protection_enabled": True}
        if method == "GET" and path == "/rewrite/list":
            return [self._listed(dict(r)) for r in self.rewrites]
        if method == "GET" and path.startswith("/querylog?"):
            q = urllib.parse.parse_qs(path.partition("?")[2])
            limit, older = int(q["limit"][0]), q.get("older_than", [""])[0]
            rows = self.log
            if older:
                i = next((i for i, r in enumerate(rows) if r["time"] == older), len(rows))
                rows = rows[i + 1 :]
            page = rows[:limit]
            return {"data": copy.deepcopy(page), "oldest": page[-1]["time"] if page else ""}
        raise Refused(f"{method} {path}: 404 Not Found", 404)

    def send(self, method: str, path: str, body=None) -> bytes:
        self.calls.append((method, path))
        if self.fail_on == (method, path):
            raise Refused(f"{method} {path}: 400 Bad Request: fake")
        if method == "POST" and path == "/rewrite/add":
            self.add(body["domain"], body["answer"])
            return b""
        if method == "POST" and path == "/rewrite/delete":
            # matches what it is sent; "enabled" when it is listed
            self.rewrites = [r for r in self.rewrites if self._listed(dict(r)) != body]
            return b""
        raise Refused(f"{method} {path}: 404 Not Found", 404)
