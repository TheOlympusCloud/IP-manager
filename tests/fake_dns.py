"""In-memory stand-ins for the APIs of Pi-hole v6 and AdGuard Home.

Each answers what ``sync.dns`` sends, with the shapes their documentation gives: Pi-hole keeps
``dns.hosts`` ("IP NAME [NAME…]") and ``dns.cnameRecords`` ("ALIAS,TARGET[,TTL]") as lists in its
config, adds and deletes one URL-encoded item per call, refuses an item it has (400) or lacks (404),
and answers only inside a session. A CNAME change without ``?restart=false``, or ``POST
/action/restartdns``, restarts FTL as Pi-hole does (``dns.cnameRecords`` has FLAG_RESTART_FTL):
the next ``downtime`` calls get no answer, and the session is gone unless sessions are restored.

AdGuard Home lists rewrites as ``{domain, answer, enabled}``, adds and deletes them with a JSON body,
and answers those with an empty 200.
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
        self.restarts = 0
        self.downtime = 2  # calls that get no answer while FTL restarts
        self.lag = 0  # calls the old FTL still answers after a restart, before it stops
        self.down = 0
        self.stopping = 0
        self.restore_sessions = True  # webserver.session.restore
        self.allow_destructive = True  # webserver.api.allow_destructive
        self.break_reads = False  # reading the config fails once something was written
        self.signed_in = False

    def sign_in(self) -> None:
        self.logins += 1
        self.signed_in = True

    @contextmanager
    def session(self):
        if not self.open:
            self.sign_in()
        self.open += 1
        try:
            yield
        finally:
            self.open -= 1
            if not self.open:
                self.logouts += 1
                self.signed_in = False

    def writes(self) -> list[tuple[str, str]]:
        return [c for c in self.calls if c[0] in ("PUT", "DELETE")]

    def _restart(self) -> None:
        self.restarts += 1
        self.stopping, self.down = self.lag, self.downtime
        self.signed_in = self.signed_in and self.restore_sessions

    def request(self, method: str, path: str, body=None):
        if self.stopping:
            self.stopping -= 1
        elif self.down:
            self.down -= 1
            raise AdapterError(f"{method} {path}: [Errno 111] Connection refused")
        if not self.open or not self.signed_in:
            raise Refused(f"{method} {path}: Pi-hole refused the login.", 401)
        self.calls.append((method, path))
        if method == "POST" and path == "/action/restartdns":
            if not self.allow_destructive:
                raise Refused(f"{method} {path}: not allowed.", 403)
            self._restart()
            return {"status": "success"}
        if self.break_reads and path == "/config/dns" and self.writes():
            raise AdapterError(f"{method} {path}: 502 Bad Gateway")
        if method == "GET" and path == "/info/version":
            return {"version": {"core": {"local": {"version": "v6.1.4"}}, "ftl": {"local": {"version": "v6.2.3"}}}}
        if method == "GET" and path == "/config/dns":
            return {"config": {"dns": copy.deepcopy(self.dns)}, "took": 0.001}
        if method == "GET" and path.startswith("/queries?"):
            q = urllib.parse.parse_qs(path.partition("?")[2])
            since, length = float(q["from"][0]), int(q["length"][0])
            return {"queries": [x for x in self.queries if x["time"] >= since][:length], "recordsTotal": 0}
        path, _, query = path.partition("?")
        where, _, item = path.rpartition("/")
        if where in LISTS and method in ("PUT", "DELETE"):
            out = self._change(method, path, LISTS[where], urllib.parse.unquote(item))
            if LISTS[where] == "cnameRecords" and "restart=false" not in query:
                self._restart()
            return out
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
