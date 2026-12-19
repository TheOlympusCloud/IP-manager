"""In-memory stand-ins for the REST APIs of MikroTik RouterOS 7 and OPNsense.

Each answers ``request(method, path, body)`` as ``sync.api.RestAPI`` does, with the shapes the
routers' documentation and source give: RouterOS lists records with string values and an ``.id``
like ``*1``; OPNsense answers searches with ``rows`` and refuses an invalid entry with
``{"result": "failed", "validations": ...}`` and HTTP 200.
"""

from __future__ import annotations

import copy
import ipaddress
import itertools
import uuid

from ip_manager.sync import AdapterError
from ip_manager.sync.api import Refused

LEASES, DNS, ARP = "/ip/dhcp-server/lease", "/ip/dns/static", "/ip/arp"


class FakeRouterOS:
    def __init__(self, hide_type_a: bool = True):
        self.tables: dict[str, list[dict]] = {LEASES: [], DNS: [], ARP: []}
        self.resource: dict | list = {"version": "7.16.1 (stable)", "board-name": "hAP ax3", "platform": "MikroTik"}
        self.hide_type_a = hide_type_a  # RouterOS before 7.16 left out type=A
        self.calls: list[tuple[str, str]] = []
        self.fail_on: tuple[str, str] | None = None  # (method, path) that fails
        self.fail_with: type[AdapterError] = Refused  # how: the router says no, or AdapterError for a timeout
        self.drop_writes = False  # answer a PUT as if it worked, keep nothing
        self._ids = itertools.count(1)

    def add(self, path: str, **fields) -> dict:
        """Put a record on the router as someone else would; keyword names use _ for -."""
        r = {".id": f"*{next(self._ids):X}", "dynamic": "false", "disabled": "false"}
        r |= {k.replace("_", "-"): v for k, v in fields.items()}
        self.tables[path].append(r)
        return r

    def writes(self) -> list[tuple[str, str]]:
        return [c for c in self.calls if c[0] in ("PUT", "DELETE", "PATCH", "POST")]

    def request(self, method: str, path: str, body=None):
        self.calls.append((method, path))
        if self.fail_on == (method, path):
            raise self.fail_with(f"{method} {path}: 400 Bad Request: failure: fake")
        if method == "GET" and path == "/system/resource":
            return copy.deepcopy(self.resource)
        if method == "GET" and path in self.tables:
            out = copy.deepcopy(self.tables[path])
            for r in out:
                if self.hide_type_a and r.get("type") == "A":
                    del r["type"]
            return out
        if method == "PUT" and path in self.tables:
            self._check(path, body)
            r = self.add(path, **{k.replace("-", "_"): v for k, v in body.items()})
            if self.drop_writes:
                self.tables[path].remove(r)
            return r
        table, _, rid = path.rpartition("/")
        if method == "DELETE" and table in self.tables:
            for r in self.tables[table]:
                if r[".id"] == rid:
                    self.tables[table].remove(r)
                    return None
            raise Refused(f"DELETE {path}: 404 Not Found", 404)
        raise AdapterError(f"{method} {path}: 400 Bad Request: no such command")

    def _check(self, path: str, body: dict) -> None:
        if not all(isinstance(v, str) for v in body.values()):
            raise Refused(f"PUT {path}: 400 Bad Request: values must be strings", 400)
        if path == LEASES:
            for r in self.tables[LEASES]:
                if r.get("dynamic") == "false" and r.get("mac-address", "").upper() == body["mac-address"].upper():
                    raise Refused(
                        f"PUT {path}: 400 Bad Request: failure: already have static lease for this client", 400
                    )
        if path == DNS and body.get("type") == "CNAME" and not body.get("cname"):
            raise Refused(f"PUT {path}: 400 Bad Request: missing cname", 400)


# OPNsense: (search path, add path, delete path prefix, the key fields are posted under), by table
OPN_TABLES = {
    "dnsmasq": ("/dnsmasq/settings/search_host", "/dnsmasq/settings/add_host", "/dnsmasq/settings/del_host/", "host"),
    "kea": (
        "/kea/dhcpv4/search_reservation",
        "/kea/dhcpv4/add_reservation",
        "/kea/dhcpv4/del_reservation/",
        "reservation",
    ),
    "unbound": (
        "/unbound/settings/search_host_override",
        "/unbound/settings/add_host_override",
        "/unbound/settings/del_host_override/",
        "host",
    ),
}
# Fields OPNsense fills in that IP Manager does not send
DEFAULTS = {
    "dnsmasq": {"local": "0", "client_id": "", "lease_time": "", "ignore": "0", "set_tag": "", "comments": ""},
    "kea": {"next_server": "", "server_hostname": "", "boot_file_name": "", "client_id": ""},
    "unbound": {"mxprio": "", "mx": "", "ttl": "", "txtdata": "", "addptr": "1", "aliases": ""},
}


class FakeOPNsense:
    def __init__(self):
        self.tables: dict[str, dict[str, dict]] = {"dnsmasq": {}, "kea": {}, "unbound": {}}
        self.subnets: dict[str, str] = {}  # uuid: CIDR
        self.leases: dict[str, list[dict]] = {"dnsmasq": [], "kea": []}
        self.reconfigured: list[str] = []
        self.calls: list[tuple[str, str]] = []
        self.refuse: str = ""  # a validation message for the next add

    def add(self, table: str, **fields) -> str:
        u = str(uuid.uuid4())
        self.tables[table][u] = DEFAULTS[table] | fields
        return u

    def subnet(self, cidr: str) -> str:
        u = str(uuid.uuid4())
        self.subnets[u] = cidr
        return u

    def writes(self) -> list[tuple[str, str]]:
        return [c for c in self.calls if c[0] == "POST"]

    def request(self, method: str, path: str, body=None):
        self.calls.append((method, path))
        for table, (search, add, delete, key) in OPN_TABLES.items():
            if method == "GET" and path == search:
                return {"rows": [{"uuid": u, **f} for u, f in self.tables[table].items()], "rowCount": 0}
            if method == "POST" and path == add:
                return self._add(table, body[key])
            if method == "POST" and path.startswith(delete):
                gone = self.tables[table].pop(path.removeprefix(delete), None)
                return {"result": "deleted" if gone else "not found"}
        if method == "GET" and path == "/kea/dhcpv4/search_subnet":
            return {"rows": [{"uuid": u, "subnet": c, "description": ""} for u, c in self.subnets.items()]}
        if method == "POST" and path.endswith("/service/reconfigure"):
            self.reconfigured.append(path.split("/")[1])
            return {"status": "ok"}
        if method == "GET" and path == "/dnsmasq/leases/search":
            return {"rows": self.leases["dnsmasq"]}
        if method == "GET" and path == "/kea/leases4/search":
            return {"rows": self.leases["kea"]}
        raise AdapterError(f"{method} {path}: 404 Not Found")

    def _add(self, table: str, fields: dict) -> dict:
        if self.refuse:
            why, self.refuse = self.refuse, ""
            return {"result": "failed", "validations": {f"{table}.ip": why}}
        if table == "kea":
            net = self.subnets.get(fields.get("subnet", ""))
            if not net or ipaddress.ip_address(fields["ip_address"]) not in ipaddress.ip_network(net):
                return {"result": "failed", "validations": {"reservation.ip_address": "Address not in subnet"}}
        if table == "dnsmasq" and fields.get("hwaddr"):
            for f in self.tables["dnsmasq"].values():
                if f.get("hwaddr") and f.get("ip", "").split(",")[0] == fields["ip"].split(",")[0]:
                    return {"result": "failed", "validations": {"host.ip": "IP address already in use"}}
            fields = {**fields, "hwaddr": fields["hwaddr"].upper()}  # stored upper-case: the adapter must not mind
        return {"result": "saved", "uuid": self.add(table, **fields)}
