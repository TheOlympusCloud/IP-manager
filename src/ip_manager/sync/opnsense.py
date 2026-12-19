"""OPNsense adapter: DHCP reservations and DNS names over the REST API (/api), with one of two DHCP servers.

- ``dnsmasq`` (OPNsense 25.1 and later): each host is one entry under Services › Dnsmasq DNS & DHCP ›
  Hosts: its name and domain, its IPv4 and IPv6 address, the MAC of a reservation, and its aliases as
  CNAMEs (``cnames``, OPNsense 25.7 and later).
- ``kea``: a reservation is a Kea DHCPv4 reservation, and every DNS name an Unbound host override: an A
  record per IPv4 address, AAAA per IPv6. Unbound has no CNAME records, so an alias is a copy of its
  host's records under the alias name, as Unbound's own host aliases are.

IP Manager owns the entries whose description is ``ipm`` (``ipm alias of <name>`` for an alias copy).
ISC DHCP has no API for its static mappings, so it is not supported.
"""

from __future__ import annotations

import ipaddress
import json
import re

from ..validation import normalize_mac
from . import AdapterError, Entry, Lease, Leases
from .api import MARK, ApiAdapter, Record, Refused, split
from .openwrt import _ipv4

# The DHCP servers it can write to, with their names on the Settings page
BACKENDS = {"dnsmasq": "Dnsmasq DNS & DHCP", "kea": "Kea DHCP, with names in Unbound"}
# Where each kind of record lives: (API path, item name, the key its fields are posted under)
TABLES = {
    "dnsmasq": ("/dnsmasq/settings", "host", "host"),
    "kea": ("/kea/dhcpv4", "reservation", "reservation"),
    "unbound": ("/unbound/settings", "host_override", "host"),
}
SERVICES = {"dnsmasq": ("dnsmasq",), "kea": ("kea", "unbound")}  # reconfigured after an apply
LEASES = {"dnsmasq": "/dnsmasq/leases/search", "kea": "/kea/leases4/search"}
ALIAS = MARK + " alias of "
UUID = re.compile(r"[0-9a-f-]{36}")


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return value.strip()


def _ips(value: str) -> tuple[str, str]:
    """The first IPv4 and the first IPv6 address in a comma separated list."""
    ips = [_ip(x) for x in value.split(",") if x.strip()]
    return next((x for x in ips if ":" not in x), ""), next((x for x in ips if ":" in x), "")


def host_fields(r: dict) -> dict[str, str]:
    """A dnsmasq host as ``records`` writes it."""
    v4, v6 = _ips(str(r.get("ip", "")))
    f = {"host": str(r.get("host", "")), "domain": str(r.get("domain", "")), "ip": ",".join(x for x in (v4, v6) if x)}
    if r.get("hwaddr"):
        f["hwaddr"] = (normalize_mac(str(r["hwaddr"])) or str(r["hwaddr"])).lower()
    cnames = sorted(x.strip() for x in str(r.get("cnames", "")).split(",") if x.strip())
    if cnames:
        f["cnames"] = ",".join(cnames)
    return f | {"descr": str(r.get("descr", ""))}


def reservation_fields(r: dict) -> dict[str, str]:
    """A Kea reservation as ``records`` writes it; its subnet is found from its address when it is added."""
    mac = str(r.get("hw_address", ""))
    return {
        "ip_address": _ip(str(r.get("ip_address", ""))),
        "hw_address": normalize_mac(mac) or mac,
        "hostname": str(r.get("hostname", "")),
        "description": str(r.get("description", "")),
    }


def override_fields(r: dict) -> dict[str, str]:
    """An Unbound host override as ``records`` writes it."""
    keys = ("enabled", "hostname", "domain", "rr", "server", "description")
    f = {k: str(r.get(k, "")) for k in keys}
    f["server"] = _ip(f["server"])
    return f


def foreign_entry(table: str, f: dict[str, str]) -> Entry | None:
    """The entry of a record IP Manager did not write, to find the ones that clash with the inventory."""
    if table == "kea":
        return Entry("reservation", f["hostname"], f["ip_address"], f["hw_address"])
    if table == "unbound":
        kind = {"A": "dns", "AAAA": "dns6"}.get(f["rr"])
        return Entry(kind, f"{f['hostname']}.{f['domain']}", f["server"]) if kind else None
    if f["host"] == "*":
        return None  # a wildcard
    v4 = _ips(f["ip"])[0]
    if f.get("hwaddr"):
        return Entry("reservation", f["host"], v4, f["hwaddr"])
    return Entry("dns", f"{f['host']}.{f['domain']}", v4)


def _override(fqdn: str, rr: str, ip: str, description: str = MARK) -> Record:
    host, domain = split(fqdn)
    f = {"enabled": "1", "hostname": host, "domain": domain, "rr": rr, "server": ip, "description": description}
    return "unbound", f


class OPNsenseAdapter(ApiAdapter):
    label = "OPNsense"

    def __init__(self, api, domain: str, dhcp: str = "dnsmasq"):
        super().__init__(api, domain)
        self.dhcp = dhcp
        self.config_path = "Dnsmasq hosts" if dhcp == "dnsmasq" else "Kea reservations, Unbound host overrides"
        self._subnets: list[tuple[ipaddress.IPv4Network, str]] | None = None

    def _tables(self) -> tuple[str, ...]:
        return ("dnsmasq",) if self.dhcp == "dnsmasq" else ("kea", "unbound")

    def _rows(self, path: str) -> list[dict]:
        got = self.api.request("GET", path)
        rows = got.get("rows") if isinstance(got, dict) else None
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise AdapterError(f"Unexpected answer from OPNsense for {path}")
        return rows

    def _search(self, table: str) -> list[dict]:
        base, item, _ = TABLES[table]
        return self._rows(f"{base}/search_{item}")

    def test(self) -> str:
        counts = []
        for t in self._tables():
            n, item = len(self._search(t)), TABLES[t][1].replace("_", " ")
            counts.append(f"{n} {item}{'' if n == 1 else 's'}")
        return f"OPNsense with {self.dhcp}: {' and '.join(counts)}"

    def records(self, entries: list[Entry]) -> list[Record]:
        return self._dnsmasq(entries) if self.dhcp == "dnsmasq" else self._kea(entries)

    def _dnsmasq(self, entries: list[Entry]) -> list[Record]:
        hosts: dict[str, dict] = {}  # by DNS name: its addresses, MAC and aliases
        for e in entries:
            fqdn = f"{e.name}.{self.domain}" if e.kind == "reservation" else e.target or e.name
            h = hosts.setdefault(fqdn, {"v4": "", "v6": "", "mac": "", "cnames": []})
            if e.kind == "cname":
                h["cnames"].append(e.name)
            else:
                h["v6" if e.kind == "dns6" else "v4"] = e.ip
                h["mac"] = e.mac or h["mac"]
        out: list[Record] = []
        for fqdn, h in sorted(hosts.items()):
            host, domain = split(fqdn)
            f = {"host": host, "domain": domain, "ip": ",".join(x for x in (h["v4"], h["v6"]) if x)}
            f |= {"hwaddr": h["mac"]} if h["mac"] else {}
            f |= {"cnames": ",".join(sorted(h["cnames"]))} if h["cnames"] else {}
            out.append(("dnsmasq", f | {"descr": MARK}))
        return out

    def _kea(self, entries: list[Entry]) -> list[Record]:
        addresses: dict[str, list[tuple[str, str]]] = {}  # (rr, ip) by DNS name, for the aliases
        out: list[Record] = []
        for e in sorted(entries):
            fqdn = f"{e.name}.{self.domain}" if e.kind == "reservation" else e.name
            if e.kind == "reservation":
                f = {"ip_address": e.ip, "hw_address": e.mac, "hostname": e.name, "description": MARK}
                out.append(("kea", f))
            if e.kind != "cname":
                rr = "AAAA" if e.kind == "dns6" else "A"
                addresses.setdefault(fqdn, []).append((rr, e.ip))
                out.append(_override(fqdn, rr, e.ip))
        for e in sorted(entries):
            if e.kind == "cname":
                out += [_override(e.name, rr, ip, ALIAS + e.target) for rr, ip in addresses.get(e.target, [])]
        return out

    def entries(self, records: list[Record]) -> list[Entry]:
        out = []
        unbound = [f for where, f in records if where == "unbound"]
        for where, f in records:
            if where == "dnsmasq":
                fqdn = f"{f['host']}.{f['domain']}"
                v4, v6 = _ips(f["ip"])
                if f.get("hwaddr"):  # a reservation outside the home domain shows as changed
                    out.append(Entry("reservation", f["host"], v4 if f["domain"] == self.domain else "", f["hwaddr"]))
                else:
                    out.append(Entry("dns", fqdn, v4))
                out += [Entry("dns6", fqdn, v6)] if v6 else []
                out += [Entry("cname", c, "", target=fqdn) for c in f.get("cnames", "").split(",") if c]
            elif where == "kea":
                a = _override(f"{f['hostname']}.{self.domain}", "A", f["ip_address"])[1]
                whole = a in unbound  # a reservation without its A record shows as changed
                if whole:
                    unbound.remove(a)
                out.append(Entry("reservation", f["hostname"], f["ip_address"] if whole else "", f["hw_address"]))
        for f in unbound:
            fqdn = f"{f['hostname']}.{f['domain']}"
            if f["enabled"] != "1":
                continue
            if f["description"].startswith(ALIAS):
                out.append(Entry("cname", fqdn, "", target=f["description"][len(ALIAS) :]))
            elif f["rr"] in ("A", "AAAA"):
                out.append(Entry("dns" if f["rr"] == "A" else "dns6", fqdn, f["server"]))
        return out

    def _records(self):
        mine, foreign, raw = [], [], {}
        for table in self._tables():
            base, item, _ = TABLES[table]
            raw[table] = rows = self._search(table)
            for r in rows:
                uuid = str(r.get("uuid", ""))
                if not UUID.fullmatch(uuid):
                    raise AdapterError(f"Unexpected entry id from OPNsense in {base}/search_{item}: {uuid!r}")
                rid = f"{base}/del_{item}/{uuid}"
                fields = {"dnsmasq": host_fields, "kea": reservation_fields, "unbound": override_fields}[table](r)
                descr = fields.get("descr", fields.get("description", ""))
                if descr == MARK or (table == "unbound" and descr.startswith(ALIAS)):
                    mine.append((rid, (table, fields)))
                elif e := foreign_entry(table, fields):
                    foreign.append((rid, e))
        self._subnets = None  # read again at the next reservation
        return mine, foreign, json.dumps(raw, indent=1)

    def _subnet(self, ip: str) -> str:
        """The uuid of the Kea subnet that holds ``ip``."""
        if self._subnets is None:
            self._subnets = []
            for r in self._rows("/kea/dhcpv4/search_subnet"):
                try:
                    net = ipaddress.IPv4Network(str(r.get("subnet", "")), strict=False)
                except ValueError:
                    continue
                self._subnets.append((net, str(r.get("uuid", ""))))
        address = ipaddress.IPv4Address(ip)
        for net, uuid in self._subnets:
            if address in net:
                return uuid
        raise Refused(f"No Kea subnet holds {ip}. Add one under Services › Kea DHCP › Kea DHCPv4 › Subnets.")

    def _add(self, record: Record) -> None:
        table, fields = record
        base, item, key = TABLES[table]
        if table == "kea":
            fields = {**fields, "subnet": self._subnet(fields["ip_address"])}
        got = self.api.request("POST", f"{base}/add_{item}", {key: fields})
        if not isinstance(got, dict) or got.get("result") != "saved":
            why = got.get("validations") or got if isinstance(got, dict) else got
            name = fields.get("host") or fields.get("hostname")
            raise Refused(f"OPNsense refused the {item.replace('_', ' ')} {name}: {why}")

    def _delete(self, rid: str) -> None:
        got = self.api.request("POST", rid, {})
        if not isinstance(got, dict) or got.get("result") not in ("deleted", "not found"):
            raise AdapterError(f"Unexpected answer from OPNsense to deleting {rid}: {got}")

    def _commit(self) -> list[str]:
        steps = []
        for service in SERVICES[self.dhcp]:
            got = self.api.request("POST", f"/{service}/service/reconfigure", {})
            if not isinstance(got, dict) or str(got.get("status", "")).lower() != "ok":
                raise AdapterError(f"Reconfiguring {service} failed: {got}")
            steps.append(f"Reconfigured {service}")
        return steps

    def leases(self) -> Leases:
        got = []
        for r in self._rows(LEASES[self.dhcp]):
            mac, ip = normalize_mac(str(r.get("hwaddr", ""))), str(r.get("address", ""))
            name = str(r.get("hostname") or "")
            if mac and _ipv4(ip):
                got.append(Lease(mac, ip, "" if name == "*" else name))
        # FreeBSD's ARP table says nothing about when a device was last heard, so nothing counts as seen.
        return Leases(got, [])
