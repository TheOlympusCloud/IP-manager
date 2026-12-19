"""MikroTik RouterOS 7 adapter: static DHCP leases and static DNS records, over the REST API (/rest).

- A reservation becomes a static lease (address, MAC) with the comment ``ipm:<hostname>``, and an A
  record ``<hostname>.<domain>``: RouterOS does not put a static lease's name in its DNS.
- A static host becomes an A record, an IPv6 address an AAAA record, an alias a CNAME record.
- IP Manager owns the static leases whose comment starts with ``ipm:`` and the static DNS records whose
  comment is ``ipm``. Dynamic leases and DNS records are the router's own and are left alone.
"""

from __future__ import annotations

import ipaddress
import json
import re

from ..validation import normalize_mac
from . import AdapterError, Entry, Lease, Leases
from .api import MARK, ApiAdapter, Record, Refused
from .openwrt import RECENT, _ipv4

LEASES = "/ip/dhcp-server/lease"
DNS = "/ip/dns/static"
ARP = "/ip/arp"
RID = re.compile(r"\*[0-9A-Fa-f]{1,16}")  # a RouterOS .id, sent as it is: "%2A1" is refused


def _v6(value: str) -> str:
    try:
        return str(ipaddress.IPv6Address(value))
    except ValueError:
        return value


def _disabled(r: dict) -> dict[str, str]:
    """A disabled record never equals a wanted one, so the next apply deletes it and writes it again."""
    return {"disabled": "true"} if r.get("disabled") == "true" else {}


def lease_fields(r: dict) -> dict[str, str]:
    """A static lease as ``records`` writes it."""
    f = {"address": str(r.get("address", "")), "mac-address": str(r.get("mac-address", "")).upper()}
    return f | {"comment": str(r.get("comment", ""))} | _disabled(r)


def dns_fields(r: dict) -> dict[str, str]:
    """A static DNS record as ``records`` writes it. RouterOS may leave out the type of an A record."""
    kind = str(r.get("type") or "A")
    f = {"name": str(r.get("name", "")), "type": kind}
    if kind == "CNAME":
        f["cname"] = str(r.get("cname", ""))
    else:
        f["address"] = _v6(str(r.get("address", ""))) if kind == "AAAA" else str(r.get("address", ""))
    return f | {"comment": str(r.get("comment", ""))} | _disabled(r)


class MikroTikAdapter(ApiAdapter):
    label = "MikroTik RouterOS"
    config_path = "/ip dhcp-server lease, /ip dns static"

    def _list(self, path: str) -> list[dict]:
        got = self.api.request("GET", path)
        if not isinstance(got, list) or not all(isinstance(r, dict) for r in got):
            raise AdapterError(f"Unexpected answer from the router for {path}")
        return got

    def _rid(self, path: str, r: dict) -> str:
        if not RID.fullmatch(str(r.get(".id", ""))):
            raise AdapterError(f"Unexpected record id from the router in {path}: {r.get('.id')!r}")
        return f"{path}/{r['.id']}"

    def test(self) -> str:
        r = self.api.request("GET", "/system/resource")
        r = r[0] if isinstance(r, list) and r else r  # early 7.x answered with a list
        if not isinstance(r, dict):
            raise AdapterError("Unexpected answer from the router for /system/resource")
        self._list(LEASES)  # the login may read the leases
        return f"RouterOS {r.get('version', '?')} on {r.get('board-name', '?')}"

    def records(self, entries: list[Entry]) -> list[Record]:
        out: list[Record] = []
        for e in sorted(entries):
            if e.kind == "reservation":
                out.append((LEASES, {"address": e.ip, "mac-address": e.mac.upper(), "comment": f"{MARK}:{e.name}"}))
                out.append((DNS, {"name": f"{e.name}.{self.domain}", "type": "A", "address": e.ip, "comment": MARK}))
            elif e.kind == "cname":
                out.append((DNS, {"name": e.name, "type": "CNAME", "cname": e.target, "comment": MARK}))
            else:
                kind = "AAAA" if e.kind == "dns6" else "A"
                out.append((DNS, {"name": e.name, "type": kind, "address": e.ip, "comment": MARK}))
        return out

    def entries(self, records: list[Record]) -> list[Entry]:
        dns = [f for where, f in records if where == DNS]
        out = []
        for where, f in records:
            if where != LEASES:
                continue
            name = f["comment"].removeprefix(MARK + ":")
            a = {"name": f"{name}.{self.domain}", "type": "A", "address": f["address"], "comment": MARK}
            found = a in dns
            if found:
                dns.remove(a)
            whole = found and "disabled" not in f  # a reservation without its A record shows as changed
            out.append(Entry("reservation", name, f["address"] if whole else "", normalize_mac(f["mac-address"]) or ""))
        for f in dns:
            if "disabled" in f:
                continue
            if f["type"] == "CNAME":
                out.append(Entry("cname", f["name"], "", target=f["cname"]))
            elif f["type"] in ("A", "AAAA"):
                out.append(Entry("dns" if f["type"] == "A" else "dns6", f["name"], f["address"]))
        return out

    def _records(self):
        leases, dns = self._list(LEASES), self._list(DNS)
        mine, foreign = [], []
        for r in leases:
            if r.get("dynamic") == "true":
                continue
            rid, comment = self._rid(LEASES, r), str(r.get("comment", ""))
            if comment.startswith(MARK + ":"):
                mine.append((rid, (LEASES, lease_fields(r))))
            else:
                mac = normalize_mac(str(r.get("mac-address", ""))) or ""
                name = comment or str(r.get("host-name", ""))
                foreign.append((rid, Entry("reservation", name, str(r.get("address", "")), mac)))
        for r in dns:
            if r.get("dynamic") == "true" or r.get("regexp"):
                continue
            rid, record = self._rid(DNS, r), (DNS, dns_fields(r))
            if r.get("comment") == MARK:
                mine.append((rid, record))
            else:
                foreign += [(rid, e) for e in self.entries([record])]
        return mine, foreign, json.dumps({LEASES: leases, DNS: dns}, indent=1)

    def _add(self, record: Record) -> None:
        self.api.request("PUT", *record)

    def _delete(self, rid: str) -> None:
        try:
            self.api.request("DELETE", rid)
        except Refused as e:
            if e.status != 404:  # 404: someone deleted it since the read, which is what was wanted
                raise

    def leases(self) -> Leases:
        got = []
        for r in self._list(LEASES):
            ip = str(r.get("active-address") or r.get("address", ""))
            mac = normalize_mac(str(r.get("active-mac-address") or r.get("mac-address", "")))
            if r.get("status") == "bound" and mac and _ipv4(ip):
                got.append(Lease(mac, ip, str(r.get("host-name", ""))))
        seen = []
        for r in self._list(ARP):  # the status field came with RouterOS 7.14; before it nothing counts as seen
            mac, ip = normalize_mac(str(r.get("mac-address", ""))), str(r.get("address", ""))
            if str(r.get("status", "")).upper() in RECENT and mac and _ipv4(ip):
                seen.append((mac, ip))
        return Leases(got, seen)
