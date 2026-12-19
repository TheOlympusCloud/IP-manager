"""Subnets and hosts: reads, validated writes, and usage numbers."""

from __future__ import annotations

import ipaddress
import sqlite3
from collections.abc import Iterable, Mapping

from . import audit
from . import validation as val
from .db import now

DHCP_SET = ", ".join(f"{k}=:{k}" for k in val.DHCP_FIELDS)
DHCP_COLUMNS = ", ".join(val.DHCP_FIELDS)
DHCP_VALUES = ", ".join(f":{k}" for k in val.DHCP_FIELDS)
HOSTS_SQL = (
    "SELECT h.*, s.name AS subnet_name, s.ipv6_prefix AS subnet_ipv6_prefix"
    " FROM hosts h JOIN subnets s ON s.id = h.subnet_id"
)


def _host(row: sqlite3.Row) -> dict:
    """A host row, with ``ipv6_address``: its full IPv6 address, or "" while it or its subnet's prefix is unset."""
    h = dict(row)
    h["ipv6_address"] = val.ipv6_address(h.pop("subnet_ipv6_prefix"), h["ipv6"])
    return h


class Inventory:
    def __init__(self, con: sqlite3.Connection):
        self.con = con

    def subnets(self) -> list[dict]:
        rows = [dict(r) for r in self.con.execute("SELECT * FROM subnets")]
        return sorted(rows, key=lambda s: ipaddress.IPv4Network(s["cidr"]))

    def subnet(self, subnet_id: int) -> dict | None:
        row = self.con.execute("SELECT * FROM subnets WHERE id = ?", (subnet_id,)).fetchone()
        return dict(row) if row else None

    def hosts(self, subnet_id: int | None = None) -> list[dict]:
        rows = self.con.execute(
            HOSTS_SQL + (" WHERE h.subnet_id = ?" if subnet_id else ""), (subnet_id,) if subnet_id else ()
        )
        return sorted(map(_host, rows), key=lambda h: h["hostname"])

    def host(self, host_id: int) -> dict | None:
        row = self.con.execute(HOSTS_SQL + " WHERE h.id = ?", (host_id,)).fetchone()
        return _host(row) if row else None

    def save_subnet(self, form: Mapping, subnet_id: int | None = None) -> tuple[dict | None, list[val.Problem]]:
        others = [s for s in self.subnets() if s["id"] != subnet_id]
        values, problems = val.validate_subnet(form, others, self.hosts(), subnet_id)
        if val.errors(problems):
            return None, problems
        old = self.subnet(subnet_id) if subnet_id else None
        if (
            values["ipv6_mode"] == "tracked"
            and old
            and (old["ipv6_mode"], old["ipv6_iface"]) == ("tracked", values["ipv6_iface"])
        ):
            values["ipv6_prefix"] = old["ipv6_prefix"]  # the one last read from the router, until the next read
        try:
            subnet_id = self._write_subnet(values, subnet_id, now())
        except sqlite3.IntegrityError:
            return None, [val.Problem("name", "Another subnet with this name or CIDR was just saved. Try again.")]
        subnet = self.subnet(subnet_id)
        audit.change(self.con, "subnet", "subnet", subnet["name"], old, subnet)
        return subnet, problems

    def _write_subnet(self, values: dict, subnet_id: int | None, ts: str) -> int:
        with self.con:
            if subnet_id:
                self.con.execute(
                    "UPDATE subnets SET name=:name, cidr=:cidr, vlan=:vlan, gateway=:gateway, dhcp_start=:dhcp_start,"  # noqa: S608
                    " dhcp_end=:dhcp_end, notes=:notes, ipv6_mode=:ipv6_mode, ipv6_prefix=:ipv6_prefix,"
                    f" ipv6_iface=:ipv6_iface, {DHCP_SET}, updated_at=:ts WHERE id=:id",
                    {**values, "ts": ts, "id": subnet_id},
                )
            else:
                subnet_id = self.con.execute(
                    "INSERT INTO subnets (name, cidr, vlan, gateway, dhcp_start, dhcp_end, notes, ipv6_mode,"  # noqa: S608
                    f" ipv6_prefix, ipv6_iface, {DHCP_COLUMNS}, created_at, updated_at) VALUES (:name, :cidr, :vlan,"
                    " :gateway, :dhcp_start, :dhcp_end, :notes, :ipv6_mode, :ipv6_prefix, :ipv6_iface,"
                    f" {DHCP_VALUES}, :ts, :ts)",
                    {**values, "ts": ts},
                ).lastrowid
            self._rehome(self.subnets())
        return subnet_id

    def _rehome(self, subnets: list[dict]) -> None:
        """Move each host whose subnet is gone from ``subnets`` or no longer holds its address."""
        by_id = {s["id"]: s for s in subnets}
        for h in self.con.execute("SELECT id, ip, subnet_id FROM hosts").fetchall():
            own = by_id.get(h["subnet_id"])
            if own and ipaddress.IPv4Address(h["ip"]) in val.network(own):
                continue
            home = val.subnet_of(h["ip"], subnets)
            if home:
                self.con.execute("UPDATE hosts SET subnet_id = ? WHERE id = ?", (home["id"], h["id"]))

    def delete_subnet(self, subnet_id: int) -> str | None:
        """Returns an error message if the subnet has hosts that no subnet around it can take."""
        others = [s for s in self.subnets() if s["id"] != subnet_id]
        mine = self.hosts(subnet_id)
        n = sum(not val.subnet_of(h["ip"], others) for h in mine)
        if n:
            return f"Move or delete its {n} host(s) first."
        moves = val.ipv6_moves(mine, others, self.hosts())
        if moves:
            return " ".join(moves[:5]) + " Change or clear their IPv6 interface ID first."
        old = self.subnet(subnet_id)
        with self.con:
            self._rehome(others)
            self.con.execute("DELETE FROM subnets WHERE id = ?", (subnet_id,))
        if old:
            audit.change(self.con, "subnet", "subnet", old["name"], old, None)
        return None

    def check_host(self, form: Mapping, host_id: int | None = None) -> tuple[dict, list[val.Problem]]:
        subnets = {s["id"]: s for s in self.subnets()}
        others = [h for h in self.hosts() if h["id"] != host_id]
        return val.validate_host(form, subnets, others)

    def save_host(
        self, form: Mapping, host_id: int | None = None, source: str = "manual", source_ref: str = ""
    ) -> tuple[dict | None, list[val.Problem]]:
        """``source`` and ``source_ref`` are only stored for a new host."""
        values, problems = self.check_host(form, host_id)
        if val.errors(problems):
            return None, problems
        old = self.host(host_id) if host_id else None
        try:
            host_id = self._write_host(values, host_id, source, source_ref, now())
        except sqlite3.IntegrityError:
            return None, [
                val.Problem("ip", "Another host with this name, IP, IPv6 address or MAC was just saved. Try again.")
            ]
        host = self.host(host_id)
        audit.change(self.con, "host", "host", host["hostname"], old, host)
        return host, problems

    def _write_host(self, values: dict, host_id: int | None, source: str, source_ref: str, ts: str) -> int:
        with self.con:
            if host_id:
                self.con.execute(
                    "UPDATE hosts SET hostname=:hostname, subnet_id=:subnet_id, ip=:ip, ipv6=:ipv6, mac=:mac,"  # noqa: S608
                    " type=:type, tags=:tags, aliases=:aliases, notes=:notes, check_ping=:check_ping,"
                    f" check_ports=:check_ports, {DHCP_SET}, updated_at=:ts WHERE id=:id",
                    {**values, "ts": ts, "id": host_id},
                )
            else:
                host_id = self.con.execute(
                    "INSERT INTO hosts (hostname, subnet_id, ip, ipv6, mac, type, tags, aliases, notes, check_ping,"  # noqa: S608
                    f" check_ports, {DHCP_COLUMNS}, source, source_ref, created_at, updated_at) VALUES (:hostname,"
                    " :subnet_id, :ip, :ipv6, :mac, :type, :tags, :aliases, :notes, :check_ping, :check_ports,"
                    f" {DHCP_VALUES}, :source, :ref, :ts, :ts)",
                    {**values, "source": source, "ref": source_ref, "ts": ts},
                ).lastrowid
        return host_id

    def delete_hosts(self, host_ids: Iterable[int]) -> list[str]:
        ids = list(host_ids)
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        old = [h for h in map(self.host, dict.fromkeys(ids)) if h]
        with self.con:
            self.con.execute(f"DELETE FROM hosts WHERE id IN ({marks})", ids)  # noqa: S608
        for h in old:
            audit.change(self.con, "host", "host", h["hostname"], h, None)
        return [h["hostname"] for h in old]

    def track_prefixes(self, found: Mapping[str, str]) -> None:
        """Store the prefix the router reports for each tracked subnet's interface (``found``: interface to /64,
        an interface without one left out)."""
        for s in self.subnets():
            new = found.get(s["ipv6_iface"], "") if s["ipv6_mode"] == "tracked" else s["ipv6_prefix"]
            if new == s["ipv6_prefix"]:
                continue
            with self.con:
                self.con.execute("UPDATE subnets SET ipv6_prefix = ? WHERE id = ?", (new, s["id"]))
            summary = f"IPv6 prefix of {s['name']} is now {new or 'unknown'} (was {s['ipv6_prefix'] or 'unknown'})"
            audit.record(
                self.con,
                "subnet",
                "prefix",
                s["name"],
                summary,
                {"ipv6_prefix": s["ipv6_prefix"]},
                {"ipv6_prefix": new},
            )

    @staticmethod
    def usage(subnet: Mapping, hosts: list[Mapping]) -> dict:
        net = val.network(subnet)
        size = net.num_addresses - (2 if net.prefixlen < 31 else 0) - (1 if subnet.get("gateway") else 0)
        static = sum(h["type"] == "static" for h in hosts)
        reserved = len(hosts) - static
        return {
            "size": size,
            "static": static,
            "reserved": reserved,
            "used": len(hosts),
            "free": size - len(hosts),
            "pool": val.pool_size(subnet),
            "ipv6": sum(bool(h.get("ipv6")) for h in hosts),
        }

    def cells(self, subnet: Mapping, hosts: list[Mapping], subnets: list[Mapping], block: int = 0) -> list[dict]:
        """One /24 block of the address map: state of each address, in order.

        System addresses and pools are the ones a host of this subnet can't take (``val.reserved``).
        """
        net = val.network(subnet)
        first = int(net.network_address) + block * 256
        count = min(256, net.num_addresses - block * 256)
        by_ip = {int(ipaddress.IPv4Address(h["ip"])): h for h in hosts}
        system, pooled = val.reserved(subnet, subnets)
        pools = [val.pool(s) for s in pooled]
        out = []
        for n in range(first, first + count):
            host = by_ip.get(n)
            pool_ = any(a <= n <= b for a, b in pools)
            state = (
                "system" if n in system else ("static" if host["type"] == "static" else "reserved") if host else "free"
            )
            out.append(
                {
                    "ip": str(ipaddress.IPv4Address(n)),
                    "octet": n & 0xFF,
                    "state": state,
                    "in_pool": pool_,
                    "host": host,
                    "label": system[n][0] if n in system else "",
                }
            )
        return out
