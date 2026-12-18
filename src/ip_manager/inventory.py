"""Subnets and hosts: reads, validated writes, and usage numbers."""

from __future__ import annotations

import ipaddress
import sqlite3
from collections.abc import Iterable, Mapping

from . import validation as val
from .db import now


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
        sql = "SELECT h.*, s.name AS subnet_name FROM hosts h JOIN subnets s ON s.id = h.subnet_id"
        rows = self.con.execute(
            sql + (" WHERE h.subnet_id = ?" if subnet_id else ""), (subnet_id,) if subnet_id else ()
        )
        return sorted((dict(r) for r in rows), key=lambda h: h["hostname"])

    def host(self, host_id: int) -> dict | None:
        row = self.con.execute(
            "SELECT h.*, s.name AS subnet_name FROM hosts h JOIN subnets s ON s.id = h.subnet_id WHERE h.id = ?",
            (host_id,),
        ).fetchone()
        return dict(row) if row else None

    def save_subnet(self, form: Mapping, subnet_id: int | None = None) -> tuple[dict | None, list[val.Problem]]:
        others = [s for s in self.subnets() if s["id"] != subnet_id]
        values, problems = val.validate_subnet(form, others, self.hosts(), subnet_id)
        if val.errors(problems):
            return None, problems
        ts = now()
        try:
            subnet_id = self._write_subnet(values, subnet_id, ts)
        except sqlite3.IntegrityError:
            return None, [val.Problem("name", "Another subnet with this name or CIDR was just saved. Try again.")]
        return self.subnet(subnet_id), problems

    def _write_subnet(self, values: dict, subnet_id: int | None, ts: str) -> int:
        with self.con:
            if subnet_id:
                self.con.execute(
                    "UPDATE subnets SET name=:name, cidr=:cidr, vlan=:vlan, gateway=:gateway, dhcp_start=:dhcp_start,"
                    " dhcp_end=:dhcp_end, notes=:notes, updated_at=:ts WHERE id=:id",
                    {**values, "ts": ts, "id": subnet_id},
                )
            else:
                subnet_id = self.con.execute(
                    "INSERT INTO subnets (name, cidr, vlan, gateway, dhcp_start, dhcp_end, notes, created_at,"
                    " updated_at) VALUES (:name, :cidr, :vlan, :gateway, :dhcp_start, :dhcp_end, :notes, :ts, :ts)",
                    {**values, "ts": ts},
                ).lastrowid
            self._rehome(self.subnets())
        return subnet_id

    def _rehome(self, subnets: list[dict]) -> None:
        """Keep every host in the most specific of ``subnets`` that contains its address."""
        for h in self.con.execute("SELECT id, ip, subnet_id FROM hosts").fetchall():
            home = val.subnet_of(h["ip"], subnets)
            if home and home["id"] != h["subnet_id"]:
                self.con.execute("UPDATE hosts SET subnet_id = ? WHERE id = ?", (home["id"], h["id"]))

    def delete_subnet(self, subnet_id: int) -> str | None:
        """Returns an error message if the subnet has hosts that no subnet around it can take."""
        others = [s for s in self.subnets() if s["id"] != subnet_id]
        n = sum(not val.subnet_of(h["ip"], others) for h in self.hosts(subnet_id))
        if n:
            return f"Move or delete its {n} host(s) first."
        with self.con:
            self._rehome(others)
            self.con.execute("DELETE FROM subnets WHERE id = ?", (subnet_id,))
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
        ts = now()
        try:
            host_id = self._write_host(values, host_id, source, source_ref, ts)
        except sqlite3.IntegrityError:
            return None, [val.Problem("ip", "Another host with this name, IP or MAC was just saved. Try again.")]
        return self.host(host_id), problems

    def _write_host(self, values: dict, host_id: int | None, source: str, source_ref: str, ts: str) -> int:
        with self.con:
            if host_id:
                self.con.execute(
                    "UPDATE hosts SET hostname=:hostname, subnet_id=:subnet_id, ip=:ip, mac=:mac, type=:type,"
                    " tags=:tags, notes=:notes, updated_at=:ts WHERE id=:id",
                    {**values, "ts": ts, "id": host_id},
                )
            else:
                host_id = self.con.execute(
                    "INSERT INTO hosts (hostname, subnet_id, ip, mac, type, tags, notes, source, source_ref,"
                    " created_at, updated_at) VALUES (:hostname, :subnet_id, :ip, :mac, :type, :tags, :notes,"
                    " :source, :ref, :ts, :ts)",
                    {**values, "source": source, "ref": source_ref, "ts": ts},
                ).lastrowid
        return host_id

    def delete_hosts(self, host_ids: Iterable[int]) -> list[str]:
        ids = list(host_ids)
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        names = [r[0] for r in self.con.execute(f"SELECT hostname FROM hosts WHERE id IN ({marks})", ids)]  # noqa: S608
        with self.con:
            self.con.execute(f"DELETE FROM hosts WHERE id IN ({marks})", ids)  # noqa: S608
        return names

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
        }

    def cells(
        self, subnet: Mapping, hosts: list[Mapping], block: int = 0, subnets: Iterable[Mapping] = ()
    ) -> list[dict]:
        """One /24 block of the address map: state of each address, in order.

        ``subnets`` adds the system addresses and pools of the subnets around and inside this one;
        each lies inside its own subnet, so the ones elsewhere never match.
        """
        net = val.network(subnet)
        first = int(net.network_address) + block * 256
        count = min(256, net.num_addresses - block * 256)
        by_ip = {int(ipaddress.IPv4Address(h["ip"])): h for h in hosts}
        system = {}
        for s in [*subnets, subnet]:  # this subnet's own labels win
            system |= val.system_addresses(s)
        pools = [p for p in map(val.pool, [subnet, *subnets]) if p]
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
                    "label": system.get(n, ""),
                }
            )
        return out
