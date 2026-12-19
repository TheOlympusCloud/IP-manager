"""One-off import from NetBox CSV exports: prefixes, IP ranges (DHCP pools) and IP addresses.

Column names are matched loosely, so both "All data (CSV)" exports (``address``,
``dns_name``) and table exports (``IP Address``, ``DNS Name``) work. See
docs/netbox-import.md for how to produce the files.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import sqlite3
from dataclasses import dataclass, field

from . import validation as val
from .inventory import Inventory

COLUMNS = {
    "address": ("address", "ip_address"),
    "dns_name": ("dns_name",),
    "aliases": ("aliases", "dns_aliases", "cf_aliases", "cf_dns_aliases"),  # a custom field, if you keep one
    "mac": ("mac_address", "mac", "primary_mac_address"),
    "description": ("description",),
    "tags": ("tags",),
    "status": ("status",),
    "prefix": ("prefix",),
    "vlan": ("vlan_vid", "vid", "vlan"),
    "start": ("start_address",),
    "end": ("end_address",),
    "role": ("role",),
}
SKIP_STATUS = {"deprecated"}


@dataclass
class Report:
    created: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # "row N: reason"


def rows(text: str) -> list[dict[str, str]]:
    reader = csv.DictReader(io.StringIO(text))
    norm = {
        (h or ""): re.sub(r"[^a-z0-9]+", "_", (h or "").strip().lower()).strip("_") for h in reader.fieldnames or []
    }
    out = []
    for r in reader:
        clean = {norm[k]: (v or "").strip() for k, v in r.items() if k is not None}
        out.append({name: next((clean[a] for a in aliases if clean.get(a)), "") for name, aliases in COLUMNS.items()})
    return out


def _vlan(value: str) -> str:
    """'20', 'Servers (20)' or 'VLAN 20' -> '20'."""
    m = re.search(r"\((\d+)\)\s*$", value) or re.fullmatch(r"\D*?(\d+)", value)
    return m.group(1) if m else ""


def _named(addr: ipaddress.IPv4Interface, subnets: list[dict]) -> dict | None:
    """The subnet an address's own mask names: 10.1.9.2/16 is in 10.1.0.0/16 even when 10.1.9.0/24 exists."""
    return next((s for s in subnets if val.network(s) == addr.network), None)


def import_prefixes(inv: Inventory, text: str) -> Report:
    rep = Report()
    for n, r in enumerate(rows(text), start=2):
        if r["status"].lower() in SKIP_STATUS:
            rep.skipped.append(f"row {n}: status {r['status']}")
            continue
        name = r["description"] or r["role"] or r["prefix"]
        subnet, problems = inv.save_subnet({"name": name[:64], "cidr": r["prefix"], "vlan": _vlan(r["vlan"])})
        if subnet:
            rep.created.append(f"{subnet['name']} ({subnet['cidr']})")
        else:
            rep.skipped.append(f"row {n} ({r['prefix']}): " + " ".join(p.message for p in val.errors(problems)))
    return rep


def import_ranges(inv: Inventory, text: str) -> Report:
    """IP ranges become the DHCP pool of the subnet that contains them."""
    rep = Report()
    for n, r in enumerate(rows(text), start=2):
        try:
            first = ipaddress.ip_interface(r["start"])
            end = ipaddress.ip_interface(r["end"]).ip
        except ValueError:
            rep.skipped.append(f"row {n}: not an address range")
            continue
        start, subnets = first.ip, inv.subnets()
        subnet = _named(first, subnets) or val.subnet_of(str(start), [s for s in subnets if end in val.network(s)])
        if subnet is None:
            rep.skipped.append(f"row {n} ({start}-{end}): no subnet contains it")
            continue
        saved, problems = inv.save_subnet(
            {**subnet, "vlan": subnet["vlan"] or "", "dhcp_start": str(start), "dhcp_end": str(end)},
            subnet["id"],
        )
        if saved:
            rep.created.append(f"pool {start}-{end} in {subnet['name']}")
        else:
            rep.skipped.append(f"row {n} ({start}-{end}): " + " ".join(p.message for p in val.errors(problems)))
    return rep


def _aliases(inv: Inventory, form: dict, value: str) -> tuple[list[str], list[str]]:
    """The aliases to keep, each shortened to its first label like the hostname, and why the others
    were left out. A bad alias costs only itself, not the host."""
    keep, dropped = [], []
    for a in val.split_aliases(value):
        a = val.suggest_hostname(a.split(".")[0])
        if not a or a in keep:
            continue
        _, problems = inv.check_host({**form, "aliases": a})
        bad = [p.message for p in val.errors(problems) if p.field == "aliases"]
        dropped += bad
        if not bad:
            keep.append(a)
    return keep, dropped


def import_addresses(inv: Inventory, text: str) -> Report:
    rep = Report()
    subnets = inv.subnets()
    for n, r in enumerate(rows(text), start=2):
        if r["status"].lower() in SKIP_STATUS:
            rep.skipped.append(f"row {n}: status {r['status']}")
            continue
        try:
            iface = ipaddress.ip_interface(r["address"])
        except ValueError:
            rep.skipped.append(f"row {n}: no IP address")
            continue
        ip = iface.ip
        hostname = val.suggest_hostname(r["dns_name"].split(".")[0])
        if not hostname:
            rep.skipped.append(f"row {n} ({ip}): no DNS name to use as hostname")
            continue
        subnet = _named(iface, subnets) or val.subnet_of(str(ip), subnets)
        if subnet is None:
            rep.skipped.append(f"row {n} ({ip}): no subnet contains it; import prefixes first")
            continue
        form = {
            "hostname": hostname,
            "subnet_id": subnet["id"],
            "ip": str(ip),
            "mac": r["mac"],
            "type": "reservation" if r["mac"] else "static",
            "tags": r["tags"],
            "notes": r["description"],
        }
        aliases, dropped = _aliases(inv, form, r["aliases"])
        host, problems = inv.save_host({**form, "aliases": ",".join(aliases)}, source="import")
        if host:
            rep.created.append(f"{host['hostname']} {host['ip']}")
            rep.skipped += [f"row {n} ({hostname} {ip}): alias left out: {m}" for m in dropped]
        else:
            rep.skipped.append(f"row {n} ({hostname} {ip}): " + " ".join(p.message for p in val.errors(problems)))
    return rep


def run(con: sqlite3.Connection, prefixes: str = "", ranges: str = "", addresses: str = "", dry_run: bool = False):
    """Import in dependency order. A dry run works on an in-memory copy of the database."""
    target = con
    if dry_run:
        target = sqlite3.connect(":memory:")
        target.row_factory = sqlite3.Row
        con.backup(target)
        target.execute("PRAGMA foreign_keys = ON")
    inv = Inventory(target)
    out = {}
    for label, text, fn in (
        ("prefixes", prefixes, import_prefixes),
        ("ranges", ranges, import_ranges),
        ("addresses", addresses, import_addresses),
    ):
        if text:
            out[label] = fn(inv, text)
    return out
