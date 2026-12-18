"""Validation rules for subnets and hosts, and the next-free-address search.

Pure functions over plain dicts, so the web forms, the CSV import and the
tests all go through the same rules.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass

HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TAG_RE = re.compile(r"[^a-z0-9_.-]+")
MIN_PREFIX, MAX_PREFIX = 16, 30


@dataclass
class Problem:
    field: str
    message: str
    fix_label: str = ""
    fix_value: str = ""
    warning: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


def errors(problems: Iterable[Problem]) -> list[Problem]:
    return [p for p in problems if not p.warning]


def normalize_mac(value: str) -> str | None:
    """aa:bb:cc:dd:ee:ff in lower case, or None if it is not a MAC address."""
    digits = re.sub(r"[:.\-]", "", value.strip().lower())
    if not re.fullmatch(r"[0-9a-f]{12}", digits):
        return None
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def is_random_mac(mac: str) -> bool:
    """Locally administered bit set: what phones use for private Wi-Fi addresses."""
    return bool(int(mac[:2], 16) & 0b10)


def suggest_hostname(value: str) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", value.strip().lower()).strip("-")
    return re.sub(r"-{2,}", "-", s)[:63].strip("-")


def clean_tags(value: str | Iterable[str]) -> str:
    items = value.split(",") if isinstance(value, str) else value
    out: list[str] = []
    for t in items:
        t = TAG_RE.sub("-", t.strip().lower()).strip("-")
        if t and t not in out:
            out.append(t)
    return ",".join(out)


def network(subnet: Mapping) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(subnet["cidr"])


def pool(subnet: Mapping) -> tuple[int, int] | None:
    if not subnet.get("dhcp_start") or not subnet.get("dhcp_end"):
        return None
    return int(ipaddress.IPv4Address(subnet["dhcp_start"])), int(ipaddress.IPv4Address(subnet["dhcp_end"]))


def in_pool(subnet: Mapping, ip: str) -> bool:
    p = pool(subnet)
    return bool(p and p[0] <= int(ipaddress.IPv4Address(ip)) <= p[1])


def pool_label(subnet: Mapping) -> str:
    """'.200–.249' when both ends share the first three octets, else the full range."""
    if not pool(subnet):
        return ""
    a, b = subnet["dhcp_start"], subnet["dhcp_end"]
    if a.rsplit(".", 1)[0] == b.rsplit(".", 1)[0]:
        return f".{a.rsplit('.', 1)[1]}–.{b.rsplit('.', 1)[1]}"
    return f"{a}–{b}"


def pool_size(subnet: Mapping) -> int:
    p = pool(subnet)
    return p[1] - p[0] + 1 if p else 0


def system_addresses(subnet: Mapping) -> dict[int, str]:
    """Addresses no host may take: network, broadcast and gateway, by integer value."""
    net = network(subnet)
    out = {int(net.network_address): "network", int(net.broadcast_address): "broadcast"}
    if subnet.get("gateway"):
        out[int(ipaddress.IPv4Address(subnet["gateway"]))] = "gateway"
    return out


def containing(ip: str, subnets: Iterable[Mapping]) -> list[Mapping]:
    """Every subnet that holds ``ip``, the most specific first."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return []
    return sorted((s for s in subnets if addr in network(s)), key=lambda s: -network(s).prefixlen)


def subnet_of(ip: str, subnets: Iterable[Mapping]) -> Mapping | None:
    """Where a new host with this address goes: its network, the smallest subnet with a gateway that holds it,
    or else the smallest subnet that holds it. A subnet without a gateway inside a network is a block of it."""
    holders = containing(ip, subnets)
    return next((s for s in holders if s.get("gateway")), holders[0] if holders else None)


def around(subnet: Mapping, subnets: Iterable[Mapping]) -> list[Mapping]:
    """The subnets that hold ``subnet``, the most specific first."""
    net = network(subnet)
    return [s for s in containing(str(net.network_address), subnets) if network(s).prefixlen < net.prefixlen]


def inside(subnet: Mapping, subnets: Iterable[Mapping]) -> list[Mapping]:
    net = network(subnet)
    return [s for s in subnets if network(s) != net and network(s).subnet_of(net)]


def reserved(subnet: Mapping, subnets: list[Mapping]) -> tuple[dict[int, tuple[str, Mapping]], list[Mapping]]:
    """What a host of ``subnet`` can't take: system addresses (by integer, with their kind and subnet), and the
    subnets whose DHCP pool lies in its range.

    The network, broadcast and gateway of this subnet, of the ones around it and of the routed ones inside it (with
    a gateway) count. A subnet inside it without a gateway is a block of its range: its edges are ordinary addresses.
    """
    up, down = around(subnet, subnets), inside(subnet, subnets)
    system = {}
    for s in [*(s for s in down if s.get("gateway")), *reversed(up), subnet]:  # this subnet's own kinds win
        system |= {n: (kind, s) for n, kind in system_addresses(s).items()}
    return system, [s for s in [subnet, *up, *down] if pool(s)]


def next_free(subnet: Mapping, used: Iterable[str], subnets: list[Mapping], after: str | None = None) -> str | None:
    """First address of the subnet that no host, system address or pool takes.

    With ``after``, the search starts at the address following it and wraps around,
    which is what the "Next free" button steps through.
    """
    net = network(subnet)
    system, pools = reserved(subnet, subnets)
    taken = {int(ipaddress.IPv4Address(ip)) for ip in used} | set(system)
    skip = [pool(s) for s in pools]
    first, last = int(net.network_address), int(net.broadcast_address)
    start = first
    if after:
        try:
            a = int(ipaddress.IPv4Address(after))
            if first <= a <= last:
                start = a + 1
        except ValueError:
            pass
    span = last - first + 1
    i = 0
    while i < span:
        n = first + (start - first + i) % span
        end = next((b for a, b in skip if a <= n <= b), None)
        if end is not None:
            i += min(end, last) - n + 1  # jump over the range, but not past the end of this subnet
        elif n in taken:
            i += 1
        else:
            return str(ipaddress.IPv4Address(n))
    return None


def validate_subnet(
    form: Mapping, others: list[Mapping], hosts: list[Mapping] = (), subnet_id: int | None = None
) -> tuple[dict, list[Problem]]:
    """``others``: the other subnets. ``hosts``: every host; ``subnet_id`` tells this subnet's own apart when editing.

    Subnets may sit inside each other. The pool and gateway are checked against every host in the range, and so are
    the network and broadcast of a subnet with a gateway; those of a block without one only against its own hosts.
    A host that leaves the range must land in another subnet.
    """
    p: list[Problem] = []
    v = {
        "name": str(form.get("name", "")).strip(),
        "cidr": str(form.get("cidr", "")).strip(),
        "vlan": None,
        "gateway": str(form.get("gateway", "")).strip(),
        "dhcp_start": str(form.get("dhcp_start", "")).strip(),
        "dhcp_end": str(form.get("dhcp_end", "")).strip(),
        "notes": str(form.get("notes", "")).strip(),
    }
    if not v["name"]:
        p.append(Problem("name", "Give the subnet a name, such as Servers or IoT."))
    elif len(v["name"]) > 64:
        p.append(Problem("name", "Keep the name under 64 characters."))
    elif any(o["name"].lower() == v["name"].lower() for o in others):
        p.append(Problem("name", f"There is already a subnet called {v['name']}."))

    net = None
    try:
        net = ipaddress.ip_network(v["cidr"], strict=True)
    except ValueError:
        try:
            fixed = ipaddress.ip_network(v["cidr"], strict=False)
            p.append(Problem("cidr", f"{v['cidr']} has host bits set.", f"Use {fixed}", str(fixed)))
        except ValueError:
            p.append(Problem("cidr", "Enter a network in CIDR form, such as 192.168.1.0/24."))
    if net is not None:
        if net.version != 4:
            p.append(Problem("cidr", "Only IPv4 subnets are supported."))
            net = None
        elif not MIN_PREFIX <= net.prefixlen <= MAX_PREFIX:
            p.append(Problem("cidr", f"Use a prefix between /{MIN_PREFIX} and /{MAX_PREFIX}."))
            net = None
        else:
            v["cidr"] = str(net)
            for o in others:
                if net == network(o):
                    p.append(Problem("cidr", f"There is already a subnet with this CIDR: {o['name']}."))

    vlan = str(form.get("vlan", "") or "").strip()
    if vlan:
        if vlan.isdigit() and 1 <= int(vlan) <= 4094:
            v["vlan"] = int(vlan)
        else:
            p.append(Problem("vlan", "A VLAN ID is a number from 1 to 4094."))

    def address(field: str, label: str) -> ipaddress.IPv4Address | None:
        try:
            a = ipaddress.IPv4Address(v[field])
        except ValueError:
            p.append(Problem(field, f"{label} is not an IPv4 address."))
            return None
        if net is not None:
            if a not in net:
                p.append(Problem(field, f"{a} is outside {net}."))
                return None
            if net.prefixlen < 31 and a in (net.network_address, net.broadcast_address):
                p.append(
                    Problem(field, f"{a} is the {'network' if a == net.network_address else 'broadcast'} address.")
                )
                return None
        return a

    gw = address("gateway", "The gateway") if v["gateway"] else None
    if bool(v["dhcp_start"]) != bool(v["dhcp_end"]):
        p.append(
            Problem(
                "dhcp_end" if v["dhcp_start"] else "dhcp_start",
                "Give both ends of the DHCP pool, or neither.",
            )
        )
    elif v["dhcp_start"]:
        a, b = address("dhcp_start", "The pool start"), address("dhcp_end", "The pool end")
        if a and b:
            if a > b:
                p.append(Problem("dhcp_end", "The pool ends before it starts."))
            elif gw and a <= gw <= b:
                p.append(Problem("gateway", "The gateway is inside the DHCP pool."))

    if net is not None and not errors(p):
        mine = pool(v)
        for o in [*around(v, others), *inside(v, others)]:
            theirs = pool(o)
            if v["gateway"] and in_pool(o, v["gateway"]):
                p.append(Problem("gateway", f"The gateway is inside the DHCP pool of {o['name']}."))
            if mine and theirs and mine[0] <= theirs[1] and theirs[0] <= mine[1]:
                p.append(Problem("dhcp_start", f"The pool overlaps the DHCP pool of {o['name']}."))
            if mine and o["gateway"] and in_pool(v, o["gateway"]):
                p.append(Problem("dhcp_start", f"The pool covers the gateway of {o['name']}."))
        outside = [
            h["hostname"]
            for h in hosts
            if subnet_id
            and h["subnet_id"] == subnet_id
            and ipaddress.IPv4Address(h["ip"]) not in net
            and not subnet_of(h["ip"], others)
        ]
        if outside:
            p.append(
                Problem(
                    "cidr",
                    f"{len(outside)} host(s) would end up outside the subnet: {', '.join(outside[:5])}.",
                )
            )
        in_range = [h for h in hosts if ipaddress.IPv4Address(h["ip"]) in net]
        pooled = [h["hostname"] for h in in_range if in_pool(v, h["ip"])]
        if pooled:
            p.append(Problem("dhcp_start", f"{len(pooled)} host(s) would be inside the pool: {', '.join(pooled[:5])}."))
        sysaddr = system_addresses(v)
        kinds = [(h, sysaddr.get(int(ipaddress.IPv4Address(h["ip"])))) for h in in_range]
        gw = [h["hostname"] for h, kind in kinds if kind == "gateway"]
        edge = [
            h["hostname"]
            for h, kind in kinds
            if kind in ("network", "broadcast") and (v["gateway"] or (subnet_id and h["subnet_id"] == subnet_id))
        ]
        if gw:
            p.append(Problem("gateway", f"{', '.join(gw)} already use(s) that address."))
        if edge:
            p.append(Problem("cidr", f"{', '.join(edge)} already use(s) the network or broadcast address."))
    return v, p


def validate_host(form: Mapping, subnets: Mapping[int, Mapping], others: list[Mapping]) -> tuple[dict, list[Problem]]:
    """``subnets``: all subnets by id. ``others``: every other host (not the one being edited)."""
    p: list[Problem] = []
    v = {
        "hostname": str(form.get("hostname", "")).strip(),
        "subnet_id": None,
        "ip": str(form.get("ip", "")).strip(),
        "mac": str(form.get("mac", "") or "").strip(),
        "type": str(form.get("type", "static")).strip(),
        "tags": clean_tags(form.get("tags", "") or ""),
        "notes": str(form.get("notes", "") or "").strip(),
    }
    used = [h["ip"] for h in others]

    name = v["hostname"]
    if not name:
        p.append(Problem("hostname", "Enter a hostname."))
    elif not HOSTNAME_RE.fullmatch(name):
        fix = suggest_hostname(name)
        p.append(
            Problem(
                "hostname",
                "Use lowercase letters, digits and hyphens only.",
                f"Use “{fix}”" if fix and HOSTNAME_RE.fullmatch(fix) else "",
                fix if fix and HOSTNAME_RE.fullmatch(fix) else "",
            )
        )
    elif any(h["hostname"] == name for h in others):
        p.append(Problem("hostname", f"{name} is already a host."))

    if v["type"] not in ("static", "reservation"):
        p.append(Problem("type", "Choose static or DHCP reservation."))

    subnet = None
    try:
        subnet = subnets.get(int(form.get("subnet_id") or 0))
    except (TypeError, ValueError):
        pass
    if subnet is None:
        p.append(Problem("subnet_id", "Choose a subnet."))
    else:
        v["subnet_id"] = subnet["id"]

    ip = None
    try:
        ip = ipaddress.IPv4Address(v["ip"])
        v["ip"] = str(ip)
    except ValueError:
        p.append(Problem("ip", "Enter an IPv4 address." if not v["ip"] else f"{v['ip']} is not an IPv4 address."))
    if ip is not None and subnet is not None:
        nxt = next_free(subnet, used, list(subnets.values()))
        fix = (f"Use {nxt}", nxt) if nxt else ("", "")
        system, pools = reserved(subnet, list(subnets.values()))
        pool_of = next((s for s in pools if in_pool(s, str(ip))), None)
        if ip not in network(subnet):
            p.append(Problem("ip", f"{ip} is outside {subnet['name']} ({subnet['cidr']}).", *fix))
        elif int(ip) in system:
            kind, owner = system[int(ip)]
            p.append(Problem("ip", f"{ip} is the {kind} address of {owner['name']}.", *fix))
        elif pool_of:
            p.append(
                Problem(
                    "ip",
                    f"Inside the DHCP pool ({pool_label(pool_of)}). "
                    "The router could hand this address to another device.",
                    *fix,
                )
            )
        else:
            owner = next((h for h in others if h["ip"] == str(ip)), None)
            if owner:
                p.append(Problem("ip", f"{ip} already belongs to {owner['hostname']}.", *fix))

    if v["mac"]:
        mac = normalize_mac(v["mac"])
        if mac is None:
            p.append(Problem("mac", "Not a MAC address. Use the form aa:bb:cc:dd:ee:ff."))
        else:
            v["mac"] = mac
            owner = next((h for h in others if h["mac"] == mac), None)
            if owner:
                p.append(Problem("mac", f"Already used by {owner['hostname']} ({owner['ip']})."))
            elif is_random_mac(mac) and v["type"] == "reservation":
                p.append(
                    Problem(
                        "mac",
                        "This looks like a randomised (private) MAC. Turn that off on the device, "
                        "or the reservation will stop matching.",
                        warning=True,
                    )
                )
    elif v["type"] == "reservation":
        p.append(Problem("mac", "A reservation needs a MAC address."))
    v["mac"] = v["mac"] or None

    if len(v["notes"]) > 2000:
        p.append(Problem("notes", "Keep notes under 2000 characters."))
    return v, p
