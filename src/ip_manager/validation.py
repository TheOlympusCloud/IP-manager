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
MAX_CHECK_PORTS = 8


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


def split_aliases(value: str | None) -> list[str]:
    """Alias names from a comma or space separated list, in lower case, without repeats."""
    return list(dict.fromkeys(a for a in re.split(r"[\s,]+", (value or "").lower()) if a))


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


def next_free(subnet: Mapping, used: Iterable[str], after: str | None = None) -> str | None:
    """First address outside the pool that no host or system address uses.

    With ``after``, the search starts at the address following it and wraps around,
    which is what the "Next free" button steps through.
    """
    net = network(subnet)
    taken = {int(ipaddress.IPv4Address(ip)) for ip in used} | set(system_addresses(subnet))
    p = pool(subnet)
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
    for i in range(span):
        n = first + (start - first + i) % span
        if n in taken or (p and p[0] <= n <= p[1]):
            continue
        return str(ipaddress.IPv4Address(n))
    return None


def validate_subnet(form: Mapping, others: list[Mapping], hosts: list[Mapping] = ()) -> tuple[dict, list[Problem]]:
    """``others``: the other subnets. ``hosts``: hosts already in this subnet (when editing)."""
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
                if net.overlaps(ipaddress.ip_network(o["cidr"])):
                    p.append(Problem("cidr", f"Overlaps {o['name']} ({o['cidr']})."))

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
        outside = [h["hostname"] for h in hosts if ipaddress.IPv4Address(h["ip"]) not in net]
        if outside:
            p.append(
                Problem(
                    "cidr",
                    f"{len(outside)} host(s) would end up outside the subnet: {', '.join(outside[:5])}.",
                )
            )
        inside = [h["hostname"] for h in hosts if in_pool(v, h["ip"])]
        if inside:
            p.append(Problem("dhcp_start", f"{len(inside)} host(s) would be inside the pool: {', '.join(inside[:5])}."))
        clash = [h["hostname"] for h in hosts if int(ipaddress.IPv4Address(h["ip"])) in system_addresses(v)]
        if clash:
            p.append(Problem("gateway", f"{', '.join(clash)} already use(s) that address."))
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
        "aliases": split_aliases(str(form.get("aliases", "") or "")),
        "notes": str(form.get("notes", "") or "").strip(),
        "check_ping": str(form.get("check_ping", "")).lower() in ("1", "true", "on"),
        "check_ports": "",
    }
    used = [h["ip"] for h in others]
    alias_of = {a: h["hostname"] for h in others for a in split_aliases(h.get("aliases"))}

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
    elif name in alias_of:
        p.append(Problem("hostname", f"{name} is already an alias of {alias_of[name]}."))

    for a in v["aliases"]:
        if not HOSTNAME_RE.fullmatch(a):
            p.append(Problem("aliases", f"“{a}” is not a valid name. Use letters, digits and hyphens, no domain."))
        elif a == name:
            p.append(Problem("aliases", f"{a} is already this host's name."))
        elif any(h["hostname"] == a for h in others):
            p.append(Problem("aliases", f"{a} is already a host."))
        elif a in alias_of:
            p.append(Problem("aliases", f"{a} is already an alias of {alias_of[a]}."))
    v["aliases"] = ",".join(v["aliases"])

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
        nxt = next_free(subnet, used)
        fix = (f"Use {nxt}", nxt) if nxt else ("", "")
        sysaddr = system_addresses(subnet)
        if ip not in network(subnet):
            p.append(Problem("ip", f"{ip} is outside {subnet['name']} ({subnet['cidr']}).", *fix))
        elif int(ip) in sysaddr:
            p.append(Problem("ip", f"{ip} is the {sysaddr[int(ip)]} address of {subnet['name']}.", *fix))
        elif in_pool(subnet, str(ip)):
            p.append(
                Problem(
                    "ip",
                    f"Inside the DHCP pool ({pool_label(subnet)}). "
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

    raw = [x for x in re.split(r"[\s,]+", str(form.get("check_ports", "") or "")) if x]
    bad = next((x for x in raw if not (re.fullmatch(r"[0-9]{1,5}", x) and 1 <= int(x) <= 65535)), None)
    ports = list(dict.fromkeys(int(x) for x in raw)) if bad is None else []
    if bad is not None:
        p.append(Problem("check_ports", f"“{bad}” is not a TCP port. Use numbers from 1 to 65535."))
    elif len(ports) > MAX_CHECK_PORTS:
        p.append(Problem("check_ports", f"Check at most {MAX_CHECK_PORTS} ports."))
    else:
        v["check_ports"] = ",".join(map(str, ports))
    return v, p
