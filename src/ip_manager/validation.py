"""Validation rules for subnets and hosts, and the next-free-address search.

Pure functions over plain dicts, so the web forms, the CSV import and the
tests all go through the same rules.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass

HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TAG_RE = re.compile(r"[^a-z0-9_.-]+")
MIN_PREFIX, MAX_PREFIX = 16, 30
MAX_CHECK_PORTS = 8
IPV6_MODES = ("", "static", "ula", "tracked")  # off, a fixed global prefix, a fixed ULA prefix, from the router
ULA = ipaddress.IPv6Network("fd00::/8")
GLOBAL = ipaddress.IPv6Network("2000::/3")
IFACE_RE = re.compile(r"[A-Za-z0-9_]{1,15}")  # an OpenWrt interface name, such as lan
IID_BITS = 64
# What a reservation gets from DHCP besides its address. A subnet's values are the defaults of its reservations.
DHCP_FIELDS = ("dhcp_lease", "dhcp_gateway", "dhcp_dns", "dhcp_boot", "dhcp_server", "dhcp_options")
LEASE_RE = re.compile(r"infinite|([0-9]{1,7})([smhdw]?)")  # dnsmasq's lease time
LEASE_UNIT = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
MIN_LEASE = 120  # dnsmasq gives at least two minutes
MAX_DNS = 4
BOOT_RE = re.compile(r"[A-Za-z0-9_.:/-]{1,127}")  # the BOOTP file field holds 128 bytes
# A DHCP option as dnsmasq takes it: its number or option:name, then its value. No spaces, quotes or
# wildcards, which the router's config scripts would split or expand.
OPTION_RE = re.compile(r"([0-9]{1,3}|option:[a-z0-9+-]{1,40})(,[A-Za-z0-9_.:,/+-]{0,250})?")
# dnsmasq refuses an option it cannot read, and then does not start: no DHCP and no DNS. So options are checked
# against its own table (opttab in dnsmasq's src/dhcp-common.c). These are the names it takes, without the ones
# it sets itself (hostname, lease-time, client-id…), which it refuses, and without the newest (91, 92, 108, 114),
# which an older dnsmasq on the router does not know by name; numbers work for all of them.
OPTION_NAMES = {
    "netmask": 1, "time-offset": 2, "router": 3, "dns-server": 6, "log-server": 7, "lpr-server": 9,
    "boot-file-size": 13, "domain-name": 15, "swap-server": 16, "root-path": 17, "extension-path": 18,
    "ip-forward-enable": 19, "non-local-source-routing": 20, "policy-filter": 21, "max-datagram-reassembly": 22,
    "default-ttl": 23, "mtu": 26, "all-subnets-local": 27, "router-discovery": 31, "router-solicitation": 32,
    "static-route": 33, "trailer-encapsulation": 34, "arp-timeout": 35, "ethernet-encap": 36, "tcp-ttl": 37,
    "tcp-keepalive": 38, "nis-domain": 40, "nis-server": 41, "ntp-server": 42, "netbios-ns": 44, "netbios-dd": 45,
    "netbios-nodetype": 46, "netbios-scope": 47, "x-windows-fs": 48, "x-windows-dm": 49, "t1": 58, "t2": 59,
    "vendor-class": 60, "nis+-domain": 64, "nis+-server": 65, "tftp-server": 66, "bootfile-name": 67,
    "mobile-ip-home": 68, "smtp-server": 69, "pop3-server": 70, "nntp-server": 71, "irc-server": 74,
    "user-class": 77, "rapid-commit": 80, "client-arch": 93, "client-interface-id": 94, "client-machine-id": 97,
    "posix-timezone": 100, "tzdb-timezone": 101, "domain-search": 119, "sip-server": 120,
    "classless-static-route": 121, "vendor-id-encap": 125, "tftp-server-address": 150,
}  # fmt: skip
# How dnsmasq reads a value, by option number: IPv4 addresses, text, a time, or domain names.
ADDRESS_OPTIONS = {1, 3, 6, 7, 9, 16, 21, 28, 32, 33, 41, 42, 44, 45, 48, 49, 50, 54, 65, 68, 69, 70, 71, 74, 92, 150}
TEXT_OPTIONS = {12, 15, 17, 18, 40, 64, 66, 67, 100, 101, 114, 119}
TIME_OPTIONS = {51, 58, 59, 91}
DOMAIN_OPTIONS = {119, 120}  # domain-search, and sip-server when it is not given addresses
DOMAIN_RE = re.compile(r"\.|[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*\.?")
OPTION_FIELD = {"3": ("dhcp_gateway", "Gateway"), "6": ("dhcp_dns", "DNS servers")}
MAX_OPTIONS = 20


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


def ipv6_address(prefix: str, iid: str) -> str:
    """A host's full IPv6 address: the subnet's /64 ``prefix`` with the host's interface ID ``iid``, or ""."""
    if not prefix or not iid:
        return ""
    return str(ipaddress.IPv6Network(prefix).network_address + int(ipaddress.IPv6Address(iid)))


def hostid(iid: str) -> str:
    """An interface ID as OpenWrt's ``hostid`` option: hex digits without colons, which odhcpd reads as a number."""
    return format(int(ipaddress.IPv6Address(iid)), "x")


def ula_prefix(others: Iterable[Mapping], vlan: int | None = None) -> str:
    """A free /64 in the site's ULA /48: the /48 other subnets already use, or a random one (RFC 4193).

    The subnet ID reads like the VLAN number when it is free (VLAN 10 gives ``…:10::/64``), else the lowest free one.
    """
    others = [o for o in others if o.get("ipv6_prefix")]
    used = {ipaddress.IPv6Network(o["ipv6_prefix"]) for o in others}
    site = next((n.supernet(new_prefix=48) for n in used if n.subnet_of(ULA)), None)
    if site is None:
        site = ipaddress.IPv6Network((int(ULA.network_address) | secrets.randbits(40) << 80, 48))
    first = [int(str(vlan), 16)] if vlan else []
    for sid in [*first, *range(1 << 16)]:
        net = ipaddress.IPv6Network((int(site.network_address) | sid << IID_BITS, 64))
        if not any(net.overlaps(u) for u in used):
            return str(net)
    return ""


def option_code(option: str) -> str:
    """The option a DHCP option item sets: "3" for both ``3,10.0.10.1`` and ``option:router,10.0.10.1``."""
    code = option.split(",", 1)[0].removeprefix("option:")
    return str(int(code)) if code.isdigit() else str(OPTION_NAMES.get(code, code))


def _addresses(value: str) -> bool:
    """IPv4 addresses, comma separated, each maybe with a /prefix length, as dnsmasq reads them."""
    for item in value.split(","):
        ip, slash, bits = item.partition("/")
        if _ipv4(ip) is None or (slash and not (bits.isdigit() and int(bits) <= 32)):
            return False
    return True


def _option_value_problem(code: int, value: str) -> str | None:
    """Why dnsmasq would refuse ``value`` for option ``code``, following its parse_dhcp_opt, or None."""
    # dnsmasq takes a value of digits, dots, commas and slashes (not a plain number) for addresses.
    addressy = bool(re.fullmatch(r"[0-9][0-9./,]*", value)) and not value.isdigit()
    if code in ADDRESS_OPTIONS:
        return None if _addresses(value) else f"Option {code} takes IPv4 addresses, comma separated."
    if code in DOMAIN_OPTIONS and not addressy:
        ok = all(DOMAIN_RE.fullmatch(x) for x in value.split(","))
        return None if ok else f"Option {code} takes domain names, comma separated."
    if code not in TEXT_OPTIONS | TIME_OPTIONS and addressy and not _addresses(value):
        return f"dnsmasq reads {value} as IPv4 addresses, and it is not. Write a number, addresses or text."
    return None


def _ipv4(value: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def validate_dhcp(
    form: Mapping, net: ipaddress.IPv4Network | None, inherited: Mapping | None = None
) -> tuple[dict, list[Problem]]:
    """The ``DHCP_FIELDS`` of a reservation or of a subnet, normalised. ``net``: the subnet, which the gateway
    must be in, when known. ``inherited``: the subnet's own values, when checking a host."""
    v = {k: str(form.get(k, "") or "").strip() for k in DHCP_FIELDS}
    p: list[Problem] = []
    lease = v["dhcp_lease"] = v["dhcp_lease"].lower()
    m = LEASE_RE.fullmatch(lease)
    if lease and not m:
        p.append(Problem("dhcp_lease", "Enter a lease time such as 45m, 12h, 7d or infinite."))
    elif lease and m.group(1) and int(m.group(1)) * LEASE_UNIT[m.group(2)] < MIN_LEASE:
        p.append(Problem("dhcp_lease", "The router gives a lease of at least 2 minutes.", "Use 2m", "2m"))

    if v["dhcp_gateway"]:
        gw = _ipv4(v["dhcp_gateway"])
        if gw is None:
            p.append(Problem("dhcp_gateway", f"{v['dhcp_gateway']} is not an IPv4 address."))
        elif net is not None and (gw not in net or gw in (net.network_address, net.broadcast_address)):
            p.append(Problem("dhcp_gateway", f"The gateway must be an address in {net}, where the device is."))
        else:
            v["dhcp_gateway"] = str(gw)

    dns = list(dict.fromkeys(x for x in re.split(r"[\s,]+", v["dhcp_dns"]) if x))
    bad = next((x for x in dns if _ipv4(x) is None), None)
    if bad is not None:
        p.append(Problem("dhcp_dns", f"{bad} is not an IPv4 address."))
    elif len(dns) > MAX_DNS:
        p.append(Problem("dhcp_dns", f"Give at most {MAX_DNS} DNS servers."))
    else:
        v["dhcp_dns"] = ",".join(str(ipaddress.IPv4Address(x)) for x in dns)

    if v["dhcp_boot"] and not BOOT_RE.fullmatch(v["dhcp_boot"]):
        msg = "Use letters, digits and . _ - / : in the boot file name, up to 127 characters, no spaces."
        p.append(Problem("dhcp_boot", msg))
    if v["dhcp_server"]:
        server = _ipv4(v["dhcp_server"])
        if server is None:
            p.append(Problem("dhcp_server", f"{v['dhcp_server']} is not an IPv4 address."))
        else:
            v["dhcp_server"] = str(server)
        if not (v["dhcp_boot"] or (inherited or {}).get("dhcp_boot")):
            p.append(Problem("dhcp_boot", "Give the file the boot server hands out, such as pxelinux.0."))

    items = v["dhcp_options"].split()
    seen: set[str] = set()
    for o in items:
        code = option_code(o) if OPTION_RE.fullmatch(o) else ""
        value = o.partition(",")[2]
        if not code or (code.isdigit() and not 1 <= int(code) <= 254):
            msg = f"“{o}” is not a DHCP option. Write its number or option:name, a comma and the value"
            msg += ", such as 42,10.0.10.1."
            p.append(Problem("dhcp_options", msg))
        elif not code.isdigit():
            msg = f"dnsmasq knows no option called {code}, or sets it itself. Use the option's number."
            p.append(Problem("dhcp_options", msg))
        elif "," in o and (why := _option_value_problem(int(code), value)):
            p.append(Problem("dhcp_options", why))
        elif code == "51":
            p.append(Problem("dhcp_options", "Set the lease time in its own field."))
        elif code in OPTION_FIELD and v[OPTION_FIELD[code][0]]:
            p.append(Problem("dhcp_options", f"Option {code} is the {OPTION_FIELD[code][1]} field. Set it there."))
        elif code in seen:
            p.append(Problem("dhcp_options", f"Option {code} is given twice."))
        seen.add(code)
    if len(items) > MAX_OPTIONS:
        p.append(Problem("dhcp_options", f"Give at most {MAX_OPTIONS} options."))
    v["dhcp_options"] = "\n".join(items)
    return v, p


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


def link(subnet: Mapping, subnets: Iterable[Mapping]) -> Mapping:
    """The network ``subnet``'s devices are on: itself when it has a gateway, else the smallest subnet around it
    that has one (a block shares its network's link and broadcast), else itself."""
    return next((s for s in [subnet, *around(subnet, subnets)] if s.get("gateway")), subnet)


def ipv6_moves(leaving: Iterable[Mapping], subnets: list[Mapping], hosts: Iterable[Mapping]) -> list[str]:
    """Why hosts of ``leaving``, which move to their network in ``subnets`` (``subnet_of``), can't keep their IPv6
    interface ID there: IPv6 is off in it, or another host there has the same one."""
    out = []
    for h in leaving:
        home = subnet_of(h["ip"], subnets)
        if not (h.get("ipv6") and home):
            continue
        if not home.get("ipv6_mode"):
            out.append(f"{h['hostname']} would move to {home['name']}, where IPv6 is off.")
        elif any(o["subnet_id"] == home["id"] and o.get("ipv6") == h["ipv6"] for o in hosts):
            out.append(f"{h['hostname']} would move to {home['name']}, where {h['ipv6']} is taken.")
    return out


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


def _validate_ipv6(v: dict, others: list[Mapping], hosts: Iterable[Mapping]) -> list[Problem]:
    """The subnet's IPv6 fields in ``v``, normalised in place. A tracked subnet's prefix is not taken from the
    form: it is read from the router (``Inventory.save_subnet`` keeps the last one read)."""
    p: list[Problem] = []
    mode = v["ipv6_mode"]
    if mode != "tracked":
        v["ipv6_iface"] = ""
    if mode not in ("static", "ula"):
        v["ipv6_prefix"] = ""
    if mode not in IPV6_MODES:
        p.append(Problem("ipv6_mode", "Choose off, a static prefix, a ULA prefix, or tracked from the router."))
    elif not mode:
        with_v6 = [h["hostname"] for h in hosts if h.get("ipv6")]
        if with_v6:
            p.append(
                Problem(
                    "ipv6_mode",
                    f"{len(with_v6)} host(s) have an IPv6 address: {', '.join(with_v6[:5])}. Clear them first.",
                )
            )
    elif mode == "tracked":
        iface = v["ipv6_iface"]
        if not IFACE_RE.fullmatch(iface):
            p.append(Problem("ipv6_iface", "Enter the router's name for this subnet's interface, such as lan."))
        else:
            other = next((o for o in others if o.get("ipv6_mode") == "tracked" and o["ipv6_iface"] == iface), None)
            if other:
                p.append(Problem("ipv6_iface", f"{other['name']} already tracks {iface}."))
    else:
        p += _validate_prefix(v, others)
    return p


def _validate_prefix(v: dict, others: list[Mapping]) -> list[Problem]:
    ula = v["ipv6_mode"] == "ula"
    raw = v["ipv6_prefix"]
    if not raw:
        fix = ula_prefix(others, v["vlan"]) if ula else ""
        msg = "Enter the /64 prefix, such as fd12:3456:789a:10::/64." if ula else "Enter the /64 your ISP gave you."
        return [Problem("ipv6_prefix", msg, f"Use {fix}" if fix else "", fix)]
    try:
        net = ipaddress.IPv6Network(raw, strict=False)
    except ValueError:
        return [Problem("ipv6_prefix", "Enter an IPv6 prefix in CIDR form, such as fd12:3456:789a:10::/64.")]
    if net.prefixlen != 64:
        fixed = net.supernet(new_prefix=64) if net.prefixlen > 64 else ipaddress.IPv6Network((net.network_address, 64))
        msg = "Use a /64: devices only configure themselves (SLAAC) in a /64."
        return [Problem("ipv6_prefix", msg, f"Use {fixed}", str(fixed))]
    if ipaddress.IPv6Address(raw.split("/")[0]) != net.network_address:
        return [Problem("ipv6_prefix", f"{raw} has host bits set.", f"Use {net}", str(net))]
    if ula and not net.subnet_of(ULA):
        fix = ula_prefix(others, v["vlan"])
        return [Problem("ipv6_prefix", "A ULA prefix starts with fd.", f"Use {fix}" if fix else "", fix)]
    if not ula and net.subnet_of(ULA):
        return [Problem("ipv6_mode", "That is a ULA prefix.", "Choose ULA", "ula")]
    if not ula and not net.subnet_of(GLOBAL):
        return [Problem("ipv6_prefix", "Use a global prefix from your ISP; those start with 2 or 3.")]
    v["ipv6_prefix"] = str(net)
    clash = next(
        (o for o in others if o.get("ipv6_prefix") and net.overlaps(ipaddress.IPv6Network(o["ipv6_prefix"]))), None
    )
    if clash:
        return [Problem("ipv6_prefix", f"Overlaps {clash['name']} ({clash['ipv6_prefix']}).")]
    return []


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
        "ipv6_mode": str(form.get("ipv6_mode", "") or "").strip(),
        "ipv6_prefix": str(form.get("ipv6_prefix", "") or "").strip(),
        "ipv6_iface": str(form.get("ipv6_iface", "") or "").strip(),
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

    own = [h for h in hosts if subnet_id and h["subnet_id"] == subnet_id]
    p += _validate_ipv6(v, others, own)
    dhcp, dhcp_problems = validate_dhcp(form, network(link(v, others)) if net is not None else None)
    v.update(dhcp)
    p += dhcp_problems
    if not v["dhcp_boot"]:  # a host with only a boot server would lose it without a word
        servers = [h["hostname"] for h in own if h.get("dhcp_server") and not h.get("dhcp_boot")]
        if servers:
            msg = f"{', '.join(servers[:5])} set only a boot server and use this boot file. Give them their own first."
            p.append(Problem("dhcp_boot", msg))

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
        leaving = [h for h in own if ipaddress.IPv4Address(h["ip"]) not in net]
        outside = [h["hostname"] for h in leaving if not subnet_of(h["ip"], others)]
        if outside:
            p.append(
                Problem(
                    "cidr",
                    f"{len(outside)} host(s) would end up outside the subnet: {', '.join(outside[:5])}.",
                )
            )
        moves = ipv6_moves(leaving, others, hosts)
        if moves:
            p.append(Problem("cidr", " ".join(moves[:5]) + " Change or clear their IPv6 interface ID first."))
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


def _validate_host_ipv6(v: dict, subnet: Mapping, others: list[Mapping]) -> list[Problem]:
    """``v["ipv6"]`` is an interface ID (``::10``) or a full address in the subnet's prefix; it is stored as the ID."""
    if not subnet.get("ipv6_mode"):
        return [Problem("ipv6", f"IPv6 is off in {subnet['name']}. Turn it on in the subnet first.")]
    prefix = subnet.get("ipv6_prefix")
    try:
        a = ipaddress.IPv6Address(v["ipv6"])
    except ValueError:
        return [Problem("ipv6", "Enter an interface ID such as ::10, or a full IPv6 address in the subnet's prefix.")]
    iid = int(a) & ((1 << IID_BITS) - 1)
    short = str(ipaddress.IPv6Address(iid))
    if int(a) >> IID_BITS:
        if not prefix:
            msg = f"The prefix of {subnet['name']} is not known yet. Enter only the interface ID."
            return [Problem("ipv6", msg, f"Use {short}", short)]
        if a not in ipaddress.IPv6Network(prefix):
            return [Problem("ipv6", f"{a} is outside {subnet['name']} ({prefix}).", f"Use {short}", short)]
    if not iid:
        return [Problem("ipv6", "The interface ID ::0 is the subnet's own address. Use another one.")]
    v["ipv6"] = short
    owner = next((h for h in others if h["subnet_id"] == subnet["id"] and h.get("ipv6") == short), None)
    if owner:
        return [Problem("ipv6", f"{short} already belongs to {owner['hostname']} in {subnet['name']}.")]
    if iid == 1:
        msg = "OpenWrt gives itself ::1 in each prefix it hands out, unless its IPv6 suffix setting says otherwise."
        return [Problem("ipv6", msg, warning=True)]
    return []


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
        "ipv6": str(form.get("ipv6", "") or "").strip(),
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

    if v["ipv6"] and subnet is not None:
        p += _validate_host_ipv6(v, subnet, others)

    # Only a reservation gets its address, and so its options, from the router's DHCP.
    dhcp, dhcp_problems = validate_dhcp(form, network(link(subnet, subnets.values())) if subnet else None, subnet)
    v.update(dhcp if v["type"] == "reservation" else dict.fromkeys(DHCP_FIELDS, ""))
    p += dhcp_problems if v["type"] == "reservation" else []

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
