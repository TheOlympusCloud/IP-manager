"""OpenWrt adapter: DHCP reservations and DNS records in /etc/config/dhcp, written with UCI over SSH,
or over ubus (rpcd's JSON-RPC, with a limited login) by ``OpenWrtUbusAdapter``.

- A reservation becomes ``config host`` (name, mac, ip, dns '1'): dnsmasq gives the
  IP to the MAC and resolves the name.
- A static host becomes ``config domain`` (name, ip): a DNS record only.
- A DNS alias becomes ``config cname`` (cname, target): a CNAME to the host's FQDN.
- A host's IPv6 address becomes a second ``config domain`` (name, ip), an AAAA record, and a
  reservation's IPv6 interface ID its ``hostid``, which odhcpd uses for the DHCPv6 address.
- A reservation's lease time is its ``leasetime``. Its DHCP options are a ``dhcp_option`` list, sent to
  it alone through the dnsmasq tag in its ``networkid``, and its network boot is a ``config boot``
  (``<id>_PXE``) for that tag: the boot file and the next server, which no DHCP option can set.
- IP Manager owns the named sections whose id starts with ``ipm_`` and replaces
  them as a set. Every other section is left alone.

Both transports read and write the same things; only the calls differ, so the SSH adapter keeps
each router call in a small method (``_read``, ``_write``…) that the ubus adapter overrides.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex

from ..validation import GLOBAL, ULA, normalize_mac
from . import (
    AdapterError,
    Counter,
    Entry,
    Lease,
    Leases,
    Peer,
    RouterAdapter,
    RouterState,
    Station,
    Traffic,
    Unsupported,
)

PREFIX = "ipm_"
SPLIT = "----ip-manager----"
# LuCI (through rpcd) stages edits per session under /var/run/rpcd/uci-<session>/, which
# `uci changes` does not see, so the read lists those files too.
LUCI_STAGED = "/var/run/rpcd/uci-*/dhcp"
READ_CMD = (
    f'uci -q changes dhcp; for f in {LUCI_STAGED}; do [ -s "$f" ] && echo "$f"; done; '
    f"echo {SPLIT}; uci -X show dhcp; echo {SPLIT}; cat /etc/config/dhcp"
)
TEST_CMD = '. /etc/openwrt_release && echo "$DISTRIB_DESCRIPTION" && uci -q show dhcp >/dev/null'
BATCH_CMD = "uci batch"
CHANGES_CMD = "uci changes dhcp"
REVERT_CMD = "uci revert dhcp"
RELOAD_CMD = "/etc/init.d/dnsmasq reload"
# dnsmasq's lease file, then the neighbour table; /proc/net/arp when the `ip` applet is not installed.
LEASES_CMD = (
    "f=$(uci -q get 'dhcp.@dnsmasq[0].leasefile'); cat \"${f:-/tmp/dhcp.leases}\" 2>/dev/null; "
    f"echo {SPLIT}; ip -4 neigh show 2>/dev/null || cat /proc/net/arp"
)
PREFIXES_CMD = "ubus call network.interface dump"
# With IPv6 on: odhcpd's DHCPv6 leases, the IPv6 neighbour table, and every interface's prefixes.
LEASES6_CMD = (
    f"{LEASES_CMD}; echo {SPLIT}; ubus call dhcp ipv6leases 2>/dev/null; "
    f"echo {SPLIT}; ip -6 neigh show 2>/dev/null; echo {SPLIT}; {PREFIXES_CMD} 2>/dev/null"
)
NO_NLBW = "----no-nlbw----"
PART = "----ip-manager-part----"
NO_IWINFO = "----no-iwinfo----"
# Per wireless interface: its name, `iwinfo info` and `iwinfo assoclist`, as rpcd-mod-iwinfo answers them on ubus.
WIFI_CMD = (
    f"ubus list iwinfo >/dev/null 2>&1 || echo {NO_IWINFO}; "
    "for d in $(ubus call iwinfo devices 2>/dev/null | jsonfilter -e '@.devices[*]'); do "
    f'echo {SPLIT}; echo "$d"; ubus call iwinfo info "{{\\"device\\":\\"$d\\"}}"; echo {PART}; '
    'ubus call iwinfo assoclist "{\\"device\\":\\"$d\\"}"; done'
)
WAN_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")
NO_WG = "----no-wg----"
# The kernel's WireGuard peers with their allowed IPs, then each peer's description from
# /etc/config/network. Only the public_key and description lines leave the router: the file also
# holds the interfaces' private keys.
WG_CMD = (
    f"wg show all allowed-ips 2>/dev/null || echo {NO_WG}; echo {SPLIT}; "
    "uci -q -X show network | grep -E '^network[.][A-Za-z0-9_]+[.](public_key|description)='; true"
)
WG_KEY = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=")
NEEDS_WG = "The router has no wg command. Install wireguard-tools under System › Software."
BOOT = "_PXE"  # a reservation's boot section is its id plus this; no hostname has capitals
LISTS = {"dhcp_option"}  # list options: one value per line
NO_ETHERWAKE = "----no-etherwake----"
NEEDS_ETHERWAKE = "The router has no etherwake. Install the etherwake package under System › Software."


def etherwake_cmd(device: str, mac: str) -> str:
    return (
        f"if command -v etherwake >/dev/null; then etherwake -i {shlex.quote(device)} {shlex.quote(mac)}; "
        f"else echo {NO_ETHERWAKE}; fi"
    )


def traffic_cmd(wan: str) -> str:
    """Boot id, nlbwmon's per-host totals, and the byte counters of the internet interface ``wan``."""
    return (
        f"cat /proc/sys/kernel/random/boot_id; echo {SPLIT}; "
        f"if command -v nlbw >/dev/null; then nlbw -c json -g mac,ip 2>&1; else echo {NO_NLBW}; fi; echo {SPLIT}; "
        f". /lib/functions/network.sh; network_get_device d {shlex.quote(wan)} && "
        'cat "/sys/class/net/$d/statistics/rx_bytes" "/sys/class/net/$d/statistics/tx_bytes"; true'
    )


# Neighbour states that mean the router heard from the device in the last few seconds. STALE only
# means it did at some point, and the kernel can keep such entries for hours.
RECENT = {"REACHABLE", "DELAY", "PROBE"}

_LINE = re.compile(r"^([a-z0-9_]+)\.([A-Za-z0-9_]+)(?:\.([A-Za-z0-9_]+))?=(.*)$")
_SAFE = re.compile(r"^[A-Za-z0-9_.:,/+-]*$")


def section_id(entry: Entry) -> str:
    # A hostname has no capitals, so the AAAA record's id cannot be another host's.
    return PREFIX + entry.name.split(".")[0].replace("-", "_") + ("_AAAA" if entry.kind == "dns6" else "")


def parse_show(text: str, config: str = "dhcp") -> dict[str, dict]:
    """Parse ``uci -X show <config>`` into {section id: {'.type': type, option: value or [values]}}."""
    sections: dict[str, dict] = {}
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m or m.group(1) != config:
            continue
        sid, opt, raw = m.groups()[1:]
        if opt is None:
            sections[sid] = {".type": raw}
            continue
        values = shlex.split(raw)
        sections.setdefault(sid, {})[opt] = values[0] if len(values) == 1 else values
    return sections


def _first(value) -> str:
    if isinstance(value, list):
        return value[0] if value else ""
    return (value or "").split()[0] if value else ""


def _list(value) -> list[str]:
    """A list option as ``parse_show`` or ubus give it: a string when it has one value."""
    return value if isinstance(value, list) else [value] if value else []


def to_entry(section: dict, boot: dict | None = None) -> Entry | None:
    """The entry of a section; ``boot`` is a reservation's boot section, if it has one."""
    if section.get(".type") == "cname":
        return Entry("cname", _first(section.get("cname")), "", target=_first(section.get("target")))
    kind = {"host": "reservation", "domain": "dns"}.get(section.get(".type"))
    if not kind:
        return None
    ip = _first(section.get("ip"))
    if kind == "dns" and ":" in ip:
        kind = "dns6"
    if kind != "reservation":
        return Entry(kind, _first(section.get("name")), ip, _first(section.get("mac")).lower())
    file, server = _first((boot or {}).get("filename")), _first((boot or {}).get("serveraddress"))
    return Entry(
        kind,
        _first(section.get("name")),
        ip,
        _first(section.get("mac")).lower(),
        hostid=_first(section.get("hostid")).lower(),
        leasetime=_first(section.get("leasetime")),
        options=" ".join(_list(section.get("dhcp_option"))),
        boot=f"{file},{server}" if file and server else file,
    )


def _ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def parse_leases(text: str) -> list[Lease]:
    """dnsmasq lease file lines: expiry, MAC, IP, hostname or '*', client id. IPv6 leases are skipped."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or not _ipv4(parts[2]):
            continue
        mac = normalize_mac(parts[1])
        if mac and mac != "00:00:00:00:00:00":
            out.append(Lease(mac, parts[2], "" if parts[3] == "*" else parts[3]))
    return out


def _neighbours(text: str) -> list[tuple[str, str, bool]]:
    """(mac, ip, heard from just now) of every neighbour, from `ip neigh show` or /proc/net/arp."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if "lladdr" in parts:  # 10.0.10.5 dev br-lan lladdr aa:.. [router] REACHABLE
            ip, mac, recent = parts[0], parts[parts.index("lladdr") + 1], parts[-1] in RECENT
        elif len(parts) >= 6 and parts[2].startswith("0x"):  # /proc/net/arp: 0x2 complete, 0x4 static
            ip, mac, recent = parts[0], parts[3], int(parts[2], 16) & 0x6 == 0x2
        else:
            continue
        mac = normalize_mac(mac)
        if mac:
            out.append((mac, ip, recent))
    return out


def parse_neighbours(text: str) -> list[tuple[str, str]]:
    """(mac, ip) of recently heard IPv4 neighbours, from `ip -4 neigh show` or /proc/net/arp."""
    return [(mac, ip) for mac, ip, recent in _neighbours(text) if recent and _ipv4(ip)]


def _ipv6(value: str) -> str:
    """``value`` in the short form, or "" if it is not an IPv6 address."""
    try:
        return str(ipaddress.IPv6Address(value))
    except ValueError:
        return ""


def duid_mac(duid: str) -> str:
    """The MAC address in an Ethernet DUID-LLT or DUID-LL (RFC 8415, hex as odhcpd prints it), or ""."""
    d = duid.lower()
    if len(d) == 28 and d.startswith("00010001"):  # type 1, hardware 1, 4 bytes of time, MAC
        mac = d[16:]
    elif len(d) == 20 and d.startswith("00030001"):  # type 3, hardware 1, MAC
        mac = d[8:]
    else:
        return ""
    mac = normalize_mac(mac)
    return "" if mac in (None, "00:00:00:00:00:00") else mac


def parse_ipv6_leases(text: str, macs: dict[str, str]) -> list[Lease]:
    """``ubus call dhcp ipv6leases`` from odhcpd: a Lease per address. The MAC comes from the neighbour
    table (``macs``: address to MAC) or else from the DUID; a lease with neither is skipped."""
    if not text.strip():
        return []  # odhcpd is not running
    out = []
    try:
        # {"device": {"br-lan": {"leases": [...]}}} in older odhcpd, {"interface": {"lan": {..., "leases"}}} later
        for group in json.loads(text).values():
            for iface in group.values():
                for lease in iface.get("leases") or []:
                    for a in lease.get("ipv6-addr") or []:
                        ip = _ipv6(a["address"])
                        mac = macs.get(ip) or duid_mac(str(lease.get("duid", "")))
                        if ip and mac:
                            out.append(Lease(mac, ip, str(lease.get("hostname") or "")))
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise AdapterError(f"odhcpd did not answer as expected: {text.strip()[:300]}") from e
    return out


def parse_prefixes(text: str) -> dict[str, str]:
    """``ubus call network.interface dump``: the first global (not ULA) IPv6 prefix assigned to each
    interface, as its first /64."""
    out = {}
    try:
        for i in json.loads(text)["interface"]:
            for a in i.get("ipv6-prefix-assignment") or []:
                net = ipaddress.IPv6Network((a["address"], int(a["mask"])), strict=False)
                if net.prefixlen <= 64 and net.subnet_of(GLOBAL) and not net.subnet_of(ULA):
                    out[str(i["interface"])] = str(ipaddress.IPv6Network((net.network_address, 64)))
                    break
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise AdapterError(f"The router did not list its interfaces as expected: {text.strip()[:300]}") from e
    return out


def wake_device(text: str, ip: str) -> str:
    """From ``ubus call network.interface dump``: the network device of the interface whose IPv4 network
    ``ip`` is in, where a magic packet for it has to go out; "" when it is in none."""
    a = ipaddress.IPv4Address(ip)
    try:
        for i in json.loads(text)["interface"]:
            for n in i.get("ipv4-address") or []:
                if a in ipaddress.IPv4Network((n["address"], int(n["mask"])), strict=False):
                    return str(i.get("l3_device") or i.get("device") or "")
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise AdapterError(f"The router did not list its interfaces as expected: {text.strip()[:300]}") from e
    return ""


def parse_nlbw(text: str) -> list[Counter]:
    """``nlbw -c json -g mac,ip``: {"columns": [...], "data": [[...], ...]}, one row per MAC and address."""
    out = []
    try:
        doc = json.loads(text)
        col = {name: doc["columns"].index(name) for name in ("mac", "ip", "rx_bytes", "tx_bytes")}
        for row in doc["data"]:
            mac = normalize_mac(row[col["mac"]])
            mac = "" if mac in (None, "00:00:00:00:00:00") else mac  # all zeros: nlbwmon did not know it
            ip = row[col["ip"]]
            if not isinstance(ip, str):
                raise TypeError(ip)
            out.append(Counter(mac, ip, int(row[col["rx_bytes"]]), int(row[col["tx_bytes"]])))
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as e:
        raise AdapterError(f"nlbwmon did not answer as expected: {text.strip()[:300]}") from e
    return out


def band(mhz) -> str:
    if not isinstance(mhz, int) or mhz <= 0:
        return ""
    return "2.4 GHz" if mhz < 3000 else "5 GHz" if mhz < 5925 else "6 GHz" if mhz < 7200 else ""


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def parse_stations(radios: dict[str, tuple[dict, dict]]) -> list[Station]:
    """``iwinfo info`` and ``iwinfo assoclist`` by wireless interface: a Station per device connected to an
    access point. Client and mesh interfaces are skipped: their list holds the network they join."""
    out = []
    try:
        for ifname, (info, assoc) in radios.items():
            if not str(info.get("mode", "Master")).startswith("Master"):
                continue
            for a in assoc.get("results") or []:
                mac = normalize_mac(str(a.get("mac", "")))
                if not mac:
                    continue
                rx, tx = a.get("rx") or {}, a.get("tx") or {}  # the access point's side: what it received, sent
                out.append(
                    Station(
                        mac,
                        ifname,
                        radio=str(info.get("phy") or ""),
                        ssid=str(info.get("ssid") or ""),
                        band=band(info.get("frequency")),
                        channel=_int(info.get("channel")),
                        signal=_int(a.get("signal")),
                        rx_rate=_int(tx.get("rate")),
                        tx_rate=_int(rx.get("rate")),
                        connected=_int(a.get("connected_time")),
                        inactive=_int(a.get("inactive")),
                    )
                )
    except (AttributeError, TypeError, ValueError) as e:
        raise AdapterError(f"The router did not list its Wi-Fi clients as expected ({type(e).__name__}: {e})") from e
    return out


def parse_peers(text: str, names: dict[str, str]) -> list[Peer]:
    """``wg show all allowed-ips`` (interface, public key and allowed IPs per line, tab separated)
    as peers, named from ``names`` (public key: description). A peer's tunnel address is its first
    allowed IP that is a single address; a peer with none (a site whose allowed IPs are whole
    networks) has nothing to name and is left out."""
    out = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or not WG_KEY.fullmatch(parts[1]):
            continue
        ips: dict[int, str] = {}
        for a in parts[2].split():
            try:
                net = ipaddress.ip_network(a, strict=False)
            except ValueError:
                continue  # "(none)"
            if net.num_addresses == 1:
                ips.setdefault(net.version, str(net.network_address))
        if ips:
            out.append(Peer(parts[0], parts[1], names.get(parts[1], ""), ips.get(4, ""), ips.get(6, "")))
    return out


def peer_names(sections: dict[str, dict]) -> dict[str, str]:
    """Public key: description, from the peer sections of /etc/config/network."""
    out = {}
    for sec in sections.values():
        key, desc = sec.get("public_key"), sec.get("description")
        if key and desc:
            out[_first(key)] = " ".join(desc) if isinstance(desc, list) else desc
    return out


def _json(text: str) -> dict:
    """A ubus answer printed by the ubus command; {} when the call printed nothing (it failed)."""
    try:
        return json.loads(text) if text.strip() else {}
    except ValueError as e:
        raise AdapterError(f"Unexpected answer from the router: {text.strip()[:300]}") from e


def _checked(opts: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Refuses a value that a uci batch, the config file or dnsmasq's start script could read differently."""
    for _, v in opts:
        if not _SAFE.match(v):
            raise AdapterError(f"Refusing to write unexpected characters to the router: {v!r}")
    return opts


def _options(e: Entry) -> list[tuple[str, str]]:
    if e.kind == "reservation":
        opts = [("name", e.name), ("mac", e.mac), ("ip", e.ip), ("dns", "1")]
        opts += [("hostid", e.hostid)] if e.hostid else []
        opts += [("leasetime", e.leasetime)] if e.leasetime else []
        if e.options or e.boot:  # dnsmasq tags the host with its own section id, for its options and boot
            opts += [("networkid", section_id(e)), *(("dhcp_option", o) for o in e.options.split())]
        return opts
    if e.kind == "cname":
        return [("cname", e.name), ("target", e.target)]
    return [("name", e.name), ("ip", e.ip)]


def _boot_options(e: Entry) -> list[tuple[str, str]]:
    file, _, server = e.boot.partition(",")
    opts = [("networkid", section_id(e)), ("filename", file)]
    # dnsmasq's start script skips a server address without a server name, which goes in the BOOTP sname field.
    return opts + [("servername", server), ("serveraddress", server)] if server else opts


def _type(e: Entry) -> str:
    return {"reservation": "host", "cname": "cname"}.get(e.kind, "domain")


Write = tuple[str, str, list[tuple[str, str]]]  # section id, type, options


def sections(e: Entry) -> list[Write]:
    """The sections an entry needs on the router: one, and a boot section for a reservation that boots."""
    out = [(section_id(e), _type(e), _options(e))]
    if e.kind == "reservation" and e.boot:
        out.append((section_id(e) + BOOT, "boot", _boot_options(e)))
    return out


def _by_id(entries: list[Entry]) -> dict[str, Entry]:
    return {sid: e for e in entries for sid, _, _ in sections(e)}


def plan(state: RouterState, desired: list[Entry], remove: list[str]) -> tuple[list[str], list[Write], int]:
    """The section ids to delete, the sections to write, and how many sections that touches."""
    # The router's own ids: a managed section edited in LuCI may no longer match its name.
    cur = dict(state.managed) or _by_id(state.entries)
    want = _by_id(desired)
    touched = len(remove) + sum(cur.get(s) != want.get(s) for s in cur.keys() | want.keys())
    deletes = [sid for sid, e in sorted(cur.items()) if want.get(sid) != e] + list(remove)
    writes = [(sid, kind, _checked(opts)) for e in desired for sid, kind, opts in sections(e) if cur.get(sid) != e]
    return deletes, sorted(writes), touched


def batch(state: RouterState, desired: list[Entry], remove: list[str], commit: bool) -> tuple[str, int]:
    """The `uci batch` script, and how many sections it touches."""
    deletes, writes, touched = plan(state, desired, remove)
    lines = [f"delete dhcp.{sid}" for sid in deletes]
    for sid, kind, opts in writes:
        lines.append(f"set dhcp.{sid}={kind}")
        lines += [f"{'add_list' if k in LISTS else 'set'} dhcp.{sid}.{k}='{v}'" for k, v in opts]
    if commit:
        lines.append("commit dhcp")
    return "\n".join(lines) + "\n", touched


class OpenWrtAdapter(RouterAdapter):
    label = "OpenWrt (SSH + UCI)"
    config_path = "/etc/config/dhcp"

    def __init__(self, transport, wan: str = "wan", ipv6_leases: bool = False):
        self.t = transport
        self.wan = wan
        self.ipv6_leases = ipv6_leases

    def test(self) -> str:
        return self.t.run(TEST_CMD).strip().splitlines()[0]

    def read(self) -> RouterState:
        pending, found, raw = self._read()
        managed, foreign = [], []
        boots = [sid for sid in found if sid.startswith(PREFIX) and sid.endswith(BOOT)]
        for sid, section in found.items():
            if sid in boots:
                continue
            e = to_entry(section, found.get(sid + BOOT) if sid.startswith(PREFIX) else None)
            if e is None:
                continue
            (managed if sid.startswith(PREFIX) else foreign).append((sid, e))
        entries = sorted(e for _, e in managed)
        # A boot section is rewritten or deleted with its reservation; one without it is deleted.
        owner = dict(managed)
        managed += [(sid, owner.get(sid[: -len(BOOT)]) or Entry("boot", sid, "")) for sid in boots]
        return RouterState(entries, foreign, raw, pending, managed)

    def leases(self) -> Leases:
        parts = self._leases_raw()
        got = Leases(parse_leases(parts[0]), parse_neighbours(parts[1]))
        if self.ipv6_leases:
            neigh = [(mac, ip, recent) for mac, ip, recent in _neighbours(parts[3]) if _ipv6(ip)]
            got.leases += parse_ipv6_leases(parts[2], {_ipv6(ip): mac for mac, ip, _ in neigh})
            got.seen += [(mac, ip) for mac, ip, recent in neigh if recent]
            try:  # a failed read leaves the tracked prefixes as they are; the next sync reports it
                got.prefixes = parse_prefixes(parts[4]) if parts[4].strip() else None
            except AdapterError:
                got.prefixes = None
        return got

    def prefixes(self) -> dict[str, str]:
        return parse_prefixes(self._interfaces())

    def traffic(self) -> Traffic:
        if not WAN_NAME.fullmatch(self.wan):  # checked here, so a bad name cannot stop the sync
            raise AdapterError(f"{self.wan!r} is not an OpenWrt interface name. Check telemetry.wan_interface.")
        boot, nlbw, wan = self._traffic_raw()
        if nlbw.strip() == NO_NLBW:
            raise Unsupported("The router has no nlbwmon. Install luci-app-nlbwmon under System › Software.")
        numbers = wan.split()
        return Traffic(
            parse_nlbw(nlbw),
            (int(numbers[0]), int(numbers[1])) if len(numbers) == 2 and all(n.isdigit() for n in numbers) else None,
            boot.strip(),
        )

    def wifi(self) -> list[Station]:
        return parse_stations(self._wifi_raw())

    def wireguard(self) -> list[Peer]:
        return parse_peers(*self._wireguard_raw())

    def wake(self, mac: str, ip: str) -> str:
        device = wake_device(self._interfaces(), ip)
        if not device:
            raise AdapterError(f"{ip} is in none of the router's networks, so it cannot send the packet there.")
        normal = normalize_mac(mac)
        if not WAN_NAME.fullmatch(device) or not normal:  # the same rule as any interface name
            raise AdapterError(f"Refusing to run etherwake with {device!r} and {mac!r}")
        self._etherwake(device, normal)
        return f"Sent by the router on {device}"

    def render(self, entries: list[Entry]) -> str:
        blocks = []
        for e in sorted(entries, key=section_id):
            for sid, kind, opts in sections(e):
                lines = "".join(f"\t{'list' if k in LISTS else 'option'} {k} '{v}'\n" for k, v in opts)
                blocks.append(f"config {kind} '{sid}'\n{lines}")
        return "\n".join(blocks)

    def apply(self, state: RouterState, desired: list[Entry], remove: list[str], dry_run: bool) -> list[str]:
        if state.uncommitted:
            raise AdapterError(
                "The router has unsaved DHCP changes, staged with the uci command or pending in a LuCI session. "
                "Save & Apply or Revert them in LuCI, or run `uci revert dhcp` on the router, then try again."
            )
        if dry_run:
            try:
                n = self._write(state, desired, remove, commit=False)
                staged = self._staged()
            finally:
                self._revert()
            if not staged:
                raise AdapterError("The router did not stage any of the changes; see the router's log")
            return [f"The router accepted {n} section changes and discarded them; dnsmasq would be reloaded once"]
        try:
            n = self._write(state, desired, remove, commit=True)
        except AdapterError as e:
            try:
                self._revert()
            except AdapterError:
                pass
            raise AdapterError(f"Writing the changes failed: {e}", changed=True) from e
        steps = [f"Wrote {n} section changes and committed /etc/config/dhcp"]
        try:
            self._reload()
        except AdapterError as e:
            raise AdapterError(f"The config was saved but reloading dnsmasq failed: {e}", changed=True) from e
        steps.append("Reloaded dnsmasq")
        after = self.read()
        if after.entries != sorted(desired):
            raise AdapterError("After the apply, the router's entries do not match the inventory", changed=True)
        steps.append("Checked the router matches the inventory")
        return steps

    # The router calls. The ubus adapter overrides each of them.

    def _read(self) -> tuple[bool, dict[str, dict], str]:
        """Whether the router has unsaved DHCP changes, its dhcp sections (as ``parse_show`` gives them)
        and /etc/config/dhcp as it is."""
        parts = self.t.run(READ_CMD).split(SPLIT + "\n")
        if len(parts) != 3:
            raise AdapterError("Unexpected answer from the router while reading /etc/config/dhcp")
        pending, show, raw = parts
        return bool(pending.strip()), parse_show(show), raw

    def _write(self, state: RouterState, desired: list[Entry], remove: list[str], commit: bool) -> int:
        """Stage the changes, and commit them if ``commit``. Returns how many sections they touch."""
        script, n = batch(state, desired, remove, commit)
        self.t.run(BATCH_CMD, script)
        return n

    def _staged(self) -> list[str]:
        return [x for x in self.t.run(CHANGES_CMD).splitlines() if x.strip()]

    def _revert(self) -> None:
        self.t.run(REVERT_CMD)

    def _reload(self) -> None:
        self.t.run(RELOAD_CMD)

    def _leases_raw(self) -> list[str]:
        """The lease file and the IPv4 neighbour table; with IPv6 leases on, also odhcpd's DHCPv6 leases,
        the IPv6 neighbour table and the interface dump."""
        parts = self.t.run(LEASES6_CMD if self.ipv6_leases else LEASES_CMD).split(SPLIT + "\n")
        if len(parts) != (5 if self.ipv6_leases else 2):
            raise AdapterError("Unexpected answer from the router while reading the DHCP leases")
        return parts

    def _traffic_raw(self) -> tuple[str, str, str]:
        """The boot id, nlbwmon's JSON (or NO_NLBW), and the internet interface's rx and tx bytes, if known."""
        parts = self.t.run(traffic_cmd(self.wan)).split(SPLIT + "\n")
        if len(parts) != 3:
            raise AdapterError("Unexpected answer from the router while reading traffic counters")
        return parts[0], parts[1], parts[2]

    def _wifi_raw(self) -> dict[str, tuple[dict, dict]]:
        """``iwinfo info`` and ``iwinfo assoclist`` by wireless interface."""
        out = self.t.run(WIFI_CMD)
        if out.startswith(NO_IWINFO):
            raise Unsupported(NEEDS_IWINFO)
        radios = {}
        for chunk in out.split(SPLIT + "\n")[1:]:
            ifname, _, rest = chunk.partition("\n")
            info, _, assoc = rest.partition(PART + "\n")
            radios[ifname.strip()] = (_json(info), _json(assoc))
        return radios

    def _wireguard_raw(self) -> tuple[str, dict[str, str]]:
        """``wg show all allowed-ips`` and the peers' descriptions by public key."""
        wg, _, names = self.t.run(WG_CMD).partition(SPLIT + "\n")
        if wg.startswith(NO_WG):
            raise Unsupported(NEEDS_WG)
        return wg, peer_names(parse_show(names, "network"))

    def _interfaces(self) -> str:
        """``ubus call network.interface dump``, as JSON text."""
        return self.t.run(PREFIXES_CMD)

    def _etherwake(self, device: str, mac: str) -> None:
        if self.t.run(etherwake_cmd(device, mac)).startswith(NO_ETHERWAKE):
            raise Unsupported(NEEDS_ETHERWAKE)


NEEDS_IWINFO = "The router lists no Wi-Fi on ubus. Install rpcd-mod-iwinfo under System › Software."
MISSING = object()  # what _call returns for a missing object, file or command when asked to
# Paths on the router, not on this machine:
CLI_STAGED = "/tmp/.uci"  # noqa: S108  where the uci command stages changes
DEFAULT_LEASES = "/tmp/dhcp.leases"  # noqa: S108  dnsmasq's lease file unless dhcp.@dnsmasq[0].leasefile moves it
ARP_FALLBACK = ("/bin/cat", "/proc/net/arp")  # when the `ip` command is not installed


class OpenWrtUbusAdapter(OpenWrtAdapter):
    """The same adapter over ubus: rpcd's JSON-RPC behind uhttpd, with a login whose ACL allows only
    the calls below (see docs/adapters.md). ``transport`` is a ``ubus.UbusTransport``."""

    label = "OpenWrt (ubus + UCI)"

    def _call(self, obj: str, method: str, params: dict | None = None, missing=None) -> dict:
        """The call's answer, or ``missing`` when ``missing`` is given and the object or file does not exist."""
        from .ubus import NOT_FOUND, OBJECT_NOT_FOUND, UbusError

        try:
            return self.t.call(obj, method, params)
        except UbusError as e:
            if missing is None or e.code not in (NOT_FOUND, OBJECT_NOT_FOUND):
                raise
            return missing

    def _file(self, path: str) -> str:
        return str(self._call("file", "read", {"path": path}, missing={}).get("data", ""))

    def _exec(self, command: str, *args: str, missing: str | None = None) -> str:
        """stdout of ``command``; ``missing`` if it is not installed."""
        got = self._call("file", "exec", {"command": command, "params": list(args)}, missing=MISSING)
        if got is MISSING:
            if missing is None:
                raise AdapterError(f"{command} is not installed on the router")
            return missing
        if got.get("code", 0) != 0:
            err = (got.get("stderr") or got.get("stdout") or "").strip()
            raise AdapterError(f"{command} {' '.join(args)} exited with {got.get('code')}: {err[-300:]}")
        return str(got.get("stdout", ""))

    def _dump(self, obj: str, method: str) -> str:
        """A ubus answer as JSON text, as the ubus command prints it; "" when the object is missing."""
        got = self._call(obj, method, missing={})
        return json.dumps(got) if got else ""

    def _dhcp(self) -> dict[str, dict]:
        """/etc/config/dhcp (plus this session's staged changes) as ``parse_show`` gives it, in file order."""
        values = self._call("uci", "get", {"config": "dhcp"}).get("values") or {}
        ordered = sorted(values.items(), key=lambda kv: kv[1].get(".index", 0))
        return {sid: {".type": v.get(".type"), **{k: x for k, x in v.items() if k[0] != "."}} for sid, v in ordered}

    def _pending(self) -> bool:
        """Unsaved dhcp changes staged with the uci command. LuCI's stay in its own rpcd session, which
        this login must not look into: on older rpcd its folder name is the session's token."""
        entries = self._call("file", "list", {"path": CLI_STAGED}, missing={}).get("entries") or []
        return any(e.get("name") == "dhcp" and e.get("size", 0) > 0 for e in entries)

    def test(self) -> str:
        board = self._call("system", "board")
        self._dhcp()  # the login may read the DHCP config
        release = board.get("release") or {}
        return str(release.get("description") or board.get("model") or "OpenWrt")

    def _read(self) -> tuple[bool, dict[str, dict], str]:
        sections = self._dhcp()
        return self._pending(), sections, self._file(self.config_path)

    def _write(self, state: RouterState, desired: list[Entry], remove: list[str], commit: bool) -> int:
        deletes, writes, n = plan(state, desired, remove)
        session = self.t.session  # signed in: every apply reads the router first
        for sid in deletes:
            self._call("uci", "delete", {"config": "dhcp", "section": sid})
        for sid, kind, opts in writes:
            values: dict = {}
            for k, v in opts:
                if k in LISTS:  # a list option is an array
                    values.setdefault(k, []).append(v)
                else:
                    values[k] = v
            self._call("uci", "add", {"config": "dhcp", "type": kind, "name": sid, "values": values})
        if self.t.session != session:  # the transport signed in again: what was staged before is gone
            raise AdapterError("The router's rpcd restarted while the changes were staged. Nothing was committed.")
        if commit:
            self._call("uci", "commit", {"config": "dhcp"})
        return n

    def _staged(self) -> list:
        return self._call("uci", "changes", {"config": "dhcp"}).get("changes") or []

    def _revert(self) -> None:
        self._call("uci", "revert", {"config": "dhcp"})

    def _reload(self) -> None:
        self._exec("/etc/init.d/dnsmasq", "reload")

    def _leases_raw(self) -> list[str]:
        dnsmasq = [s for s in self._dhcp().values() if s[".type"] == "dnsmasq"]
        path = (_first(dnsmasq[0].get("leasefile")) if dnsmasq else "") or DEFAULT_LEASES
        neigh = self._exec("/sbin/ip", "-4", "neigh", "show", missing="") or self._exec(*ARP_FALLBACK)
        parts = [self._file(path), neigh]
        if self.ipv6_leases:
            neigh6 = self._exec("/sbin/ip", "-6", "neigh", "show", missing="")
            parts += [self._dump("dhcp", "ipv6leases"), neigh6, self._dump("network.interface", "dump")]
        return parts

    def _traffic_raw(self) -> tuple[str, str, str]:
        boot = self._file("/proc/sys/kernel/random/boot_id")
        nlbw = self._exec("/usr/sbin/nlbw", "-c", "json", "-g", "mac,ip", missing=NO_NLBW)
        ifaces = self._call("network.interface", "dump").get("interface") or []
        dev = next((i.get("l3_device") for i in ifaces if i.get("interface") == self.wan), None)
        wan = ""
        if dev:
            stats = self._call("network.device", "status", {"name": dev}).get("statistics") or {}
            wan = f"{stats.get('rx_bytes', '')} {stats.get('tx_bytes', '')}"
        return boot, nlbw, wan

    def _wifi_raw(self) -> dict[str, tuple[dict, dict]]:
        got = self._call("iwinfo", "devices", missing=MISSING)
        if got is MISSING:
            raise Unsupported(NEEDS_IWINFO)
        return {
            d: (self._call("iwinfo", "info", {"device": d}), self._call("iwinfo", "assoclist", {"device": d}))
            for d in got.get("devices") or []
        }

    def _interfaces(self) -> str:
        return json.dumps(self._call("network.interface", "dump"))

    def _etherwake(self, device: str, mac: str) -> None:
        if self._exec("/usr/bin/etherwake", "-i", device, mac, missing=NO_ETHERWAKE) == NO_ETHERWAKE:
            raise Unsupported(NEEDS_ETHERWAKE)

    def _wireguard_raw(self) -> tuple[str, dict[str, str]]:
        # No names over ubus: they sit in /etc/config/network next to the private keys, and an ACL
        # that lets the login read that file would let it read those keys too.
        wg = self._exec("/usr/bin/wg", "show", "all", "allowed-ips", missing=NO_WG)
        if wg == NO_WG:
            raise Unsupported(NEEDS_WG)
        return wg, {}
