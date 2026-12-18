"""OpenWrt adapter: DHCP reservations and DNS records in /etc/config/dhcp, written with UCI over SSH.

- A reservation becomes ``config host`` (name, mac, ip, dns '1'): dnsmasq gives the
  IP to the MAC and resolves the name.
- A static host becomes ``config domain`` (name, ip): a DNS record only.
- A DNS alias becomes ``config cname`` (cname, target): a CNAME to the host's FQDN.
- IP Manager owns the named sections whose id starts with ``ipm_`` and replaces
  them as a set. Every other section is left alone.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex

from ..validation import normalize_mac
from . import AdapterError, Counter, Entry, Lease, Leases, RouterAdapter, RouterState, Traffic, Unsupported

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
NO_NLBW = "----no-nlbw----"
WAN_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")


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

_LINE = re.compile(r"^dhcp\.([A-Za-z0-9_]+)(?:\.([A-Za-z0-9_]+))?=(.*)$")
_SAFE = re.compile(r"^[A-Za-z0-9_.:-]*$")


def section_id(entry: Entry) -> str:
    return PREFIX + entry.name.split(".")[0].replace("-", "_")


def parse_show(text: str) -> dict[str, dict]:
    """Parse ``uci -X show dhcp`` into {section id: {'.type': type, option: value or [values]}}."""
    sections: dict[str, dict] = {}
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        sid, opt, raw = m.groups()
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


def to_entry(section: dict) -> Entry | None:
    if section.get(".type") == "cname":
        return Entry("cname", _first(section.get("cname")), "", target=_first(section.get("target")))
    kind = {"host": "reservation", "domain": "dns"}.get(section.get(".type"))
    if not kind:
        return None
    return Entry(kind, _first(section.get("name")), _first(section.get("ip")), _first(section.get("mac")).lower())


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


def parse_neighbours(text: str) -> list[tuple[str, str]]:
    """(mac, ip) of recently heard neighbours, from `ip neigh show` or /proc/net/arp."""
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
        if recent and mac and _ipv4(ip):
            out.append((mac, ip))
    return out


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


def _q(value: str) -> str:
    if not _SAFE.match(value):
        raise AdapterError(f"Refusing to write unexpected characters to the router: {value!r}")
    return f"'{value}'"


def _options(e: Entry) -> list[tuple[str, str]]:
    if e.kind == "reservation":
        return [("name", e.name), ("mac", e.mac), ("ip", e.ip), ("dns", "1")]
    if e.kind == "cname":
        return [("cname", e.name), ("target", e.target)]
    return [("name", e.name), ("ip", e.ip)]


def _type(e: Entry) -> str:
    return {"reservation": "host", "cname": "cname"}.get(e.kind, "domain")


def batch(state: RouterState, desired: list[Entry], remove: list[str], commit: bool) -> tuple[str, int]:
    """The `uci batch` script, and how many sections it touches."""
    # The router's own ids: a managed section edited in LuCI may no longer match its name.
    cur = dict(state.managed) or {section_id(e): e for e in state.entries}
    want = {section_id(e): e for e in desired}
    touched = len(remove) + sum(cur.get(s) != want.get(s) for s in cur.keys() | want.keys())
    lines = [f"delete dhcp.{sid}" for sid, e in sorted(cur.items()) if want.get(sid) != e]
    lines += [f"delete dhcp.{rid}" for rid in remove]
    for sid, e in sorted(want.items()):
        if cur.get(sid) == e:
            continue
        lines.append(f"set dhcp.{sid}={_type(e)}")
        lines += [f"set dhcp.{sid}.{k}={_q(v)}" for k, v in _options(e)]
    if commit:
        lines.append("commit dhcp")
    return "\n".join(lines) + "\n", touched


class OpenWrtAdapter(RouterAdapter):
    label = "OpenWrt (SSH + UCI)"
    config_path = "/etc/config/dhcp"

    def __init__(self, transport, wan: str = "wan"):
        self.t = transport
        self.wan = wan

    def test(self) -> str:
        return self.t.run(TEST_CMD).strip().splitlines()[0]

    def read(self) -> RouterState:
        out = self.t.run(READ_CMD)
        parts = out.split(SPLIT + "\n")
        if len(parts) != 3:
            raise AdapterError("Unexpected answer from the router while reading /etc/config/dhcp")
        pending, show, raw = parts
        managed, foreign = [], []
        for sid, section in parse_show(show).items():
            e = to_entry(section)
            if e is None:
                continue
            (managed if sid.startswith(PREFIX) else foreign).append((sid, e))
        return RouterState(sorted(e for _, e in managed), foreign, raw, bool(pending.strip()), managed)

    def leases(self) -> Leases:
        parts = self.t.run(LEASES_CMD).split(SPLIT + "\n")
        if len(parts) != 2:
            raise AdapterError("Unexpected answer from the router while reading the DHCP leases")
        return Leases(parse_leases(parts[0]), parse_neighbours(parts[1]))

    def traffic(self) -> Traffic:
        if not WAN_NAME.fullmatch(self.wan):  # checked here, so a bad name cannot stop the sync
            raise AdapterError(f"{self.wan!r} is not an OpenWrt interface name. Check telemetry.wan_interface.")
        parts = self.t.run(traffic_cmd(self.wan)).split(SPLIT + "\n")
        if len(parts) != 3:
            raise AdapterError("Unexpected answer from the router while reading traffic counters")
        boot, nlbw, wan = parts
        if nlbw.strip() == NO_NLBW:
            raise Unsupported("The router has no nlbwmon. Install luci-app-nlbwmon under System › Software.")
        numbers = wan.split()
        return Traffic(
            parse_nlbw(nlbw),
            (int(numbers[0]), int(numbers[1])) if len(numbers) == 2 and all(n.isdigit() for n in numbers) else None,
            boot.strip(),
        )

    def render(self, entries: list[Entry]) -> str:
        blocks = []
        for e in sorted(entries, key=section_id):
            opts = "".join(f"\toption {k} '{v}'\n" for k, v in _options(e))
            blocks.append(f"config {_type(e)} '{section_id(e)}'\n{opts}")
        return "\n".join(blocks)

    def apply(self, state: RouterState, desired: list[Entry], remove: list[str], dry_run: bool) -> list[str]:
        if state.uncommitted:
            raise AdapterError(
                "The router has unsaved DHCP changes, staged with the uci command or pending in a LuCI session. "
                "Save & Apply or Revert them in LuCI, or run `uci revert dhcp` on the router, then try again."
            )
        script, n = batch(state, desired, remove, commit=not dry_run)
        if dry_run:
            try:
                self.t.run(BATCH_CMD, script)
                staged = [x for x in self.t.run(CHANGES_CMD).splitlines() if x.strip()]
            finally:
                self.t.run(REVERT_CMD)
            if not staged:
                raise AdapterError("The router did not stage any of the changes; see the router's log")
            return [f"The router accepted {n} section changes and discarded them; dnsmasq would be reloaded once"]
        try:
            self.t.run(BATCH_CMD, script)
        except AdapterError as e:
            try:
                self.t.run(REVERT_CMD)
            except AdapterError:
                pass
            raise AdapterError(f"Writing the changes failed: {e}", changed=True) from e
        steps = [f"Wrote {n} section changes and committed /etc/config/dhcp"]
        try:
            self.t.run(RELOAD_CMD)
        except AdapterError as e:
            raise AdapterError(f"The config was saved but reloading dnsmasq failed: {e}", changed=True) from e
        steps.append("Reloaded dnsmasq")
        after = self.read()
        if after.entries != sorted(desired):
            raise AdapterError("After the apply, the router's entries do not match the inventory", changed=True)
        steps.append("Checked the router matches the inventory")
        return steps
