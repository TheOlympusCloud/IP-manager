"""An in-memory OpenWrt that understands the few commands the OpenWrt adapter sends.

It keeps /etc/config/dhcp as UCI sections, stages ``uci batch`` edits until
``commit dhcp`` (or ``uci revert dhcp``), and counts dnsmasq reloads.
"""

from __future__ import annotations

import copy
import json
import re
import shlex

from ip_manager.sync import AdapterError
from ip_manager.sync import openwrt as ow


class FakeRouter:
    def __init__(self, sections: dict | None = None):
        # {sid: {".type": "host", "name": "x", ...}}, in file order
        self.sections: dict[str, dict] = copy.deepcopy(sections or {})
        self.staged: dict[str, dict] | None = None
        self.reloads = 0
        self.commands: list[str] = []
        self.fail_on: str | None = None  # command that raises, to simulate errors
        self.ignore_batch = False  # accept a batch but change nothing
        self.luci_staged = False  # a LuCI session has unsaved dhcp edits under /var/run/rpcd
        self.lease_file = ""  # dnsmasq's lease file
        self.neighbours = ""  # `ip -4 neigh show`
        self.lease_answer: str | None = None  # replaces the whole answer to the leases command
        self.ipv6_leases = ""  # `ubus call dhcp ipv6leases`; empty: odhcpd is not running
        self.neighbours6 = ""  # `ip -6 neigh show`
        self.interfaces = ""  # `ubus call network.interface dump`
        self.boot_id = "boot-1"
        self.nlbw: str | None = None  # what `nlbw -c json -g mac,ip` prints; None: nlbwmon is not installed
        self.wan_bytes: tuple[int, int] | None = None  # rx and tx of the internet interface; None: no such interface
        self.wifi: dict | None = None  # {ifname: (iwinfo info, iwinfo assoclist)}; None: rpcd-mod-iwinfo missing
        self.wg: str | None = None  # `wg show all allowed-ips`; None: wireguard-tools missing
        self.wg_names = ""  # the public_key and description lines of `uci -X show network`
        self.woken: list[tuple[str, str]] | None = []  # (device, mac) etherwake was run with; None: not installed

    @classmethod
    def from_uci(cls, text: str) -> FakeRouter:
        """Build from ``uci -X show dhcp`` output."""
        return cls(ow.parse_show(text))

    def show(self) -> str:
        out = []
        for sid, sec in self.sections.items():
            out.append(f"dhcp.{sid}={sec['.type']}")
            for k, v in sec.items():
                if k == ".type":
                    continue
                vals = v if isinstance(v, list) else [v]
                out.append(f"dhcp.{sid}.{k}=" + " ".join("'" + x.replace("'", "'\\''") + "'" for x in vals))
        return "\n".join(out) + "\n"

    def config_file(self) -> str:
        out = []
        for sid, sec in self.sections.items():
            name = "" if sid.startswith("cfg") else f" '{sid}'"
            out.append(f"config {sec['.type']}{name}")
            for k, v in sec.items():
                if k != ".type":
                    out += [f"\tlist {k} '{x}'" for x in v] if isinstance(v, list) else [f"\toption {k} '{v}'"]
            out.append("")
        return "\n".join(out)

    def run(self, command: str, stdin: str = "") -> str:
        self.commands.append(command)
        if self.fail_on and command == self.fail_on:
            raise AdapterError(f"fake failure on {command}")
        if command == ow.READ_CMD:
            pending = "dhcp.x.y='1'\n" if self.staged is not None else ""
            pending += "/var/run/rpcd/uci-0a1b2c/dhcp\n" if self.luci_staged else ""
            return f"{pending}{ow.SPLIT}\n{self.show()}{ow.SPLIT}\n{self.config_file()}"
        if command == ow.LEASES_CMD:
            if self.lease_answer is not None:
                return self.lease_answer
            return f"{self.lease_file}{ow.SPLIT}\n{self.neighbours}"
        if command == ow.LEASES6_CMD:
            parts = (self.lease_file, self.neighbours, self.ipv6_leases, self.neighbours6, self.interfaces)
            return "".join(f"{x}\n{ow.SPLIT}\n" if i < 4 else f"{x}\n" for i, x in enumerate(parts))
        if command == ow.PREFIXES_CMD:
            return self.interfaces
        if command == ow.traffic_cmd("wan"):
            nlbw = ow.NO_NLBW + "\n" if self.nlbw is None else self.nlbw
            wan = "".join(f"{n}\n" for n in self.wan_bytes or ())
            return f"{self.boot_id}\n{ow.SPLIT}\n{nlbw}\n{ow.SPLIT}\n{wan}"
        if command == ow.WIFI_CMD:
            if self.wifi is None:
                return ow.NO_IWINFO + "\n"
            return "".join(
                f"{ow.SPLIT}\n{d}\n{json.dumps(info)}\n{ow.PART}\n{json.dumps(assoc)}\n"
                for d, (info, assoc) in self.wifi.items()
            )
        if command == ow.WG_CMD:
            return f"{ow.NO_WG if self.wg is None else self.wg}\n{ow.SPLIT}\n{self.wg_names}"
        m = re.fullmatch(
            r"if command -v etherwake >/dev/null; then etherwake -i (\S+) (\S+); else echo \S+; fi", command
        )
        if m:
            if self.woken is None:
                return ow.NO_ETHERWAKE + "\n"
            self.woken.append((shlex.split(m.group(1))[0], shlex.split(m.group(2))[0]))
            return ""
        if command == ow.TEST_CMD:
            return "OpenWrt 24.10.0 r28427\n"
        if command == ow.BATCH_CMD:
            if self.ignore_batch:
                return ""
            self._batch(stdin)
            return ""
        if command == ow.CHANGES_CMD:
            if self.staged is None:
                return ""
            changed = {
                k for k in self.staged.keys() | self.sections.keys() if self.staged.get(k) != self.sections.get(k)
            }
            return "".join(f"dhcp.{k}\n" for k in sorted(changed))
        if command == ow.REVERT_CMD:
            self.staged = None
            return ""
        if command == ow.RELOAD_CMD:
            self.reloads += 1
            return ""
        raise AdapterError(f"fake router: unknown command {command!r}")

    def _batch(self, script: str) -> None:
        work = copy.deepcopy(self.staged if self.staged is not None else self.sections)
        for line in script.splitlines():
            if not line.strip():
                continue
            verb, _, arg = line.partition(" ")
            if verb == "delete":
                sid = arg.split(".", 1)[1]
                if sid not in work:
                    raise AdapterError(f"uci: Entry not found ({arg})")
                del work[sid]
            elif verb == "set":
                path, _, value = arg.partition("=")
                parts = path.split(".")
                if len(parts) == 2:
                    work[parts[1]] = {".type": value}
                else:
                    work[parts[1]][parts[2]] = shlex.split(value)[0]
            elif verb == "add_list":
                path, _, value = arg.partition("=")
                _, sid, opt = path.split(".")
                work[sid].setdefault(opt, []).append(shlex.split(value)[0])
            elif verb == "commit":
                self.sections, work = work, None
                self.staged = None
                return
            else:
                raise AdapterError(f"uci: unknown batch command {verb}")
        self.staged = work


# Two access points and a client link (skipped): what rpcd-mod-iwinfo answers on a dual-band router.
WIFI = {
    "phy0-ap0": (
        {"phy": "phy0", "ssid": "Home", "mode": "Master", "channel": 6, "frequency": 2437},
        {
            "results": [
                {
                    "mac": "AA:BB:CC:00:00:10",
                    "signal": -48,
                    "noise": -95,
                    "inactive": 1200,
                    "connected_time": 3725,
                    "rx": {"rate": 144400, "mhz": 20},
                    "tx": {"rate": 72200, "mhz": 20},
                }
            ]
        },
    ),
    "phy1-ap0": (
        {"phy": "phy1", "ssid": "Home", "mode": "Master", "channel": 36, "frequency": 5180},
        {
            "results": [
                {
                    "mac": "16:1F:0C:CF:5F:79",
                    "signal": -75,
                    "inactive": 40,
                    "connected_time": 60,
                    "rx": {"rate": 6000},
                    "tx": {"rate": 866700},
                }
            ]
        },
    ),
    "phy1-sta0": (
        {"phy": "phy1", "ssid": "Upstream", "mode": "Client", "frequency": 5180},
        {"results": [{"mac": "02:00:00:00:00:01", "signal": -60}]},
    ),
}


class FakeUbus:
    """rpcd behind uhttpd as the ubus adapter sees it, over a FakeRouter's state. Staged uci changes
    belong to this session, as in rpcd; changes staged with the uci command are only a file size."""

    def __init__(self, router: FakeRouter | None = None):
        self.router = router or FakeRouter()
        self.session = "f" * 32
        self.staged: dict | None = None
        self.calls: list[tuple[str, str, dict]] = []
        self.cli_staged: int | None = None  # size of /tmp/.uci/dhcp; None: no such folder
        self.lease_path = "/tmp/dhcp.leases"
        self.has_ip = True  # the `ip` command is installed
        self.arp = ""  # /proc/net/arp
        self.denied: set[tuple[str, str]] = set()  # calls the ACL refuses
        self.fail_on: tuple[str, str] | None = None

    def call(self, obj: str, method: str, params: dict | None = None) -> dict:
        from ip_manager.sync.ubus import OBJECT_NOT_FOUND, PERMISSION_DENIED, UbusError

        params = params or {}
        self.calls.append((obj, method, params))
        if (obj, method) in self.denied:
            raise UbusError(f"ubus {obj} {method}: permission denied", PERMISSION_DENIED)
        if (obj, method) == self.fail_on:
            raise UbusError(f"ubus {obj} {method}: unknown error", 9)
        handler = getattr(self, f"_{obj.replace('.', '_')}_{method}", None)
        if handler is None:
            raise UbusError(f"ubus {obj} {method}: Object not found", OBJECT_NOT_FOUND)
        return handler(params)

    def _missing(self, what: str):
        from ip_manager.sync.ubus import NOT_FOUND, UbusError

        return UbusError(f"{what}: not found", NOT_FOUND)

    def _work(self) -> dict:
        return copy.deepcopy(self.staged if self.staged is not None else self.router.sections)

    def _system_board(self, p):
        return {"model": "Xiaomi AX3600", "release": {"description": "OpenWrt 24.10.0 r28427"}}

    def _uci_get(self, p):
        assert p["config"] == "dhcp"
        return {
            "values": {
                sid: {".anonymous": sid.startswith("cfg"), ".name": sid, ".index": i, **sec}
                for i, (sid, sec) in enumerate(self._work().items())
            }
        }

    def _uci_delete(self, p):
        work = self._work()
        if p["section"] not in work:
            raise self._missing(f"uci delete {p['section']}")
        del work[p["section"]]
        self.staged = work

    def _uci_add(self, p):
        work = self._work()
        work[p["name"]] = {".type": p["type"], **p["values"]}
        self.staged = work
        return {"section": p["name"]}

    def _uci_changes(self, p):
        if self.staged is None:
            return {}
        cur = self.router.sections
        return {
            "changes": [["set", k] for k in sorted(cur.keys() | self.staged.keys()) if cur.get(k) != self.staged.get(k)]
        }

    def _uci_revert(self, p):
        self.staged = None

    def _uci_commit(self, p):
        if self.staged is not None:
            self.router.sections, self.staged = self.staged, None

    def _file_read(self, p):
        files = {
            "/etc/config/dhcp": self.router.config_file(),
            self.lease_path: self.router.lease_file,
            "/proc/sys/kernel/random/boot_id": self.router.boot_id + "\n",
        }
        if p["path"] not in files:
            raise self._missing(p["path"])
        return {"data": files[p["path"]]}

    def _file_list(self, p):
        path = p["path"]
        if path == "/tmp/.uci" and self.cli_staged is not None:
            return {"entries": [{"name": "dhcp", "type": "file", "size": self.cli_staged}]}
        raise self._missing(path)

    def _file_exec(self, p):
        from ip_manager.sync.ubus import PERMISSION_DENIED, UbusError

        cmd, args = p["command"], tuple(p.get("params") or ())
        if cmd == "/etc/init.d/dnsmasq" and args == ("reload",):
            if self.fail_on == ("exec", "reload"):
                return {"code": 1, "stderr": "dnsmasq: syntax error"}
            self.router.reloads += 1
            return {"code": 0}
        if cmd == "/sbin/ip" and args in (("-4", "neigh", "show"), ("-6", "neigh", "show")):
            if not self.has_ip:
                raise self._missing(cmd)
            return {"code": 0, "stdout": self.router.neighbours if args[0] == "-4" else self.router.neighbours6}
        if (cmd, args) == ("/bin/cat", ("/proc/net/arp",)):
            return {"code": 0, "stdout": self.arp}
        if cmd == "/usr/bin/wg" and args == ("show", "all", "allowed-ips"):
            if self.router.wg is None:
                raise self._missing(cmd)
            return {"code": 0, "stdout": self.router.wg}
        if cmd == "/usr/bin/etherwake" and len(args) == 3 and args[0] == "-i":
            if self.router.woken is None:
                raise self._missing(cmd)
            self.router.woken.append((args[1], args[2]))
            return {"code": 0}
        if cmd == "/usr/sbin/nlbw" and args == ("-c", "json", "-g", "mac,ip"):
            if self.router.nlbw is None:
                raise self._missing(cmd)
            return {"code": 0, "stdout": self.router.nlbw}
        raise UbusError(f"ubus file exec {cmd}: permission denied", PERMISSION_DENIED)

    def _dhcp_ipv6leases(self, p):
        from ip_manager.sync.ubus import OBJECT_NOT_FOUND, UbusError

        if not self.router.ipv6_leases:
            raise UbusError("ubus dhcp ipv6leases: Object not found", OBJECT_NOT_FOUND)
        return json.loads(self.router.ipv6_leases)

    def _network_interface_dump(self, p):
        return json.loads(self.router.interfaces) if self.router.interfaces else {"interface": []}

    def _network_device_status(self, p):
        if self.router.wan_bytes is None:
            raise self._missing(p["name"])
        rx, tx = self.router.wan_bytes
        return {"statistics": {"rx_bytes": rx, "tx_bytes": tx}}

    def _iwinfo_devices(self, p):
        from ip_manager.sync.ubus import OBJECT_NOT_FOUND, UbusError

        if self.router.wifi is None:
            raise UbusError("ubus iwinfo devices: Object not found", OBJECT_NOT_FOUND)
        return {"devices": list(self.router.wifi)}

    def _iwinfo_info(self, p):
        return self.router.wifi[p["device"]][0]

    def _iwinfo_assoclist(self, p):
        return self.router.wifi[p["device"]][1]
