import fnmatch
import json
import re
import secrets
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import make_config
from fake_router import WIFI, FakeRouter, FakeUbus

from ip_manager import db
from ip_manager.sync import AdapterError, Counter, Entry, Lease, Unsupported, make_adapter, ubus
from ip_manager.sync import openwrt as ow

FIXTURE = (Path(__file__).parent / "fixtures" / "uci_show_dhcp.txt").read_text()
NAS = Entry("dns", "nas.home.arpa", "10.0.10.10")
CAM = Entry("reservation", "cam", "10.0.40.11", "aa:bb:cc:00:00:02")
PASSWORD = "s3cret-pass"


# --- The HTTP transport, against a stand-in for uhttpd + rpcd ---------------------------------


class Rpcd(BaseHTTPRequestHandler):
    sessions: set[str] = set()
    denied: set[tuple[str, str]] = set()
    log: list[tuple] = []

    def do_POST(self):
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", "https://elsewhere.example/ubus")
            self.end_headers()
            return
        if self.path == "/luci":
            return self._send(b"<html>LuCI</html>")
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        sid, obj, method, args = req["params"]
        Rpcd.log.append((sid, obj, method, args))
        if (obj, method) == ("session", "login"):
            if args == {"username": "ip-manager", "password": PASSWORD}:
                sid = secrets.token_hex(16)
                Rpcd.sessions.add(sid)
                return self._reply({"result": [0, {"ubus_rpc_session": sid, "timeout": 300}]})
            return self._reply({"result": [6]})
        if sid not in Rpcd.sessions or (obj, method) in Rpcd.denied:
            return self._reply({"error": {"code": -32002, "message": "Access denied"}})
        if obj == "system":
            return self._reply({"result": [0, {"release": {"description": "OpenWrt 24.10.0"}}]})
        if (obj, method) == ("file", "read"):
            return self._reply({"result": [4]})
        if (obj, method) == ("uci", "commit"):
            return self._reply({"result": [0]})
        return self._reply({"error": {"code": -32000, "message": "Object not found"}})

    def _reply(self, doc):
        self._send(json.dumps({"jsonrpc": "2.0", "id": 1, **doc}).encode())

    def _send(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def rpcd():
    Rpcd.sessions, Rpcd.denied, Rpcd.log = set(), set(), []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Rpcd)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def transport(base, path="/ubus", password=PASSWORD):
    return ubus.UbusTransport(base + path, "ip-manager", password, timeout=5)


def test_signs_in_once_and_sends_the_session_with_each_call(rpcd):
    t = transport(rpcd)
    assert t.call("system", "board")["release"]["description"] == "OpenWrt 24.10.0"
    t.call("system", "board")
    logins = [x for x in Rpcd.log if x[1] == "session"]
    assert len(logins) == 1 and logins[0][0] == ubus.NO_SESSION
    assert [x[0] for x in Rpcd.log[1:]] == [t.session, t.session]


def test_an_expired_session_signs_in_again(rpcd):
    t = transport(rpcd)
    t.call("system", "board")
    Rpcd.sessions.clear()  # rpcd restarted, or the session timed out
    assert t.call("system", "board")
    assert sum(x[1] == "session" for x in Rpcd.log) == 2


def test_an_acl_refusal_names_the_call_and_points_to_the_docs(rpcd):
    Rpcd.denied.add(("file", "exec"))
    with pytest.raises(ubus.UbusError) as e:
        transport(rpcd).call("file", "exec", {"command": "/etc/init.d/dnsmasq", "params": ["reload"]})
    assert e.value.code == ubus.ACCESS_DENIED
    assert "file exec /etc/init.d/dnsmasq" in str(e.value) and "ACL" in str(e.value)


def test_a_wrong_password_says_so(rpcd):
    with pytest.raises(ubus.UbusError, match="refused the ubus login 'ip-manager'"):
        transport(rpcd, password="wrong").call("system", "board")


def test_ubus_status_codes_and_empty_results(rpcd):
    t = transport(rpcd)
    with pytest.raises(ubus.UbusError) as e:
        t.call("file", "read", {"path": "/tmp/dhcp.leases"})
    assert e.value.code == ubus.NOT_FOUND and "not found" in str(e.value)
    assert t.call("uci", "commit", {"config": "dhcp"}) == {}
    with pytest.raises(ubus.UbusError) as e:
        t.call("iwinfo", "devices")
    assert e.value.code == ubus.OBJECT_NOT_FOUND


def test_a_redirect_is_not_followed_and_html_is_not_ubus(rpcd):
    with pytest.raises(AdapterError, match="302"):
        transport(rpcd, "/moved").call("system", "board")
    with pytest.raises(AdapterError, match="did not answer with JSON"):
        transport(rpcd, "/luci").call("system", "board")


def test_address_checks_and_default():
    assert ubus.check_url("https://192.168.1.1/ubus") is None
    assert ubus.check_url("ftp://router/ubus") and ubus.check_url("https://root:pw@router/ubus")
    assert ubus.default_url("192.168.1.1") == "https://192.168.1.1/ubus"
    assert ubus.default_url("fd00::1") == "https://[fd00::1]/ubus"
    with pytest.raises(AdapterError, match="must start with https://"):
        ubus.UbusTransport("router/ubus", "ip-manager", "x")


def test_password_from_the_environment_or_the_file(tmp_path, con):
    s = db.Settings(con, make_config(tmp_path, **{"router.host": "192.0.2.1"}))
    with pytest.raises(AdapterError, match=str(tmp_path / "ubus-password")):
        ubus.UbusTransport.from_settings(s, env={})
    t = ubus.UbusTransport.from_settings(s, env={"IPM_ROUTER_UBUS_PASSWORD": "from-env"})
    assert (t.url, t.user, t.password) == ("https://192.0.2.1/ubus", "ip-manager", "from-env")
    (tmp_path / "ubus-password").write_text("from-file\n")
    assert ubus.UbusTransport.from_settings(s, env={}).password == "from-file"


def test_the_transport_setting_picks_the_adapter(tmp_path, con):
    (tmp_path / "ubus-password").write_text("pw")
    s = db.Settings(con, make_config(tmp_path, **{"router.host": "192.0.2.1"}))
    assert type(make_adapter(s)) is ow.OpenWrtAdapter
    s.set("router.transport", "ubus")
    assert type(make_adapter(s)) is ow.OpenWrtUbusAdapter
    s.set("router.transport", "telnet")
    with pytest.raises(AdapterError, match="Unknown router transport"):
        make_adapter(s)


# --- The OpenWrt adapter over ubus, against a stand-in for rpcd ---------------------------------


def adapter(router=None, **kw) -> tuple[ow.OpenWrtUbusAdapter, FakeUbus]:
    fake = FakeUbus(router or FakeRouter.from_uci(FIXTURE))
    return ow.OpenWrtUbusAdapter(fake, **kw), fake


def test_test_shows_the_firmware_and_checks_the_dhcp_config_is_readable():
    ad, fake = adapter()
    assert ad.test() == "OpenWrt 24.10.0 r28427"
    fake.denied.add(("uci", "get"))
    with pytest.raises(AdapterError, match="permission denied"):
        ad.test()


def test_read_matches_the_ssh_adapter():
    router = FakeRouter.from_uci(FIXTURE)
    over_ssh, over_ubus = ow.OpenWrtAdapter(router).read(), adapter(router)[0].read()
    assert over_ubus.entries == over_ssh.entries == [Entry("dns", "old-wiki.home.arpa", "10.0.10.40"), CAM]
    assert over_ubus.foreign == over_ssh.foreign and over_ubus.managed == over_ssh.managed
    assert over_ubus.backup == over_ssh.backup and "config host 'ipm_cam'" in over_ubus.backup
    assert not over_ubus.uncommitted


def test_edits_staged_with_the_uci_command_block_the_apply():
    ad, fake = adapter()
    fake.cli_staged = 0  # the folder exists but holds nothing for dhcp
    assert not ad.read().uncommitted
    fake.cli_staged = 40
    state = ad.read()
    assert state.uncommitted
    with pytest.raises(AdapterError, match="unsaved DHCP changes"):
        ad.apply(state, [CAM, NAS], [], dry_run=False)
    # Never rpcd's session folders: on older rpcd their names are the sessions' tokens.
    assert {p["path"] for obj, m, p in fake.calls if (obj, m) == ("file", "list")} == {"/tmp/.uci"}


def test_an_rpcd_restart_while_staging_commits_nothing():
    ad, fake = adapter()
    state = ad.read()
    add = fake._uci_add

    def restart_then_add(params):
        fake.session, fake.staged = "e" * 32, None  # rpcd forgot the session and what it had staged
        fake._uci_add = add
        return add(params)

    fake._uci_add = restart_then_add
    with pytest.raises(AdapterError, match="rpcd restarted"):
        ad.apply(state, [CAM, NAS], ["cfg07fe63"], dry_run=False)
    assert ("uci", "commit", {"config": "dhcp"}) not in fake.calls
    assert "ipm_nas" not in fake.router.sections and "cfg07fe63" in fake.router.sections


def test_apply_writes_in_its_session_commits_reloads_and_checks():
    ad, fake = adapter()
    steps = ad.apply(ad.read(), [CAM, NAS], ["cfg07fe63"], dry_run=False)
    router = fake.router
    assert router.reloads == 1 and fake.staged is None
    assert "ipm_old_wiki" not in router.sections and "cfg07fe63" not in router.sections
    assert router.sections["ipm_nas"] == {".type": "domain", "name": "nas.home.arpa", "ip": "10.0.10.10"}
    assert {"cfg08aa01", "lan", "cfg01411c"} <= router.sections.keys()
    assert steps[-1] == "Checked the router matches the inventory"
    adds = [p for obj, m, p in fake.calls if (obj, m) == ("uci", "add")]
    assert adds == [
        {"config": "dhcp", "type": "domain", "name": "ipm_nas", "values": {"name": "nas.home.arpa", "ip": "10.0.10.10"}}
    ]
    assert ("file", "exec", {"command": "/etc/init.d/dnsmasq", "params": ["reload"]}) in fake.calls


def test_dry_run_stages_counts_and_reverts():
    ad, fake = adapter()
    before = dict(fake.router.sections)
    steps = ad.apply(ad.read(), [CAM, NAS], [], dry_run=True)
    assert "accepted 2 section changes" in steps[0]
    assert fake.router.sections == before and fake.staged is None and fake.router.reloads == 0
    assert ("uci", "commit", {"config": "dhcp"}) not in fake.calls


def test_a_failed_write_is_reverted_and_a_failed_reload_reported():
    ad, fake = adapter()
    fake.fail_on = ("uci", "commit")
    with pytest.raises(AdapterError, match="Writing the changes failed") as e:
        ad.apply(ad.read(), [CAM, NAS], [], dry_run=False)
    assert e.value.changed and fake.staged is None and "ipm_nas" not in fake.router.sections
    fake.fail_on = ("exec", "reload")
    with pytest.raises(AdapterError, match="reloading dnsmasq failed.*syntax error") as e:
        ad.apply(ad.read(), [CAM, NAS], [], dry_run=False)
    assert e.value.changed and "ipm_nas" in fake.router.sections


def test_leases_read_the_lease_file_uci_names_and_the_neighbours():
    router = FakeRouter.from_uci(FIXTURE)
    router.sections["cfg01411c"]["leasefile"] = "/tmp/leases.custom"
    router.lease_file = "1766012345 16:1f:0c:cf:5f:79 10.0.10.231 phone *\n"
    router.neighbours = "10.0.10.10 dev br-lan lladdr aa:bb:cc:00:00:10 REACHABLE\n"
    ad, fake = adapter(router)
    fake.lease_path = "/tmp/leases.custom"
    got = ad.leases()
    assert got.leases == [Lease("16:1f:0c:cf:5f:79", "10.0.10.231", "phone")]
    assert got.seen == [("aa:bb:cc:00:00:10", "10.0.10.10")]


def test_leases_fall_back_to_proc_net_arp_without_the_ip_command():
    ad, fake = adapter()
    fake.has_ip = False
    fake.arp = "IP address HW type Flags HW address Mask Device\n10.0.10.5 0x1 0x2 aa:bb:cc:00:00:05 * br-lan\n"
    assert ad.leases().seen == [("aa:bb:cc:00:00:05", "10.0.10.5")]


def test_ipv6_leases_and_prefixes_come_from_the_same_ubus_objects():
    router = FakeRouter.from_uci(FIXTURE)
    router.ipv6_leases = json.dumps(
        {
            "device": {
                "br-lan": {
                    "leases": [
                        {"duid": "00030001aabbcc000002", "hostname": "cam", "ipv6-addr": [{"address": "fd00::2"}]}
                    ]
                }
            }
        }
    )
    router.interfaces = json.dumps(
        {"interface": [{"interface": "lan", "ipv6-prefix-assignment": [{"address": "2001:db8:1:10::", "mask": 64}]}]}
    )
    ad, _ = adapter(router, ipv6_leases=True)
    got = ad.leases()
    assert Lease("aa:bb:cc:00:00:02", "fd00::2", "cam") in got.leases
    assert got.prefixes == {"lan": "2001:db8:1:10::/64"} == ad.prefixes()
    router.ipv6_leases = ""  # odhcpd is not running
    assert [x.ip for x in ad.leases().leases] == []


def test_traffic_reads_nlbw_the_wan_device_and_the_boot_id():
    router = FakeRouter()
    router.nlbw = json.dumps(
        {"columns": ["mac", "ip", "rx_bytes", "tx_bytes"], "data": [["aa:bb:cc:00:00:10", "10.0.10.10", 5, 7]]}
    )
    router.interfaces = json.dumps({"interface": [{"interface": "wan", "l3_device": "pppoe-wan"}]})
    router.wan_bytes = (1000, 200)
    ad, fake = adapter(router)
    got = ad.traffic()
    assert got.counters == [Counter("aa:bb:cc:00:00:10", "10.0.10.10", 5, 7)]
    assert got.wan == (1000, 200) and got.boot == "boot-1"
    assert ("network.device", "status", {"name": "pppoe-wan"}) in fake.calls
    router.nlbw = None
    with pytest.raises(Unsupported, match="no nlbwmon"):
        ad.traffic()


def test_wifi_lists_the_access_points_clients():
    router = FakeRouter()
    router.wifi = WIFI
    ad, _ = adapter(router)
    assert [(s.mac, s.ifname, s.band) for s in ad.wifi()] == [
        ("aa:bb:cc:00:00:10", "phy0-ap0", "2.4 GHz"),
        ("16:1f:0c:cf:5f:79", "phy1-ap0", "5 GHz"),
    ]
    router.wifi = None
    with pytest.raises(Unsupported, match="rpcd-mod-iwinfo"):
        ad.wifi()


def test_a_call_outside_the_acl_is_an_error_that_says_which():
    ad, fake = adapter()
    fake.denied.add(("file", "list"))
    with pytest.raises(AdapterError, match="file list: permission denied"):
        ad.read()


def test_the_documented_acl_allows_every_call_the_adapter_makes():
    doc = (Path(__file__).parent.parent / "docs" / "adapters.md").read_text()
    acl = json.loads(re.search(r"```json\n(.*?)```", doc, re.S).group(1))["ip-manager"]
    router = FakeRouter.from_uci(FIXTURE)
    router.wifi, router.wan_bytes = WIFI, (1, 2)
    router.nlbw = json.dumps({"columns": ["mac", "ip", "rx_bytes", "tx_bytes"], "data": []})
    lan = {"interface": "lan", "l3_device": "br-lan", "ipv4-address": [{"address": "10.0.40.1", "mask": 24}]}
    router.interfaces = json.dumps({"interface": [{"interface": "wan", "l3_device": "eth1"}, lan]})
    router.ipv6_leases = json.dumps({"device": {}})
    ad, fake = adapter(router, ipv6_leases=True)
    fake.cli_staged = 0
    ad.test()
    booting = replace(CAM, options="42,10.0.40.1", boot="ipxe.efi,10.0.40.5")
    ad.apply(ad.read(), [booting, NAS], [], dry_run=True)
    ad.apply(ad.read(), [booting, NAS], [], dry_run=False)
    ad.leases(), ad.traffic(), ad.wifi(), ad.prefixes(), ad.wake(CAM.mac, CAM.ip)
    fake.has_ip = False
    ad.leases()

    allowed = {(o, m) for part in (acl["read"], acl["write"]) for o, methods in part["ubus"].items() for m in methods}
    files = [
        (pattern, p) for part in (acl["read"], acl["write"]) for pattern, perms in part["file"].items() for p in perms
    ]
    for obj, method, params in fake.calls:
        assert (obj, method) in allowed, (obj, method)
        if obj == "uci":
            part = "read" if method in ("get", "changes") else "write"
            assert params["config"] in acl[part]["uci"]
        if obj == "file":
            target = " ".join([params["command"], *params["params"]]) if method == "exec" else params["path"]
            assert any(p == method and fnmatch.fnmatchcase(target, pattern) for pattern, p in files), target
