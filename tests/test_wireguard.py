import subprocess

import pytest
from fake_router import FakeRouter, FakeUbus

from ip_manager import devices, sources
from ip_manager.inbox import Inbox, scan
from ip_manager.sources import Device, SourceError, WireGuardPeers
from ip_manager.sync import Peer, Unsupported
from ip_manager.sync import openwrt as ow

PHONE_KEY = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
LAPTOP_KEY = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="
SITE_KEY = "gN65BkIKy1eCE9pP1wdc8ROUtkHLF2PfAqYdyYBz6EA="
WG = (
    f"wg0\t{PHONE_KEY}\t10.8.0.2/32 fd00:8::2/128\n"
    f"wg0\t{LAPTOP_KEY}\tfd00:8::3/128 10.8.0.3/32\n"
    f"wg0\t{SITE_KEY}\t10.8.0.0/24 192.168.50.0/24\n"  # a whole site: no single address to name
    "wg1\tnot-a-key\t10.9.0.2/32\n"
    f"wg1\t{PHONE_KEY[:-2]}A=\t(none)\n"
)
NAMES = (
    f"network.cfg0a1b2c.public_key='{PHONE_KEY}'\n"
    "network.cfg0a1b2c.description='Pablo'\\''s phone'\n"
    f"network.cfg0d4e5f.public_key='{LAPTOP_KEY}'\n"
)
PHONE = Peer("wg0", PHONE_KEY, "Pablo's phone", "10.8.0.2", "fd00:8::2")
LAPTOP = Peer("wg0", LAPTOP_KEY, "", "10.8.0.3", "fd00:8::3")


@pytest.fixture
def wg_router():
    r = FakeRouter()
    r.wg, r.wg_names = WG, NAMES
    return r


def test_peers_get_their_single_tunnel_addresses_and_names(wg_router):
    assert ow.OpenWrtAdapter(wg_router).wireguard() == [PHONE, LAPTOP]


def test_without_wireguard_tools_the_router_says_so(router):
    with pytest.raises(Unsupported, match="wireguard-tools"):
        ow.OpenWrtAdapter(router).wireguard()


def test_only_public_keys_and_descriptions_leave_the_router(tmp_path):
    show = tmp_path / "network"
    show.write_text(
        "network.wg0=interface\n"
        "network.wg0.proto='wireguard'\n"
        "network.wg0.private_key='aGVyZSBpcyBhIHNlY3JldCBrZXkgdGhhdCBzdGF5cz0='\n"
        "network.cfg0a1b2c=wireguard_wg0\n"
        f"network.cfg0a1b2c.public_key='{PHONE_KEY}'\n"
        "network.cfg0a1b2c.preshared_key='cHJlc2hhcmVkIHNlY3JldCB0aGF0IHN0YXlzIGhlcmU='\n"
        "network.cfg0a1b2c.description='phone'\n"
    )
    names_part = ow.WG_CMD.split(f"echo {ow.SPLIT}; ")[1].replace("uci -q -X show network", f"cat {show}")
    out = subprocess.run(["sh", "-c", names_part], capture_output=True, text=True, check=True).stdout
    assert "private_key" not in out and "preshared_key" not in out
    assert ow.peer_names(ow.parse_show(out, "network")) == {PHONE_KEY: "phone"}


def test_over_ubus_peers_have_no_names(wg_router):
    adapter = ow.OpenWrtUbusAdapter(FakeUbus(wg_router))
    assert adapter.wireguard() == [Peer("wg0", PHONE_KEY, "", "10.8.0.2", "fd00:8::2"), LAPTOP]
    wg_router.wg = None
    with pytest.raises(Unsupported, match="wireguard-tools"):
        adapter.wireguard()


def test_parse_show_reads_only_the_config_asked_for():
    text = "dhcp.lan=dhcp\nnetwork.lan=interface\nnetwork.lan.proto='static'\n"
    assert ow.parse_show(text) == {"lan": {".type": "dhcp"}}
    assert ow.parse_show(text, "network") == {"lan": {".type": "interface", "proto": "static"}}


def test_source_reports_each_peer_by_its_key(wg_router):
    report = WireGuardPeers(ow.OpenWrtAdapter(wg_router)).scan()
    assert report.devices == [
        Device(PHONE_KEY, ip="10.8.0.2", name="Pablo's phone", label="WireGuard peer on wg0", ipv6="fd00:8::2"),
        Device(LAPTOP_KEY, ip="10.8.0.3", label="WireGuard peer on wg0", ipv6="fd00:8::3"),
    ]
    with pytest.raises(SourceError, match="wireguard-tools"):
        WireGuardPeers(ow.OpenWrtAdapter(FakeRouter())).scan()


def test_peers_land_in_the_inbox_and_a_removed_one_is_flagged(con, settings, inv, wg_router):
    assert not sources.SOURCES["wireguard"].enabled(settings)  # off by default
    settings.set("wireguard.enabled", True)
    vpn, problems = inv.save_subnet({"name": "VPN", "cidr": "10.8.0.0/24"})
    assert vpn, problems
    assert scan(con, settings, ow.OpenWrtAdapter(wg_router), only="wireguard")["wireguard"]["new"] == 2
    ib = Inbox(con)
    phone = next(d for d in ib.pending(devices.BUNDLED) if d["name"] == "Pablo's phone")
    s = phone["suggestion"]
    assert (s["hostname"], s["ip"], s["type"], s["tags"], s["ok"]) == (
        "pablo-s-phone",
        "10.8.0.2",
        "static",
        "vpn",
        True,
    )
    host, problems = ib.approve(phone["id"], s)
    assert host, problems
    assert host["source_ref"] == f"wireguard:{PHONE_KEY}"
    scan(con, settings, ow.OpenWrtAdapter(wg_router), only="wireguard")
    assert [d["name"] for d in ib.pending(devices.BUNDLED)] == [""]  # the phone is known now
    wg_router.wg = WG.replace(PHONE_KEY, SITE_KEY, 1)
    scan(con, settings, ow.OpenWrtAdapter(wg_router), only="wireguard")
    assert inv.host(host["id"])["missing_since"]
