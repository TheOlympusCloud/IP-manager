"""Wake-on-LAN: the magic packet, the router sending it, this server as the fallback, the pages and the API."""

import json
import socket

import pytest
from conftest import PASSWORD
from fake_router import FakeRouter, FakeUbus

from ip_manager import auth, tokens, wol
from ip_manager.sync import AdapterError, Syncer, Unsupported
from ip_manager.sync import openwrt as ow

MAC = "9c:6b:00:1f:a2:4e"
DUMP = {
    "interface": [
        {"interface": "wan", "l3_device": "eth1", "ipv4-address": [{"address": "203.0.113.7", "mask": 24}]},
        {"interface": "lan", "l3_device": "br-lan", "ipv4-address": [{"address": "10.0.10.1", "mask": 24}]},
        {"interface": "iot", "device": "br-lan.40", "ipv4-address": [{"address": "10.0.40.1", "mask": 24}]},
        {"interface": "wan6", "l3_device": "eth1"},
    ]
}


@pytest.fixture
def router():
    r = FakeRouter()
    r.interfaces = json.dumps(DUMP)
    return r


@pytest.fixture
def nas(inv, servers, settings):
    settings.set("wol.enabled", True)
    host, problems = inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "mac": MAC})
    assert host, problems
    return host


class Sent:
    """Stands in for socket.socket: records what the fallback broadcasts."""

    packets: list = []

    def __init__(self, *args):
        self.options = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def setsockopt(self, *args):
        self.options.append(args)

    def sendto(self, data, address):
        assert (socket.SOL_SOCKET, socket.SO_BROADCAST, 1) in self.options
        Sent.packets.append((data, address))


@pytest.fixture
def local(monkeypatch):
    """This server sends from 10.0.10.2, in Servers, and records what it broadcasts."""
    Sent.packets = []
    monkeypatch.setattr(wol, "local_address", lambda ip: "10.0.10.2")
    monkeypatch.setattr(wol.socket, "socket", Sent)
    return Sent.packets


def test_the_magic_packet_is_six_ff_then_the_mac_sixteen_times():
    p = wol.magic_packet(MAC)
    assert len(p) == 102 and p[:6] == b"\xff" * 6 and p[6:] == bytes.fromhex("9c6b001fa24e") * 16


def test_the_router_device_is_the_one_of_the_hosts_network():
    text = json.dumps(DUMP)
    assert ow.wake_device(text, "10.0.10.10") == "br-lan"
    assert ow.wake_device(text, "10.0.40.23") == "br-lan.40"
    assert ow.wake_device(text, "192.168.5.5") == ""
    with pytest.raises(AdapterError, match="did not list its interfaces"):
        ow.wake_device("{}", "10.0.10.10")


def test_over_ssh_the_router_runs_etherwake_on_that_device(router):
    ad = ow.OpenWrtAdapter(router)
    assert ad.wake(MAC, "10.0.10.10") == "Sent by the router on br-lan"
    assert router.woken == [("br-lan", MAC)]
    with pytest.raises(AdapterError, match="in none of the router's networks"):
        ad.wake(MAC, "192.168.5.5")
    router.woken = None
    with pytest.raises(Unsupported, match="Install the etherwake package under System › Software"):
        ad.wake(MAC, "10.0.10.10")


def test_over_ubus_the_router_runs_etherwake_on_that_device(router):
    fake = FakeUbus(router)
    ad = ow.OpenWrtUbusAdapter(fake)
    assert ad.wake(MAC, "10.0.40.23") == "Sent by the router on br-lan.40"
    assert router.woken == [("br-lan.40", MAC)]
    assert ("file", "exec", {"command": "/usr/bin/etherwake", "params": ["-i", "br-lan.40", MAC]}) in fake.calls
    router.woken = None
    with pytest.raises(Unsupported, match="etherwake"):
        ad.wake(MAC, "10.0.10.10")


def test_a_device_name_the_shell_could_misread_is_refused(router):
    dump = {"interface": [{"l3_device": "br-lan;reboot", "ipv4-address": [{"address": "10.0.10.1", "mask": 24}]}]}
    router.interfaces = json.dumps(dump)
    with pytest.raises(AdapterError, match="Refusing to run etherwake"):
        ow.OpenWrtAdapter(router).wake(MAC, "10.0.10.10")
    assert router.woken == []


def test_waking_through_the_router_is_audited(con, settings, router, nas):
    assert wol.wake(Syncer(con, settings, ow.OpenWrtAdapter(router)), nas) == "Sent by the router on br-lan"
    row = con.execute("SELECT * FROM audit WHERE action = 'wake'").fetchone()
    assert (row["area"], row["target"], row["summary"]) == ("host", "nas", "Woke nas: Sent by the router on br-lan")


def test_it_is_off_until_turned_on(con, settings, router, nas, local):
    settings.set("wol.enabled", False)
    with pytest.raises(wol.WakeError, match="Wake-on-LAN is off"):
        wol.wake(Syncer(con, settings, ow.OpenWrtAdapter(router)), nas)
    assert router.woken == [] and local == []
    assert con.execute("SELECT COUNT(*) FROM audit WHERE action = 'wake'").fetchone()[0] == 0


def test_this_server_sends_it_when_the_router_cannot(con, settings, router, nas, local):
    router.woken = None
    how = wol.wake(Syncer(con, settings, ow.OpenWrtAdapter(router)), nas)
    assert how.startswith("Sent by this server to 10.0.10.255. The router did not send it: The router has no etherwake")
    assert local == [(wol.magic_packet(MAC), ("10.0.10.255", 9))]


def test_without_a_router_this_server_sends_it(con, settings, nas, local):
    settings.set("router.host", "")
    assert wol.wake(Syncer(con, settings), nas).endswith("No router is connected.")
    assert len(local) == 1


def test_no_fallback_from_another_subnet_or_when_turned_off(con, settings, router, nas, local, monkeypatch):
    router.woken = None
    sy = Syncer(con, settings, ow.OpenWrtAdapter(router))
    monkeypatch.setattr(wol, "local_address", lambda ip: "192.168.1.5")
    with pytest.raises(wol.WakeError, match=r"This server is not in Servers \(10.0.10.0/24\)"):
        wol.wake(sy, nas)
    monkeypatch.setattr(wol, "local_address", lambda ip: "")  # no route at all
    with pytest.raises(wol.WakeError, match="not in Servers"):
        wol.wake(sy, nas)
    settings.set("wol.local", False)
    with pytest.raises(wol.WakeError, match="Sending it from this server is off"):
        wol.wake(sy, nas)
    assert local == []


def test_a_host_in_a_block_is_woken_on_the_broadcast_of_its_network(con, settings, inv, servers, local):
    settings.set("wol.enabled", True)
    settings.set("router.host", "")
    low, _ = inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/26"})  # no gateway: a block of Servers
    pc, problems = inv.save_host({"hostname": "pc", "subnet_id": low["id"], "ip": "10.0.10.20", "mac": MAC})
    assert pc, problems
    assert wol.wake(Syncer(con, settings), pc).startswith("Sent by this server to 10.0.10.255.")  # not Low's .63
    assert local == [(wol.magic_packet(MAC), ("10.0.10.255", 9))]
    lab, _ = inv.save_subnet({"name": "Lab", "cidr": "10.0.10.128/26", "gateway": "10.0.10.129"})
    pi, _ = inv.save_host({"hostname": "pi", "subnet_id": lab["id"], "ip": "10.0.10.140", "mac": "9c:6b:00:1f:a2:4f"})
    with pytest.raises(wol.WakeError, match=r"not in Lab \(10.0.10.128/26\)"):  # a network of its own
        wol.wake(Syncer(con, settings), pi)


def test_a_host_without_a_mac_cannot_be_woken(con, settings, router, inv, servers, nas):
    host, _ = inv.save_host({"hostname": "printer", "subnet_id": servers["id"], "ip": "10.0.10.20"})
    with pytest.raises(wol.WakeError, match="has no MAC address"):
        wol.wake(Syncer(con, settings, ow.OpenWrtAdapter(router)), host)


def test_the_local_address_is_the_route_source():
    assert wol.local_address("127.0.0.1") == "127.0.0.1"


def test_wake_button_and_bulk_action(client, router, nas, settings, inv, servers):
    page = client.get(f"/hosts/{nas['id']}").get_data(as_text=True)
    assert f"/hosts/{nas['id']}/wake" in page
    r = client.post(f"/hosts/{nas['id']}/wake", follow_redirects=True)
    assert "nas: Sent by the router on br-lan" in r.get_data(as_text=True)
    printer, _ = inv.save_host({"hostname": "printer", "subnet_id": servers["id"], "ip": "10.0.10.20"})
    assert 'formaction="/hosts/wake"' in client.get("/hosts").get_data(as_text=True)
    r = client.post("/hosts/wake", {"ids": [str(nas["id"]), str(printer["id"])]}, follow_redirects=True)
    page = r.get_data(as_text=True)
    assert "Magic packet sent to 1 host(s): nas" in page and "printer: printer has no MAC address" in page
    assert router.woken == [("br-lan", MAC), ("br-lan", MAC)]

    settings.set("wol.enabled", False)
    assert f"/hosts/{nas['id']}/wake" not in client.get(f"/hosts/{nas['id']}").get_data(as_text=True)
    assert 'formaction="/hosts/wake"' not in client.get("/hosts").get_data(as_text=True)
    r = client.post(f"/hosts/{nas['id']}/wake", follow_redirects=True)
    assert "Wake-on-LAN is off" in r.get_data(as_text=True)
    page = client.post("/hosts/wake", {"ids": [str(nas["id"]), str(printer["id"])]}, follow_redirects=True)
    assert page.get_data(as_text=True).count("Wake-on-LAN is off") == 1


def test_a_viewer_cannot_wake(app, con, nas):
    from conftest import Client

    auth.Users(con).add("viewer", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "viewer", "password": PASSWORD})
    c.get("/")
    assert c.post(f"/hosts/{nas['id']}/wake").status_code == 403


def test_settings_turn_it_on(client, settings):
    r = client.post("/settings/wol", {"wol.enabled": "1"})
    assert r.status_code == 302 and settings.get("wol.enabled") is True and settings.get("wol.local") is False


def test_api_wakes_with_the_sync_scope(app, con, router, nas, settings):
    admin = auth.Users(con).add("admin", PASSWORD, "admin")
    web = app.test_client()

    made = iter(range(100))

    def bearer(*scopes):
        _, secret = tokens.Tokens(con).create(admin, f"t{next(made)}", list(scopes), 90)
        return {"Authorization": f"Bearer {secret}"}

    r = web.post(f"/api/v1/hosts/{nas['id']}/wake", headers=bearer("read", "sync"))
    assert r.status_code == 200 and r.get_json() == {"sent": "Sent by the router on br-lan"}
    assert web.post(f"/api/v1/hosts/{nas['id']}/wake", headers=bearer("write")).status_code == 403
    assert web.post("/api/v1/hosts/999/wake", headers=bearer("sync")).status_code == 404
    assert web.post(f"/api/v1/hosts/{nas['id']}/wake", headers=bearer("sync"), json={"mac": MAC}).status_code == 400
    router.woken, _ = None, settings.set("wol.local", False)
    r = web.post(f"/api/v1/hosts/{nas['id']}/wake", headers=bearer("sync"))
    assert r.status_code == 409 and "The router did not send it" in r.get_json()["error"]
