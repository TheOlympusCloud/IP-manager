import pytest
from conftest import PASSWORD, Client, make_config
from fake_router import WIFI

from ip_manager import auth, db, wifi
from ip_manager.inbox import scan
from ip_manager.sync import Station, Unsupported
from ip_manager.sync import openwrt as ow
from ip_manager.web import create_app

LAPTOP = Station("aa:bb:cc:00:00:10", "phy0-ap0", "phy0", "Home", "2.4 GHz", 6, -48, 72200, 144400, 3725, 1200)


@pytest.fixture
def wifi_router(router):
    router.wifi = WIFI
    router.lease_file = "1766012345 16:1f:0c:cf:5f:79 10.0.10.231 phone *\n"
    return router


@pytest.fixture
def nas(inv, servers):
    host, problems = inv.save_host(
        {
            "hostname": "nas",
            "subnet_id": servers["id"],
            "ip": "10.0.10.10",
            "type": "static",
            "mac": "aa:bb:cc:00:00:10",
        }
    )
    assert host, problems
    return host


def test_parse_stations_reads_access_points_only():
    stations = ow.parse_stations(WIFI)
    assert stations[0] == LAPTOP  # download is what the access point sent: its tx rate
    assert [(s.mac, s.band, s.channel, s.signal) for s in stations[1:]] == [("16:1f:0c:cf:5f:79", "5 GHz", 36, -75)]
    assert ow.parse_stations({"wlan0": ({}, {"results": [{"mac": "not-a-mac"}, {"mac": "02:00:00:00:00:09"}]})}) == [
        Station("02:00:00:00:00:09", "wlan0")
    ]
    assert [ow.band(f) for f in (2412, 5745, 5955, 60480, None)] == ["2.4 GHz", "5 GHz", "6 GHz", "", ""]


def test_parse_stations_rejects_an_unexpected_answer():
    with pytest.raises(ow.AdapterError, match="Wi-Fi clients"):
        ow.parse_stations({"wlan0": ({}, {"results": "nope"})})


def test_over_ssh_one_call_reads_every_interface(router):
    router.wifi = WIFI
    assert ow.OpenWrtAdapter(router).wifi()[0] == LAPTOP
    assert router.commands == [ow.WIFI_CMD]
    router.wifi = None
    with pytest.raises(Unsupported, match="rpcd-mod-iwinfo"):
        ow.OpenWrtAdapter(router).wifi()


def test_the_lease_scan_keeps_the_clients_and_they_count_as_seen(con, settings, wifi_router, nas):
    settings.set("wifi.enabled", True)
    result = scan(con, settings, ow.OpenWrtAdapter(wifi_router))["lease"]
    assert result["ok"]
    snap = wifi.snapshot(settings)
    assert snap["ok"] and snap["at"] and set(snap["clients"]) == {"aa:bb:cc:00:00:10", "16:1f:0c:cf:5f:79"}
    assert snap["clients"]["aa:bb:cc:00:00:10"]["ssid"] == "Home"
    assert con.execute("SELECT last_seen FROM hosts WHERE hostname = 'nas'").fetchone()[0]
    assert con.execute("SELECT last_seen FROM discoveries WHERE mac = '16:1f:0c:cf:5f:79'").fetchone()[0]


def test_a_failed_wifi_read_keeps_the_last_clients_and_the_scan(con, settings, wifi_router):
    settings.set("wifi.enabled", True)
    scan(con, settings, ow.OpenWrtAdapter(wifi_router))
    wifi_router.wifi = None
    result = scan(con, settings, ow.OpenWrtAdapter(wifi_router))["lease"]
    assert result["ok"] and result["found"] == 1
    snap = wifi.snapshot(settings)
    assert not snap["ok"] and "rpcd-mod-iwinfo" in snap["error"] and snap["failed_at"]
    assert len(snap["clients"]) == 2
    wifi_router.wifi = {}
    scan(con, settings, ow.OpenWrtAdapter(wifi_router))
    assert wifi.snapshot(settings) | {"at": None} == {
        "clients": {},
        "at": None,
        "ok": True,
        "error": "",
        "failed_at": None,
    }


def test_wifi_is_not_read_while_it_is_off(con, settings, wifi_router):
    scan(con, settings, ow.OpenWrtAdapter(wifi_router))
    assert ow.WIFI_CMD not in wifi_router.commands and settings.state("wifi") is None
    assert wifi.snapshot(settings) is None


def test_helpers():
    assert [wifi.level(x) for x in (-40, -60, -61, -70, -71, None)] == ["good", "good", "fair", "fair", "weak", ""]
    assert [wifi.duration(x) for x in (0, 40, 125, 3600, 11520, 200000, None)] == [
        "0 s",
        "40 s",
        "2 min 5 s",
        "1 h 0 min",
        "3 h 12 min",
        "2 d 7 h",
        "",
    ]
    clients = [
        {"ifname": "phy1-ap0", "radio": "phy1", "ssid": "Home", "band": "5 GHz", "channel": 36, "signal": -75},
        {"ifname": "phy0-ap0", "radio": "phy0", "ssid": "Home", "band": "2.4 GHz", "channel": 6, "signal": -48},
        {"ifname": "phy1-ap0", "radio": "phy1", "ssid": "Home", "band": "5 GHz", "channel": 36, "signal": -50},
    ]
    assert [(g["ifname"], g["count"], g["weak"]) for g in wifi.groups(clients)] == [
        ("phy0-ap0", 1, 0),
        ("phy1-ap0", 2, 1),
    ]


def test_pages_show_wifi_only_while_it_is_on(client, settings, wifi_router, nas):
    assert "Signal</th>" not in client.get("/hosts").get_data(as_text=True)
    assert "The Wi-Fi view is off" in client.get("/wifi").get_data(as_text=True)
    settings.set("wifi.enabled", True)
    assert "Not read yet" in client.get("/wifi").get_data(as_text=True)
    client.post("/inbox/scan", {"source": "lease", "back": "wifi"})

    hosts = client.get("/hosts").get_data(as_text=True)
    assert "Signal</th>" in hosts and "-48 dBm" in hosts and 'href="/wifi"' in hosts

    page = client.get(f"/hosts/{nas['id']}").get_data(as_text=True)
    assert 'id="wifi"' in page and "-48 <small>dBm, good" in page and "144.4 <small>Mbit/s" in page
    assert "1 h 2 min" in page and "phy0-ap0" in page

    w = client.get("/wifi").get_data(as_text=True)
    assert "2 devices on 2 access points" in w and "nas</a>" in w and "In the inbox" in w
    assert "866.7 Mbit/s" in w and "-75 dBm" in w and "Upstream" not in w

    assert "Open Wi-Fi" in client.get("/").get_data(as_text=True)


def test_a_host_off_wifi_says_so(client, settings, inv, servers, wifi_router):
    settings.set("wifi.enabled", True)
    host, _ = inv.save_host(
        {"hostname": "tv", "subnet_id": servers["id"], "ip": "10.0.10.20", "type": "static", "mac": "aa:bb:cc:00:00:20"}
    )
    client.post("/inbox/scan", {"source": "lease"})
    assert "Not on the router's Wi-Fi at the last read" in client.get(f"/hosts/{host['id']}").get_data(as_text=True)


def test_settings_save_the_transport_and_wifi(client, con, config):
    form = {
        "router.adapter": "openwrt",
        "router.name": "main",
        "router.host": "192.0.2.1",
        "router.port": "22",
        "router.user": "root",
        "router.transport": "ubus",
        "router.ubus_url": "",
        "router.ubus_user": "ip-manager",
        "router.ubus_verify_tls": "1",
    }
    client.post("/settings/router", form)
    s = db.Settings(con, config)
    assert (s.get("router.transport"), s.get("router.ubus_user"), s.get("router.ubus_verify_tls")) == (
        "ubus",
        "ip-manager",
        True,
    )
    page = client.get("/settings").get_data(as_text=True)
    assert "https://192.0.2.1/ubus" in page and "Login <span" in page
    for bad, why in (
        ({"router.transport": "telnet"}, "Connect over SSH or ubus"),
        ({"router.ubus_url": "router/ubus"}, "must start with https://"),
        ({"router.ubus_user": ""}, "ubus login: enter"),
    ):
        r = client.post("/settings/router", {**form, **bad}, follow_redirects=True)
        assert why in r.get_data(as_text=True)
    client.post(
        "/settings/sources",
        {"leases.enabled": "1", "leases.interval": "5", "proxmox.interval": "15", "wifi.enabled": "1"},
    )
    assert s.get("wifi.enabled") is True


def test_wifi_cannot_be_turned_on_without_router_leases(client, con, config):
    form = {"leases.interval": "5", "proxmox.interval": "15", "wifi.enabled": "1"}
    r = client.post("/settings/sources", form, follow_redirects=True)
    assert "Read Wi-Fi clients needs router leases on" in r.get_data(as_text=True)
    assert db.Settings(con, config).get("wifi.enabled") is False


def test_a_config_file_locking_wifi_on_and_leases_off_does_not_block_saving(tmp_path):
    config = make_config(tmp_path, **{"wifi.enabled": True, "leases.enabled": False})
    app = create_app(config, background=False)
    con = db.connect(config.database)
    auth.Users(con).add("admin", PASSWORD, "admin")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "admin", "password": PASSWORD})
    c.get("/settings")
    c.post("/settings/sources", {"leases.interval": "7", "proxmox.interval": "15"})
    assert db.Settings(con, config).get("leases.interval") == 7
