import json

import pytest
from conftest import make_config
from fake_api import FakeOPNsense

from ip_manager import db
from ip_manager.sync import AdapterError, Entry, Lease, Syncer, make_adapter
from ip_manager.sync.opnsense import OPNsenseAdapter

CAM = Entry("reservation", "cam", "10.0.10.11", "aa:bb:cc:00:00:02")
NAS = Entry("dns", "nas.home.arpa", "10.0.10.10")
NAS6 = Entry("dns6", "nas.home.arpa", "fd12::10")
MEDIA = Entry("cname", "media.home.arpa", "", target="nas.home.arpa")
DOOR = Entry("cname", "door.home.arpa", "", target="cam.home.arpa")
ALL = sorted([CAM, NAS, NAS6, MEDIA, DOOR])


@pytest.fixture
def opn():
    return FakeOPNsense()


def adapter(opn, dhcp):
    return OPNsenseAdapter(opn, "home.arpa", dhcp)


def apply(a, desired):
    return a.apply(a.read(), desired, [], dry_run=False)


def fields(opn, table):
    keep = {"dnsmasq": ("host", "ip", "hwaddr", "cnames"), "unbound": ("hostname", "rr", "server", "description")}
    return sorted(tuple(f.get(k, "") for k in keep[table]) for f in opn.tables[table].values())


def test_dnsmasq_one_host_entry_per_host_with_its_addresses_and_aliases(opn):
    a = adapter(opn, "dnsmasq")
    steps = apply(a, ALL)
    assert fields(opn, "dnsmasq") == [
        ("cam", "10.0.10.11", "AA:BB:CC:00:00:02", "door.home.arpa"),
        ("nas", "10.0.10.10,fd12::10", "", "media.home.arpa"),
    ]
    assert all(f["descr"] == "ipm" and f["domain"] == "home.arpa" for f in opn.tables["dnsmasq"].values())
    assert opn.reconfigured == ["dnsmasq"] and "Reconfigured dnsmasq" in steps
    assert a.read().entries == ALL
    assert "dnsmasq host=nas domain=home.arpa ip=10.0.10.10,fd12::10 cnames=media.home.arpa descr=ipm" in a.render(ALL)


def test_kea_reservations_and_unbound_overrides(opn):
    opn.subnet("10.0.20.0/24")
    lan = opn.subnet("10.0.10.0/24")
    a = adapter(opn, "kea")
    apply(a, ALL)
    [res] = opn.tables["kea"].values()
    assert (res["subnet"], res["ip_address"], res["hw_address"], res["hostname"]) == (
        lan,
        "10.0.10.11",
        "aa:bb:cc:00:00:02",
        "cam",
    )
    assert fields(opn, "unbound") == [
        ("cam", "A", "10.0.10.11", "ipm"),
        ("door", "A", "10.0.10.11", "ipm alias of cam.home.arpa"),
        ("media", "A", "10.0.10.10", "ipm alias of nas.home.arpa"),
        ("media", "AAAA", "fd12::10", "ipm alias of nas.home.arpa"),  # Unbound has no CNAME: a copy of nas
        ("nas", "A", "10.0.10.10", "ipm"),
        ("nas", "AAAA", "fd12::10", "ipm"),
    ]
    assert opn.reconfigured == ["kea", "unbound"]
    assert a.read().entries == ALL


def test_kea_moving_a_host_rewrites_its_alias_copies(opn):
    opn.subnet("10.0.10.0/24")
    a = adapter(opn, "kea")
    apply(a, [NAS, MEDIA])
    opn.calls.clear()
    moved = Entry("dns", "nas.home.arpa", "10.0.10.12")
    apply(a, [moved, MEDIA])
    assert [c[1].rsplit("/", 1)[0] for c in opn.writes()].count("/unbound/settings/del_host_override") == 2
    assert fields(opn, "unbound") == [
        ("media", "A", "10.0.10.12", "ipm alias of nas.home.arpa"),
        ("nas", "A", "10.0.10.12", "ipm"),
    ]


def test_kea_needs_a_subnet_for_the_reservation(opn):
    a = adapter(opn, "kea")
    with pytest.raises(AdapterError, match="No Kea subnet holds 10.0.10.11") as e:
        apply(a, [CAM])
    assert not e.value.changed and opn.writes() == [], "nothing was sent"


def test_dry_run_sends_nothing(opn):
    a = adapter(opn, "dnsmasq")
    steps = a.apply(a.read(), ALL, [], dry_run=True)
    assert opn.writes() == [] and opn.tables["dnsmasq"] == {}
    assert steps[0].startswith("Would delete 0 and add 2 records. OPNsense cannot stage changes")


def test_an_unreadable_delete_answer_may_have_changed_the_firewall(opn):
    a = adapter(opn, "dnsmasq")
    apply(a, [NAS])
    real = opn.request
    opn.request = lambda method, path, body=None: None if "/del_" in path else real(method, path, body)
    with pytest.raises(AdapterError, match="Unexpected answer from OPNsense to deleting") as e:
        apply(a, [Entry("dns", "nas.home.arpa", "10.0.10.12")])
    assert e.value.changed


def test_a_refused_entry_names_the_reason(opn):
    a = adapter(opn, "dnsmasq")
    opn.refuse = "Please specify a valid IP address."
    with pytest.raises(AdapterError, match="refused the host nas: .*valid IP address") as e:
        apply(a, [NAS])
    assert not e.value.changed


def test_foreign_entries_and_clashes(opn):
    opn.add("dnsmasq", host="oldcam", domain="lan", ip="10.0.10.99", hwaddr="aa:bb:cc:00:00:02", descr="")
    opn.add("dnsmasq", host="*", domain="ads.example", ip="10.0.0.0", descr="")
    opn.add("dnsmasq", host="", domain="", ip="10.0.10.60", hwaddr="aa:bb:cc:00:00:60", descr="")
    a = adapter(opn, "dnsmasq")
    assert [e for _, e in a.read().foreign] == [
        Entry("reservation", "oldcam", "10.0.10.99", "aa:bb:cc:00:00:02"),
        Entry("reservation", "", "10.0.10.60", "aa:bb:cc:00:00:60"),
    ]
    opn.add("unbound", enabled="1", hostname="nas", domain="lan", rr="A", server="10.0.10.50", description="")
    opn.add("unbound", enabled="1", hostname="mail", domain="lan", rr="MX", server="", description="")
    opn.add("kea", ip_address="10.0.10.11", hw_address="aa:bb:cc:00:00:09", hostname="other", description="")
    k = adapter(opn, "kea")
    assert [e for _, e in k.read().foreign] == [
        Entry("reservation", "other", "10.0.10.11", "aa:bb:cc:00:00:09"),
        Entry("dns", "nas.lan", "10.0.10.50"),
    ]


def test_drift_shows_as_a_change_and_only_the_missing_record_is_written(opn):
    opn.subnet("10.0.10.0/24")
    a = adapter(opn, "kea")
    apply(a, [CAM, NAS])
    cam_a = next(u for u, f in opn.tables["unbound"].items() if f["hostname"] == "cam")
    del opn.tables["unbound"][cam_a]
    assert Entry("reservation", "cam", "", "aa:bb:cc:00:00:02") in a.read().entries
    opn.calls.clear()
    apply(a, [CAM, NAS])
    assert [p for _, p in opn.writes()][:1] == ["/unbound/settings/add_host_override"]
    next(f for f in opn.tables["unbound"].values() if f["hostname"] == "nas")["enabled"] = "0"
    assert NAS not in a.read().entries
    apply(a, [CAM, NAS])
    assert all(f["enabled"] == "1" for f in opn.tables["unbound"].values())


def test_a_reservation_in_another_domain_is_rewritten(opn):
    a = adapter(opn, "dnsmasq")
    apply(a, [CAM])
    next(iter(opn.tables["dnsmasq"].values()))["domain"] = "lan"
    assert a.read().entries == [Entry("reservation", "cam", "", "aa:bb:cc:00:00:02")]
    apply(a, [CAM])
    assert [f["domain"] for f in opn.tables["dnsmasq"].values()] == ["home.arpa"]


def test_leases(opn):
    opn.leases["dnsmasq"] = [
        {"address": "10.0.10.200", "hwaddr": "aa:bb:cc:00:00:10", "hostname": "phone", "lease_type": "dynamic"},
        {"address": "10.0.10.201", "hwaddr": "aa:bb:cc:00:00:11", "hostname": "*"},
        {"address": "fd12::200", "hwaddr": "aa:bb:cc:00:00:10", "hostname": "phone"},
    ]
    opn.leases["kea"] = [{"address": "10.0.10.202", "hwaddr": "AA:BB:CC:00:00:12", "hostname": "tv"}]
    got = adapter(opn, "dnsmasq").leases()
    assert got.leases == [Lease("aa:bb:cc:00:00:10", "10.0.10.200", "phone"), Lease("aa:bb:cc:00:00:11", "10.0.10.201")]
    assert got.seen == []
    assert adapter(opn, "kea").leases().leases == [Lease("aa:bb:cc:00:00:12", "10.0.10.202", "tv")]


def test_test_counts_what_it_can_read(opn):
    opn.add("unbound", enabled="1", hostname="x", domain="lan", rr="A", server="10.0.0.1", description="")
    assert adapter(opn, "kea").test() == "OPNsense with kea: 0 reservations and 1 host override"


def test_odd_entry_ids_are_refused(opn):
    opn.tables["dnsmasq"]["../../core/firmware/poweroff"] = {"host": "x", "ip": "10.0.0.1", "descr": ""}
    with pytest.raises(AdapterError, match="Unexpected entry id"):
        adapter(opn, "dnsmasq").read()


def test_sync_end_to_end(con, settings, inv, servers, opn):
    settings.set("router.adapter", "opnsense")
    host, p = inv.save_host(
        {"hostname": "cam", "subnet_id": servers["id"], "ip": "10.0.10.11", "type": "reservation",
         "mac": "aa:bb:cc:00:00:02", "aliases": "door", "dhcp_lease": "12h"}
    )  # fmt: skip
    assert host, p
    sy = Syncer(con, settings, adapter(opn, "dnsmasq"))
    sy.run("admin", dry_run=False)
    run = dict(con.execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 1").fetchone())
    assert run["result"] == "applied", run["error"]
    assert json.loads(open(run["backup"]).read()) == {"dnsmasq": []}
    assert sy.pending() == [] and sy.preview().changes == []


def test_make_adapter_checks_the_dhcp_server(tmp_path, monkeypatch):
    monkeypatch.setenv("IPM_ROUTER_API_SECRET", "s3cret")
    config = make_config(tmp_path)
    con = db.connect(config.database)
    s = db.Settings(con, config)
    s.set("router.host", "192.0.2.1")
    s.set("router.adapter", "opnsense")
    s.set("router.api_user", "key")
    a = make_adapter(s)
    assert (a.dhcp, a.api.base) == ("dnsmasq", "https://192.0.2.1/api")
    s.set("router.opnsense_dhcp", "isc")
    with pytest.raises(AdapterError, match="Unknown OPNsense DHCP server 'isc'"):
        make_adapter(s)
    s.set("router.adapter", "mikrotik")
    s.set("router.api_url", "http://192.0.2.1:8080/")
    assert make_adapter(s).api.base == "http://192.0.2.1:8080/rest"
    con.close()


def test_the_host_page_says_dhcp_options_are_not_sent(client, settings, inv, servers):
    host, p = inv.save_host(
        {"hostname": "pxe", "subnet_id": servers["id"], "ip": "10.0.10.30", "type": "reservation",
         "mac": "aa:bb:cc:00:00:30", "dhcp_lease": "12h"}
    )  # fmt: skip
    assert host, p
    note = "kept here only: router is not given these"
    assert note not in client.get(f"/hosts/{host['id']}").get_data(as_text=True), "OpenWrt writes them"
    settings.set("router.adapter", "opnsense")
    assert note in client.get(f"/hosts/{host['id']}").get_data(as_text=True)


def test_settings_save_the_api_router(client, con, config, tmp_path):
    form = {
        "router.adapter": "opnsense",
        "router.name": "fw",
        "router.host": "192.0.2.1",
        "router.port": "22",
        "router.user": "root",
        "router.transport": "ssh",
        "router.ubus_user": "ip-manager",
        "router.api_url": "",
        "router.api_user": "AbCkey",
        "router.opnsense_dhcp": "kea",
    }
    client.post("/settings/router", form)
    s = db.Settings(con, config)
    assert (s.get("router.adapter"), s.get("router.api_user"), s.get("router.opnsense_dhcp")) == (
        "opnsense",
        "AbCkey",
        "kea",
    )
    assert s.get("router.api_verify_tls") is False, "an unticked box turns checking off"
    page = client.get("/settings").get_data(as_text=True)
    assert "https://192.0.2.1</span>" in page and "DHCP: Kea DHCP, with names in Unbound" in page
    assert str(tmp_path / "router-api-secret") in page and 'data-for-adapter="opnsense mikrotik"' in page
    for bad, why in (
        ({"router.api_user": ""}, "API user or key: enter"),
        ({"router.api_url": "fw.lan"}, "API address must start with https://"),
        ({"router.opnsense_dhcp": "isc"}, "DHCP server: choose dnsmasq or Kea"),
    ):
        r = client.post("/settings/router", {**form, **bad}, follow_redirects=True)
        assert why in r.get_data(as_text=True)
    client.post("/settings/router", {**form, "router.adapter": "openwrt", "router.api_user": ""})
    assert db.Settings(con, config).get("router.adapter") == "openwrt", "OpenWrt needs no API user"
