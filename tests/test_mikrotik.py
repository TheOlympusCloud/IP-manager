import json
from pathlib import Path

import pytest
from fake_api import ARP, DNS, LEASES, FakeRouterOS

from ip_manager.sync import AdapterError, Entry, Lease, RouterState, Syncer
from ip_manager.sync.mikrotik import MikroTikAdapter

CAM = Entry("reservation", "cam", "10.0.10.11", "aa:bb:cc:00:00:02")
NAS = Entry("dns", "nas.home.arpa", "10.0.10.10")
NAS6 = Entry("dns6", "nas.home.arpa", "fd12::10")
MEDIA = Entry("cname", "media.home.arpa", "", target="nas.home.arpa")


@pytest.fixture
def ros():
    return FakeRouterOS()


@pytest.fixture
def mt(ros):
    return MikroTikAdapter(ros, "home.arpa")


@pytest.fixture
def hosts(inv, servers, settings):
    settings.set("router.adapter", "mikrotik")
    for form in (
        {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static", "aliases": "media"},
        {
            "hostname": "cam",
            "subnet_id": servers["id"],
            "ip": "10.0.10.11",
            "type": "reservation",
            "mac": "aa:bb:cc:00:00:02",
            "dhcp_lease": "12h",
            "dhcp_options": "42,10.0.10.1",
        },
    ):
        h, p = inv.save_host(form)
        assert h, p


def last(con):
    return dict(con.execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 1").fetchone())


def apply(mt, desired):
    return mt.apply(mt.read(), desired, [], dry_run=False)


def test_entries_become_leases_and_dns_records_and_read_back(ros, mt):
    apply(mt, [CAM, NAS, NAS6, MEDIA])
    assert [(r["address"], r["mac-address"], r["comment"]) for r in ros.tables[LEASES]] == [
        ("10.0.10.11", "AA:BB:CC:00:00:02", "ipm:cam")
    ]
    dns = {(r["name"], r["type"], r.get("address") or r.get("cname")) for r in ros.tables[DNS]}
    assert dns == {
        ("cam.home.arpa", "A", "10.0.10.11"),  # RouterOS does not name a static lease in its DNS by itself
        ("nas.home.arpa", "A", "10.0.10.10"),
        ("nas.home.arpa", "AAAA", "fd12::10"),
        ("media.home.arpa", "CNAME", "nas.home.arpa"),
    }
    assert all(r["comment"] == "ipm" for r in ros.tables[DNS])
    state = mt.read()
    assert state.entries == sorted([CAM, NAS, NAS6, MEDIA]) and state.foreign == [] and not state.uncommitted
    assert json.loads(state.backup)[LEASES][0]["address"] == "10.0.10.11"
    assert "/ip/dhcp-server/lease address=10.0.10.11 mac-address=AA:BB:CC:00:00:02 comment=ipm:cam" in mt.render([CAM])


def test_a_change_rewrites_only_its_records(ros, mt):
    apply(mt, [CAM, NAS, MEDIA])
    ids = {r["name"]: r[".id"] for r in ros.tables[DNS]}
    ros.calls.clear()
    steps = apply(mt, [CAM, Entry("dns", "nas.home.arpa", "10.0.10.12"), MEDIA])
    assert steps[0] == "Deleted 1 and added 1 records" and steps[-1] == "Checked the router matches the inventory"
    assert ros.writes() == [("DELETE", f"{DNS}/{ids['nas.home.arpa']}"), ("PUT", DNS)]
    assert {r["name"]: r[".id"] for r in ros.tables[DNS]}["media.home.arpa"] == ids["media.home.arpa"]


def test_dry_run_sends_nothing(ros, mt):
    steps = mt.apply(mt.read(), [CAM, NAS], [], dry_run=True)
    assert ros.writes() == [] and ros.tables[DNS] == []
    assert steps == [
        "Would delete 0 and add 3 records. MikroTik RouterOS cannot stage changes, so nothing was sent to it"
    ]


def test_foreign_and_dynamic_records(ros, mt):
    ros.add(LEASES, address="10.0.10.50", mac_address="AA:BB:CC:00:00:09", comment="printer")
    ros.add(LEASES, address="10.0.10.200", mac_address="AA:BB:CC:00:00:10", dynamic="true", host_name="phone")
    ros.add(DNS, name="router.lan", address="10.0.10.1")
    ros.add(DNS, name="phone.lan", address="10.0.10.200", dynamic="true")  # add-dns-entries=yes makes these
    ros.add(DNS, regexp=".*\\.ads\\.example", address="10.0.0.0")
    ros.add(DNS, name="srv.lan", type="FWD", forward_to="10.0.0.53")
    state = mt.read()
    assert [e for _, e in state.foreign] == [
        Entry("reservation", "printer", "10.0.10.50", "aa:bb:cc:00:00:09"),
        Entry("dns", "router.lan", "10.0.10.1"),
    ]
    assert state.entries == []
    apply(mt, [CAM])
    assert len(ros.tables[LEASES]) == 3 and len(ros.tables[DNS]) == 5, "foreign records are left alone"


def test_a_missing_or_disabled_record_shows_as_a_change_and_is_restored(ros, mt):
    apply(mt, [CAM, NAS])
    lease_id = ros.tables[LEASES][0][".id"]
    ros.tables[DNS] = [r for r in ros.tables[DNS] if r["name"] != "cam.home.arpa"]
    assert Entry("reservation", "cam", "", "aa:bb:cc:00:00:02") in mt.read().entries
    ros.calls.clear()
    apply(mt, [CAM, NAS])
    assert ros.writes() == [("PUT", DNS)] and ros.tables[LEASES][0][".id"] == lease_id
    next(r for r in ros.tables[DNS] if r["name"] == "nas.home.arpa")["disabled"] = "true"
    assert NAS not in mt.read().entries
    apply(mt, [CAM, NAS])
    assert [r["disabled"] for r in ros.tables[DNS]] == ["false", "false"]
    ros.tables[LEASES][0]["disabled"] = "true"
    assert CAM not in mt.read().entries
    apply(mt, [CAM, NAS])
    assert [r["disabled"] for r in ros.tables[LEASES]] == ["false"]


def test_a_failed_write_says_the_router_changed_and_the_next_apply_finishes(ros, mt):
    ros.fail_on = ("PUT", LEASES)  # after nas's A record
    with pytest.raises(AdapterError, match="failed after 1 of 3 records") as e:
        apply(mt, [CAM, NAS])
    assert e.value.changed
    ros.fail_on = None
    apply(mt, [CAM, NAS])
    assert mt.read().entries == sorted([CAM, NAS])


def test_a_refused_first_call_changed_nothing_but_a_timeout_may_have(ros, mt):
    ros.fail_on = ("PUT", DNS)
    with pytest.raises(AdapterError, match="failed after 0 of 1 records: .*fake\\.$") as e:
        apply(mt, [NAS])
    assert not e.value.changed and ros.tables[DNS] == []
    ros.fail_with = AdapterError  # what RestAPI raises when the router does not answer
    with pytest.raises(AdapterError, match="Apply again to finish, or restore the backup") as e:
        apply(mt, [NAS])
    assert e.value.changed


def test_the_router_is_read_back_after_an_apply(ros, mt):
    ros.drop_writes = True
    with pytest.raises(AdapterError, match="do not match the inventory") as e:
        apply(mt, [NAS])
    assert e.value.changed


def test_a_router_refusal_is_reported(ros, mt):
    ros.add(LEASES, address="10.0.10.99", mac_address="AA:BB:CC:00:00:02", comment="old")
    with pytest.raises(AdapterError, match="already have static lease"):
        apply(mt, [CAM])


def test_odd_record_ids_are_refused(ros, mt):
    ros.add(DNS, name="x.lan", address="10.0.10.9")[".id"] = "*1/../../system/reset"
    with pytest.raises(AdapterError, match="Unexpected record id"):
        mt.read()


def test_leases_and_recently_heard_neighbours(ros, mt):
    ros.add(LEASES, address="10.0.10.200", mac_address="AA:BB:CC:00:00:10", status="bound", host_name="phone")
    ros.add(LEASES, address="10.0.10.11", mac_address="AA:BB:CC:00:00:02", status="waiting", comment="ipm:cam")
    ros.add(
        LEASES,
        address="10.0.10.0/24",
        active_address="10.0.10.201",
        mac_address="",
        active_mac_address="AA:BB:CC:00:00:11",
        status="bound",
    )
    ros.add(ARP, address="10.0.10.200", mac_address="AA:BB:CC:00:00:10", status="reachable")
    ros.add(ARP, address="10.0.10.7", mac_address="AA:BB:CC:00:00:07", status="stale")
    ros.add(ARP, address="10.0.10.8", mac_address="AA:BB:CC:00:00:08")  # before 7.14: no status
    got = mt.leases()
    assert got.leases == [
        Lease("aa:bb:cc:00:00:10", "10.0.10.200", "phone"),
        Lease("aa:bb:cc:00:00:11", "10.0.10.201", ""),
    ]
    assert got.seen == [("aa:bb:cc:00:00:10", "10.0.10.200")]


def test_test_reads_the_version_from_either_answer_shape(ros, mt):
    assert mt.test() == "RouterOS 7.16.1 (stable) on hAP ax3"
    ros.resource = [ros.resource]
    assert mt.test() == "RouterOS 7.16.1 (stable) on hAP ax3"
    ros.resource = "no"
    with pytest.raises(AdapterError):
        mt.test()


def test_sync_end_to_end_leaves_out_what_routeros_cannot_hold(con, settings, hosts, ros, mt, tmp_path):
    sy = Syncer(con, settings, mt)
    want = sy.desired()
    cam = next(e for e in want if e.kind == "reservation")
    assert (cam.leasetime, cam.options) == ("", ""), "lease time and DHCP options are not written to RouterOS"
    sy.run("admin", dry_run=True)
    assert last(con)["result"] == "dry_run" and ros.writes() == []
    sy.run("admin", dry_run=False)
    run = last(con)
    assert run["result"] == "applied", run["error"]
    assert json.loads(Path(run["backup"]).read_text()) == {LEASES: [], DNS: []}
    assert sy.pending() == [] and sy.preview().changes == []
    sy.run("admin", dry_run=False)
    assert last(con)["result"] == "no_changes"


def test_sync_stops_on_a_clash_unless_told_to_replace(con, settings, hosts, ros, mt):
    ros.add(LEASES, address="10.0.10.99", mac_address="AA:BB:CC:00:00:02", comment="old camera")
    sy = Syncer(con, settings, mt)
    sy.run("admin", dry_run=False)
    assert "old camera" in last(con)["error"] and len(ros.tables[LEASES]) == 1
    sy.run("admin", dry_run=False, adopt=True)
    assert last(con)["result"] == "applied"
    assert [r["comment"] for r in ros.tables[LEASES]] == ["ipm:cam"]


def test_state_without_records_adds_everything(mt):
    assert mt.apply(RouterState([]), [NAS], [], dry_run=True)[0].startswith("Would delete 0 and add 1 records")


def test_a_second_copy_of_a_record_is_deleted(ros, mt):
    apply(mt, [NAS])
    copy = ros.add(DNS, name="nas.home.arpa", type="A", address="10.0.10.10", comment="ipm")
    apply(mt, [NAS, CAM])
    assert [r[".id"] for r in ros.tables[DNS]].count(copy[".id"]) == 0
    assert sorted(r["name"] for r in ros.tables[DNS]) == ["cam.home.arpa", "nas.home.arpa"]


def test_a_record_deleted_by_hand_since_the_read_is_not_an_error(ros, mt):
    apply(mt, [NAS])
    state = mt.read()
    ros.tables[DNS].clear()
    mt.apply(state, [Entry("dns", "nas.home.arpa", "10.0.10.12")], [], dry_run=False)
    assert [r["address"] for r in ros.tables[DNS]] == ["10.0.10.12"]
