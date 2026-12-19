from datetime import UTC, datetime, timedelta

import pytest
from fake_router import FakeRouter

from ip_manager import devices, inbox, sources
from ip_manager.inbox import Inbox, due, run_scheduler, scan
from ip_manager.sources import Device, Kind, Report, Source, SourceError
from ip_manager.sync.openwrt import OpenWrtAdapter

PHONE = Device("16:1f:0c:cf:5f:79", "16:1f:0c:cf:5f:79", "10.0.10.231", "Phone_Kitchen", dhcp=True)
WIKI = Device("lxc/131", "bc:24:11:06:64:48", "10.0.10.3", "wiki-staging", "LXC 131 on pve2")


def pending(con):
    return Inbox(con).pending(devices.BUNDLED)


def host(con, hostname):
    return dict(con.execute("SELECT * FROM hosts WHERE hostname = ?", (hostname,)).fetchone())


def test_new_device_waits_with_a_suggestion(con, servers):
    assert Inbox(con).record("lease", Report([PHONE])) == [PHONE]
    [d] = pending(con)
    assert (d["mac"], d["ip"], d["name"]) == (PHONE.mac, "10.0.10.231", "Phone_Kitchen")
    s = d["suggestion"]
    # A lease inside the pool moves to the first free address outside it, as a reservation
    assert (s["hostname"], s["subnet_id"], s["ip"], s["type"]) == (
        "phone-kitchen",
        servers["id"],
        "10.0.10.2",
        "reservation",
    )
    assert s["ok"] and s["duplicate"] is None
    assert Inbox(con).record("lease", Report([PHONE])) == []  # already waiting


def test_known_mac_is_not_offered(con, inv, servers):
    inv.save_host(
        {"hostname": "phone", "subnet_id": servers["id"], "ip": "10.0.10.20", "type": "reservation", "mac": PHONE.mac}
    )
    Inbox(con).record("lease", Report([PHONE]))
    assert pending(con) == []


def test_device_that_left_is_dropped_but_an_ignored_one_is_remembered(con, servers):
    other = Device("aa:bb:cc:00:00:07", "aa:bb:cc:00:00:07", "10.0.10.207")
    ib = Inbox(con)
    ib.record("lease", Report([PHONE, other]))
    ib.ignore(next(d["id"] for d in pending(con) if d["mac"] == other.mac))
    ib.record("lease", Report([]))
    assert pending(con) == []
    assert [d["mac"] for d in ib.ignored()] == [other.mac]
    ib.record("lease", Report([other]))
    assert pending(con) == [] and len(ib.ignored()) == 1


def test_removed_proxmox_guest_is_flagged_not_deleted(con, servers):
    ib = Inbox(con)
    ib.record("proxmox", Report([WIKI]))
    h, problems = ib.approve(pending(con)[0]["id"], pending(con)[0]["suggestion"])
    assert h, problems
    assert (h["source"], h["source_ref"], h["type"], h["ip"]) == ("proxmox", "proxmox:lxc/131", "static", "10.0.10.3")
    ib.record("proxmox", Report([]))
    assert host(con, "wiki-staging")["missing_since"]
    ib.record("proxmox", Report([WIKI]))
    assert host(con, "wiki-staging")["missing_since"] is None
    assert pending(con) == []


def test_imported_guest_is_linked_by_mac_so_its_removal_is_noticed(con, inv, servers):
    inv.save_host({"hostname": "wiki", "subnet_id": servers["id"], "ip": "10.0.10.3", "mac": WIKI.mac}, source="import")
    ib = Inbox(con)
    ib.record("proxmox", Report([WIKI]))
    assert host(con, "wiki")["source_ref"] == "proxmox:lxc/131"
    assert host(con, "wiki")["source"] == "import"
    ib.record("proxmox", Report([]))
    assert host(con, "wiki")["missing_since"]


def test_lease_scan_does_not_flag_or_link(con, inv, servers):
    inv.save_host(
        {"hostname": "phone", "subnet_id": servers["id"], "ip": "10.0.10.20", "type": "reservation", "mac": PHONE.mac}
    )
    Inbox(con).record("lease", Report([PHONE]))
    Inbox(con).record("lease", Report([]))
    assert (host(con, "phone")["source_ref"], host(con, "phone")["missing_since"]) == ("", None)


def test_seen_sets_last_seen_by_mac_and_by_ip_for_hosts_without_one(con, inv, servers):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10"})
    inv.save_host(
        {
            "hostname": "cam",
            "subnet_id": servers["id"],
            "ip": "10.0.10.11",
            "type": "reservation",
            "mac": "aa:bb:cc:00:00:02",
        }
    )
    inv.save_host(
        {
            "hostname": "tv",
            "subnet_id": servers["id"],
            "ip": "10.0.10.12",
            "type": "reservation",
            "mac": "aa:bb:cc:00:00:03",
        }
    )
    Inbox(con).record(
        "lease", Report([], seen=[("aa:bb:cc:00:00:02", "10.0.40.5"), ("aa:bb:cc:00:00:99", "10.0.10.10")])
    )
    assert host(con, "cam")["last_seen"] and host(con, "nas")["last_seen"]
    assert host(con, "tv")["last_seen"] is None


def test_same_mac_from_two_sources_is_listed_once(con, servers):
    vm = Device("qemu/105", "a8:66:d4:59:9e:20", "", "media", "VM 105 on pve1")
    lease = Device("a8:66:d4:59:9e:20", "a8:66:d4:59:9e:20", "10.0.10.231", "media", dhcp=True)
    ib = Inbox(con)
    ib.record("lease", Report([lease]))
    ib.record("proxmox", Report([vm]))
    [d] = pending(con)
    assert (d["source"], d["ip"], d["dhcp"]) == ("proxmox", "10.0.10.231", True)  # the lease fills in the address
    ib.ignore(d["id"])
    assert pending(con) == [] and len(ib.ignored()) == 1  # both rows, listed once
    ib.restore(ib.ignored()[0]["id"])
    assert (
        len(pending(con)) == 1
        and con.execute("SELECT COUNT(*) FROM discoveries WHERE status = 'pending'").fetchone()[0] == 2
    )


def test_suggestion_keeps_a_free_address_outside_the_pool(con, servers):
    Inbox(con).record("proxmox", Report([WIKI]))
    s = pending(con)[0]["suggestion"]
    assert (s["hostname"], s["ip"], s["type"], s["ok"]) == ("wiki-staging", "10.0.10.3", "static", True)


def test_suggestion_goes_to_the_network_not_a_block_inside_it(con, inv, servers):
    inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/30"})  # 10.0.10.3 is its broadcast, ordinary for Servers
    Inbox(con).record("proxmox", Report([WIKI]))
    s = pending(con)[0]["suggestion"]
    assert (s["subnet_id"], s["ip"], s["ok"]) == (servers["id"], "10.0.10.3", True)


def test_suggestion_moves_a_lease_out_of_the_pool_of_a_block_inside_its_network(con, inv, servers):
    inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/26", "dhcp_start": "10.0.10.2", "dhcp_end": "10.0.10.9"})
    Inbox(con).record("proxmox", Report([WIKI]))  # 10.0.10.3 goes to Servers, but Low's pool has it
    d = pending(con)[0]
    s = d["suggestion"]
    assert d["in_pool"] and (s["subnet_id"], s["ip"], s["ok"]) == (servers["id"], "10.0.10.10", True)


def test_pool_label_counts_the_pools_around_the_subnet(con, inv, servers):
    inv.save_subnet({"name": "Top", "cidr": "10.0.10.192/26"})
    Inbox(con).record("lease", Report([PHONE]))  # 10.0.10.231 is in Top, inside the Servers pool
    assert pending(con)[0]["in_pool"]


def test_hostname_clash_is_a_possible_duplicate(con, inv, servers):
    nas, _ = inv.save_host(
        {
            "hostname": "nas",
            "subnet_id": servers["id"],
            "ip": "10.0.10.14",
            "type": "reservation",
            "mac": "aa:bb:cc:00:00:14",
        }
    )
    Inbox(con).record(
        "lease", Report([Device("a8:66:d4:59:9e:20", "a8:66:d4:59:9e:20", "10.0.10.231", "nas", dhcp=True)])
    )
    s = pending(con)[0]["suggestion"]
    assert s["duplicate"]["id"] == nas["id"]
    assert s["hostname"] == "nas-2" and s["ok"]  # what "Add as new" saves


def test_nameless_device_outside_every_subnet_needs_an_edit(con, servers):
    Inbox(con).record("lease", Report([Device("16:1f:0c:cf:5f:79", "16:1f:0c:cf:5f:79", "192.168.99.5", dhcp=True)]))
    s = pending(con)[0]["suggestion"]
    assert s["hostname"] == "device-5f79"
    assert not s["ok"] and [p.field for p in s["problems"] if not p.warning] == ["subnet_id", "ip"]


def test_approve_validates_and_clears_every_row_of_that_mac(con, inv, servers):
    vm = Device("qemu/105", PHONE.mac, "", "media", "VM 105 on pve1")
    ib = Inbox(con)
    ib.record("lease", Report([PHONE]))
    ib.record("proxmox", Report([vm]))
    d = pending(con)[0]
    h, problems = ib.approve(d["id"], {**d["suggestion"], "ip": "10.0.10.210"})
    assert h is None and problems[0].field == "ip"  # inside the pool
    h, problems = ib.approve(d["id"], {**d["suggestion"], "hostname": "media"})
    assert h["mac"] == PHONE.mac and h["source_ref"] == "proxmox:qemu/105"
    assert pending(con) == [] and con.execute("SELECT COUNT(*) FROM discoveries").fetchone()[0] == 0
    assert ib.approve(d["id"], d["suggestion"])[0] is None  # already handled


def test_merge_keeps_name_and_ip_and_replaces_the_mac(con, inv, servers):
    nas, _ = inv.save_host(
        {
            "hostname": "nas",
            "subnet_id": servers["id"],
            "ip": "10.0.10.14",
            "type": "reservation",
            "mac": "aa:bb:cc:00:00:14",
            "tags": "storage",
        }
    )
    ib = Inbox(con)
    ib.record("lease", Report([Device("a8:66:d4:59:9e:20", "a8:66:d4:59:9e:20", "10.0.10.231", "nas", dhcp=True)]))
    h, problems = ib.merge(pending(con)[0]["id"], nas["id"])
    assert h, problems
    assert (h["hostname"], h["ip"], h["mac"], h["tags"], h["source"]) == (
        "nas",
        "10.0.10.14",
        "a8:66:d4:59:9e:20",
        "storage",
        "manual",
    )
    assert pending(con) == []


def test_restore_brings_an_ignored_device_back(con, servers):
    ib = Inbox(con)
    ib.record("lease", Report([PHONE]))
    ib.ignore(pending(con)[0]["id"])
    ib.restore(ib.ignored()[0]["id"])
    assert len(pending(con)) == 1 and ib.ignored() == []


def ON(settings):
    return True


def never(settings, router):
    raise AssertionError("a source was built when it was not needed")


class Broken(Source):
    def scan(self):
        raise SourceError("proxmox: 401 Unauthorized")


class Fixed(Source):
    def __init__(self, devices):
        self.devices = devices

    def scan(self):
        return Report(self.devices)


def test_failed_scan_is_recorded_and_changes_nothing(con, settings, servers, monkeypatch):
    monkeypatch.setattr(
        sources, "SOURCES", {"proxmox": Kind("Proxmox", ON, lambda s, a: Fixed([WIKI]), "proxmox.interval")}
    )
    assert scan(con, settings)["proxmox"]["new"] == 1
    monkeypatch.setattr(sources, "SOURCES", {"proxmox": Kind("Proxmox", ON, lambda s, a: Broken(), "proxmox.interval")})
    result = scan(con, settings)["proxmox"]
    assert (result["ok"], result["error"]) == (False, "proxmox: 401 Unauthorized")
    assert settings.state("scan.proxmox")["error"] == "proxmox: 401 Unauthorized"
    assert len(pending(con)) == 1


def test_sources_that_are_not_set_up_are_skipped(con, settings, monkeypatch):
    monkeypatch.setattr(sources, "SOURCES", {"proxmox": Kind("Proxmox", lambda s: False, never, "proxmox.interval")})
    assert scan(con, settings) == {}
    assert settings.state("scan.proxmox") is None


def test_router_leases_feed_the_inbox_and_last_seen(con, inv, settings, servers):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10"})
    router = FakeRouter()
    router.lease_file = "1766012345 16:1f:0c:cf:5f:79 10.0.10.231 * *\n"
    router.neighbours = "10.0.10.10 dev br-lan lladdr aa:bb:cc:00:00:10 REACHABLE\n"
    settings.set("proxmox.url", "")
    result = scan(con, settings, OpenWrtAdapter(router))
    assert list(result) == ["lease"] and result["lease"]["ok"]
    assert [d["mac"] for d in pending(con)] == ["16:1f:0c:cf:5f:79"]
    assert host(con, "nas")["last_seen"]


def test_router_lease_scan_can_be_turned_off(con, settings):
    settings.set("leases.enabled", False)
    assert scan(con, settings, OpenWrtAdapter(FakeRouter())) == {}


def test_unreachable_router_is_a_failed_scan(con, settings):
    router = FakeRouter()
    router.lease_answer = "garbage"
    result = scan(con, settings, OpenWrtAdapter(router))["lease"]
    assert not result["ok"] and "Unexpected answer" in result["error"]


def test_only_one_scan_runs_at_a_time(con, settings):
    with inbox._lock, pytest.raises(SourceError):
        scan(con, settings)


def test_due_follows_each_source_interval(settings):
    at = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    settings.set("leases.interval", 5)
    settings.set("proxmox.interval", 0)  # on demand only
    assert due(settings, at) == ["lease"]  # never scanned
    settings.set_state("scan.lease", {"at": (at - timedelta(minutes=4)).isoformat()})
    assert due(settings, at) == []
    settings.set_state("scan.lease", {"at": (at - timedelta(minutes=5)).isoformat()})
    assert due(settings, at) == ["lease"]


class OneTick:
    def __init__(self):
        self.calls = 0

    def wait(self, timeout):
        self.calls += 1
        return self.calls > 1


def test_scheduler_scans_what_is_due(config, con, settings, servers, monkeypatch):
    monkeypatch.setattr(
        sources, "SOURCES", {"proxmox": Kind("Proxmox", ON, lambda s, a: Fixed([WIKI]), "proxmox.interval")}
    )
    run_scheduler(config, OneTick(), tick=0)
    assert [d["ref"] for d in pending(con)] == ["lxc/131"]
    assert settings.state("scan.proxmox")["ok"]


def test_a_crashing_source_is_a_failed_scan(config, con, settings, monkeypatch, caplog):
    def boom(s, a):
        raise RuntimeError("bug in a plugin")

    monkeypatch.setattr(sources, "SOURCES", {"proxmox": Kind("Proxmox", ON, boom, "proxmox.interval")})
    run_scheduler(config, OneTick(), tick=0)
    state = settings.state("scan.proxmox")
    assert not state["ok"] and "bug in a plugin" in state["error"]
    assert "bug in a plugin" in caplog.text  # with the traceback, for whoever fixes it
    assert due(settings, datetime.now(UTC)) == []  # retried at the next interval, not every tick


def test_due_skips_sources_that_are_off(settings, monkeypatch):
    monkeypatch.setattr(sources, "SOURCES", {"proxmox": Kind("Proxmox", lambda s: False, never, "proxmox.interval")})
    assert due(settings, datetime.now(UTC)) == []


def vm(ref, mac, name, ip):
    return Device(ref, mac, ip, name, f"VM {ref} on pve1")


def approve_first(con):
    d = pending(con)[0]
    h, problems = Inbox(con).approve(d["id"], d["suggestion"])
    assert h, problems
    return h


def test_a_reused_vmid_is_a_new_guest(con, servers):
    # Proxmox gives a new VM the lowest free ID, often the one a deleted VM had
    ib = Inbox(con)
    ib.record("proxmox", Report([vm("qemu/105", "bc:24:11:00:00:01", "old", "10.0.10.31")]))
    old = approve_first(con)
    ib.record("proxmox", Report([vm("qemu/105", "bc:24:11:00:00:99", "new", "10.0.10.32")]))
    assert host(con, "old")["missing_since"]
    assert [d["name"] for d in pending(con)] == ["new"]
    approve_first(con)  # now two hosts carry proxmox:qemu/105
    ib.record("proxmox", Report([vm("qemu/105", "bc:24:11:00:00:99", "new", "10.0.10.32")]))
    assert host(con, "old")["missing_since"] and host(con, "new")["missing_since"] is None
    assert host(con, "old")["id"] == old["id"]


def test_a_guest_under_a_new_vmid_with_its_mac_stays_linked(con, servers):
    # Restored from a backup or migrated to another ID: same MAC, new VMID
    ib = Inbox(con)
    ib.record("proxmox", Report([vm("qemu/105", "bc:24:11:00:00:01", "app", "10.0.10.33")]))
    approve_first(con)
    ib.record("proxmox", Report([vm("qemu/230", "bc:24:11:00:00:01", "app", "10.0.10.33")]))
    h = host(con, "app")
    assert (h["source_ref"], h["missing_since"]) == ("proxmox:qemu/230", None)
    assert pending(con) == []


def test_a_guest_whose_node_is_down_keeps_its_link(con, servers):
    ib = Inbox(con)
    ib.record("proxmox", Report([vm("qemu/105", "bc:24:11:00:00:01", "app", "10.0.10.33")]))
    approve_first(con)
    ib.record("proxmox", Report([Device("qemu/105", name="app", label="VM 105 on pve3")]))
    assert host(con, "app")["missing_since"] is None and pending(con) == []


def test_pending_devices_get_a_vendor_and_a_type_tag(con, servers):
    esp = Device("24:0a:c4:00:00:05", "24:0a:c4:00:00:05", "10.0.10.30", "", dhcp=True)
    Inbox(con).record("lease", Report([PHONE, esp]))
    Inbox(con).record("proxmox", Report([WIKI]))
    rows = {d["mac"]: d for d in pending(con)}
    assert (rows[esp.mac]["vendor"], rows[esp.mac]["kind"], rows[esp.mac]["suggestion"]["tags"]) == (
        "Espressif Inc.",
        "iot",
        "iot",
    )
    assert (rows[PHONE.mac]["vendor"], rows[PHONE.mac]["kind"]) == ("", "phone")  # a private MAC has no vendor
    assert rows[WIKI.mac]["kind"] == "lxc" and rows[WIKI.mac]["vendor"].startswith("Proxmox")


def test_the_suggested_hostname_avoids_aliases(con, inv, servers):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "aliases": "phone-kitchen"})
    Inbox(con).record("lease", Report([PHONE]))
    [d] = pending(con)
    assert d["suggestion"]["hostname"] == "phone-kitchen-2" and d["suggestion"]["ok"]


def test_approve_keeps_the_tags(con, servers):
    Inbox(con).record("lease", Report([PHONE]))
    [d] = pending(con)
    host, _ = Inbox(con).approve(d["id"], {**d["suggestion"], "tags": "phone, kitchen"})
    assert host["tags"] == "phone,kitchen"
