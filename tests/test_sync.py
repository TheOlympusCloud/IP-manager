import json
from pathlib import Path

import pytest
from fake_router import FakeRouter

from ip_manager.sync import Entry, Syncer, conflicts, desired_entries, diff
from ip_manager.sync import openwrt as ow


@pytest.fixture
def hosts(inv, servers):
    for form in (
        {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"},
        {
            "hostname": "cam",
            "subnet_id": servers["id"],
            "ip": "10.0.10.11",
            "type": "reservation",
            "mac": "aa:bb:cc:00:00:02",
        },
    ):
        h, p = inv.save_host(form)
        assert h, p


def syncer(con, settings, router):
    return Syncer(con, settings, ow.OpenWrtAdapter(router))


def last(con):
    return dict(con.execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 1").fetchone())


def test_desired_entries_and_diff():
    hosts = [
        {"hostname": "nas", "ip": "10.0.10.10", "type": "static", "mac": None},
        {"hostname": "cam", "ip": "10.0.10.11", "type": "reservation", "mac": "aa:bb:cc:00:00:02"},
    ]
    want = desired_entries(hosts, "home.arpa")
    assert want == [
        Entry("dns", "nas.home.arpa", "10.0.10.10"),
        Entry("reservation", "cam", "10.0.10.11", "aa:bb:cc:00:00:02"),
    ]
    old = [Entry("dns", "nas.home.arpa", "10.0.10.9"), Entry("dns", "gone.home.arpa", "10.0.10.30")]
    assert [(c.op, c.entry.name) for c in diff(old, want)] == [
        ("add", "cam"),
        ("remove", "gone.home.arpa"),
        ("change", "nas.home.arpa"),
    ]


def test_conflicts_by_name_ip_or_mac_but_not_dns_alias():
    want = [
        Entry("reservation", "cam", "10.0.10.11", "aa:bb:cc:00:00:02"),
        Entry("dns", "nas.home.arpa", "10.0.10.10"),
    ]
    foreign = [
        ("cfg1", Entry("reservation", "camera", "10.0.10.99", "aa:bb:cc:00:00:02")),  # same MAC
        ("cfg2", Entry("reservation", "old", "10.0.10.10", "aa:bb:cc:00:00:09")),  # hands out nas's IP
        ("cfg3", Entry("dns", "files.home.arpa", "10.0.10.10")),  # alias: fine
        ("cfg4", Entry("dns", "nas.lan", "10.0.10.50")),  # same hostname
    ]
    assert [rid for rid, _, _ in conflicts(foreign, want)] == ["cfg1", "cfg2", "cfg4"]


def test_apply_then_nothing_to_do(con, settings, hosts, tmp_path):
    router = FakeRouter()
    sy = syncer(con, settings, router)
    assert len(sy.pending()) == 2
    sy.run("admin", dry_run=False)
    run = last(con)
    assert run["result"] == "applied" and run["changes"] == 2 and router.reloads == 1
    assert Path(run["backup"]).parent == tmp_path / "backups" and Path(run["backup"]).stat().st_mode & 0o777 == 0o600
    assert sy.pending() == []
    sy.run("admin", dry_run=False)
    assert last(con)["result"] == "no_changes"
    assert router.reloads == 1, "dnsmasq must not reload when nothing changed"


def test_dry_run_changes_nothing(con, settings, hosts):
    router = FakeRouter()
    syncer(con, settings, router).run("admin", dry_run=True)
    run = last(con)
    assert run["result"] == "dry_run" and run["entries"] is None
    assert router.sections == {} and router.reloads == 0
    assert not (Path(settings.get("data_dir")) / "backups").exists()


def test_conflicts_block_unless_replaced(con, settings, hosts):
    router = FakeRouter({"cfg9": {".type": "host", "name": "nas", "mac": "aa:aa:aa:aa:aa:aa", "ip": "10.0.10.77"}})
    sy = syncer(con, settings, router)
    sy.run("admin", dry_run=False)
    run = last(con)
    assert run["result"] == "failed" and "clash" in run["error"] and "nothing was changed" in run["error"]
    assert "cfg9" in router.sections
    sy.run("admin", dry_run=False, adopt=True)
    assert last(con)["result"] == "applied" and "cfg9" not in router.sections


def test_failure_is_recorded_and_shown_as_unchanged(con, settings, hosts):
    router = FakeRouter()
    router.fail_on = ow.READ_CMD
    syncer(con, settings, router).run("admin", dry_run=False)
    run = last(con)
    assert run["result"] == "failed" and run["error"].endswith("nothing was changed on the router")
    assert json.loads(run["steps"]) == []


def test_stale_page_is_refused(con, settings, hosts):
    syncer(con, settings, FakeRouter()).run("admin", dry_run=False, expect="0000")
    assert "changed since you opened" in last(con)["error"]


def test_needs_domain_and_router(con, settings, hosts):
    settings.set("domain", "")
    syncer(con, settings, FakeRouter()).run("admin", dry_run=False)
    assert "home domain" in last(con)["error"]


def test_clash_that_appears_after_the_preview_is_not_removed(con, settings, hosts):
    router = FakeRouter()
    sy = syncer(con, settings, router)
    seen = sy.preview().fingerprint
    router.sections["cfg9"] = {".type": "host", "name": "cam", "mac": "aa:bb:cc:00:00:09", "ip": "10.0.10.77"}
    sy.run("admin", dry_run=False, adopt=True, expect=seen)
    assert "router changed" in last(con)["error"] and "cfg9" in router.sections
    sy.run("admin", dry_run=False, adopt=True, expect=sy.preview().fingerprint)
    assert last(con)["result"] == "applied" and "cfg9" not in router.sections
