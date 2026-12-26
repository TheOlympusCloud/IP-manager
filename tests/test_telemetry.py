import sqlite3
from pathlib import Path

import pytest
from fake_router import FakeRouter

from ip_manager import telemetry as tm
from ip_manager.sync import Counter, Traffic
from ip_manager.sync.openwrt import WAN_NAME, OpenWrtAdapter

NAS, CAM = "aa:bb:cc:00:00:10", "16:1f:0c:cf:5f:79"
T0 = 1_765_998_000  # a whole hour, in UTC
NLBW = (Path(__file__).parent / "fixtures" / "openwrt" / "nlbw.json").read_text()


def reading(*counters, wan=(0, 0), boot="b1"):
    return Traffic([Counter(*c) for c in counters], wan, boot)


def test_first_reading_only_sets_the_baseline():
    moved, state = tm.advance(None, reading((NAS, "10.0.10.10", 500, 50)), T0, 60)
    assert moved == {}
    assert state["at"] == T0 and state["boot"] == "b1"


def test_deltas_per_device_fold_ipv6_into_the_mac_and_key_unknown_macs_by_ip():
    _, state = tm.advance(
        None,
        reading((NAS, "10.0.10.10", 500, 50), (NAS, "fd00::10", 10, 5), ("", "10.0.20.77", 0, 0), wan=(1000, 100)),
        T0,
        60,
    )
    moved, _ = tm.advance(
        state,
        reading(
            (NAS, "10.0.10.10", 800, 70),
            (NAS, "fd00::10", 30, 5),
            ("", "10.0.20.77", 40, 4),
            (CAM, "10.0.40.203", 0, 0),
            wan=(5000, 300),
        ),
        T0 + 60,
        60,
    )
    assert moved == {
        NAS: ("10.0.10.10", 320, 20),
        "10.0.20.77": ("10.0.20.77", 40, 4),
        tm.WAN: ("", 4000, 200),
    }  # the camera moved nothing, so it has no row


def test_a_counter_that_went_down_is_not_counted_until_the_next_reading():
    # nlbwmon starts a new accounting period, or restores an older snapshot after a restart: the new value
    # is not "traffic since the last reading", so this interval is skipped for that row only.
    _, s1 = tm.advance(None, reading((NAS, "10.0.10.10", 9000, 900), (CAM, "10.0.40.203", 10, 10)), T0, 60)
    moved, s2 = tm.advance(s1, reading((NAS, "10.0.10.10", 100, 950), (CAM, "10.0.40.203", 15, 10)), T0 + 60, 60)
    assert moved == {CAM: ("10.0.40.203", 5, 0)}
    moved, _ = tm.advance(s2, reading((NAS, "10.0.10.10", 400, 960), (CAM, "10.0.40.203", 15, 10)), T0 + 120, 60)
    assert moved == {NAS: ("10.0.10.10", 300, 10)}


def test_a_wan_counter_reset_is_skipped_too():
    _, s1 = tm.advance(None, reading(wan=(9000, 900)), T0, 60)
    moved, s2 = tm.advance(s1, reading(wan=(50, 5)), T0 + 60, 60)  # the PPPoE link came up again
    assert moved == {}
    assert tm.advance(s2, reading(wan=(80, 9)), T0 + 120, 60)[0] == {tm.WAN: ("", 30, 4)}


def test_a_router_reboot_only_sets_a_new_baseline():
    _, s1 = tm.advance(None, reading((NAS, "10.0.10.10", 100, 10)), T0, 60)
    moved, s2 = tm.advance(s1, reading((NAS, "10.0.10.10", 5000, 500), boot="b2"), T0 + 60, 60)
    assert moved == {} and s2["boot"] == "b2"


def test_a_long_pause_is_not_counted_as_one_burst():
    _, s1 = tm.advance(None, reading((NAS, "10.0.10.10", 100, 10)), T0, 60)
    assert tm.advance(s1, reading((NAS, "10.0.10.10", 9000, 900)), T0 + 3601, 60)[0] == {}
    # a long poll interval stretches the limit
    assert tm.advance(s1, reading((NAS, "10.0.10.10", 9000, 900)), T0 + 3601, 1800)[0] != {}
    assert tm.advance(s1, reading((NAS, "10.0.10.10", 9000, 900)), T0 - 5, 60)[0] == {}  # the clock went back


def test_a_row_seen_for_the_first_time_counts_in_full():
    _, s1 = tm.advance(None, reading((NAS, "10.0.10.10", 100, 10)), T0, 60)
    moved, _ = tm.advance(s1, reading((NAS, "10.0.10.10", 100, 10), (CAM, "10.0.40.203", 7, 3)), T0 + 60, 60)
    assert moved == {CAM: ("10.0.40.203", 7, 3)}


def rows(con, step):
    return [
        tuple(r)
        for r in con.execute("SELECT at, dev, ip, rx, tx FROM traffic WHERE step = ? ORDER BY at, dev", (step,))
    ]


def test_store_spreads_bytes_over_the_minutes_and_adds_them_to_each_resolution(con):
    tm.store(con, {NAS: ("10.0.10.10", 120, 9)}, T0 + 30, T0 + 120)
    assert rows(con, 60) == [(T0, NAS, "10.0.10.10", 40, 3), (T0 + 60, NAS, "10.0.10.10", 80, 6)]
    tm.store(con, {NAS: ("10.0.10.10", 10, 1)}, T0 + 120, T0 + 180)
    assert rows(con, 3600) == [(T0, NAS, "10.0.10.10", 130, 10)]
    assert rows(con, 86400) == [(T0 - T0 % 86400, NAS, "10.0.10.10", 130, 10)]
    assert sum(r[3] for r in rows(con, 60)) == 130  # no byte lost or invented by the split


def test_prune_keeps_each_resolution_for_its_own_number_of_days(con, settings):
    settings.set("telemetry.minute_days", 1)
    settings.set("telemetry.hourly_days", 3)
    old, older = T0 - 2 * 86400, T0 - 4 * 86400
    for at in (older, old, T0):
        tm.store(con, {NAS: ("10.0.10.10", 60, 6)}, at, at + 60)
    tm.prune(con, settings, T0)
    assert [r[0] for r in rows(con, 60)] == [T0]
    assert [r[0] for r in rows(con, 3600)] == [old, T0]
    assert len(rows(con, 86400)) == 3


def nlbw_router(**kw):
    router = FakeRouter()
    router.nlbw, router.wan_bytes = NLBW, (1000, 100)
    router.__dict__.update(kw)
    return router


def test_poll_stores_what_moved_between_two_readings(con, settings):
    router = nlbw_router()
    adapter = OpenWrtAdapter(router)
    assert tm.poll(con, settings, adapter, at=T0)["ok"]
    assert rows(con, 60) == []
    router.nlbw = NLBW.replace("5000000", "5000600")
    router.wan_bytes = (1600, 100)
    status = tm.poll(con, settings, adapter, at=T0 + 60)
    assert status["ok"] and status["devices"] == 4
    assert {(r[1], r[3]) for r in rows(con, 60)} == {(NAS, 600), (tm.WAN, 600)}
    assert settings.state("telemetry.status")["ok"]


def test_poll_records_an_unsupported_router(con, settings):
    status = tm.poll(con, settings, OpenWrtAdapter(nlbw_router(nlbw=None)), at=T0)
    assert not status["ok"] and status["unsupported"] and "luci-app-nlbwmon" in status["error"]
    assert settings.state("telemetry.status") == status


def test_poll_records_a_router_error_and_keeps_the_baseline(con, settings):
    router = nlbw_router()
    adapter = OpenWrtAdapter(router)
    tm.poll(con, settings, adapter, at=T0)
    router.fail_on = router.commands[-1]
    status = tm.poll(con, settings, adapter, at=T0 + 60)
    assert not status["ok"] and not status["unsupported"] and "fake failure" in status["error"]
    router.fail_on = None
    router.nlbw = NLBW.replace("5000000", "5000600")
    tm.poll(con, settings, adapter, at=T0 + 120)
    assert sum(r[3] for r in rows(con, 60) if r[1] == NAS) == 600


def test_delete_drops_the_data_and_the_baseline(con, settings):
    router = nlbw_router()
    tm.poll(con, settings, OpenWrtAdapter(router), at=T0)
    tm.store(con, {NAS: ("10.0.10.10", 60, 6)}, T0, T0 + 60)
    tm.delete_all(con, settings)
    assert rows(con, 60) == [] and settings.state("telemetry.baseline") is None
    assert settings.state("telemetry.latest") is None


@pytest.mark.parametrize("value", ["wan", "wan_6", "pppoe-wan"])
def test_wan_interface_names_are_accepted(value):
    assert WAN_NAME.fullmatch(value)


NOW = T0 + 86400 + 1830  # 30 s into a 15-minute bucket, a day after T0


@pytest.fixture
def lab(con, inv, servers):
    """nas (with MAC), pve (static, no MAC) and an unknown phone that waits in the inbox."""
    nas, _ = inv.save_host(
        {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "reservation", "mac": NAS}
    )
    pve, _ = inv.save_host({"hostname": "pve", "subnet_id": servers["id"], "ip": "10.0.10.5", "type": "static"})
    with con:
        con.execute(
            "INSERT INTO discoveries (source, ref, mac, ip, first_seen, last_seen)"
            " VALUES ('lease', ?, ?, '10.0.10.230', 'x', 'x')",
            (CAM, CAM),
        )
    return {"nas": nas, "pve": pve, "hosts": inv.hosts(), "subnets": inv.subnets()}


def test_summary_matches_devices_to_hosts_by_mac_then_address(con, lab):
    at = NOW - 3600
    tm.store(con, {NAS: ("10.0.10.10", 1000, 100), "aa:bb:cc:00:00:99": ("10.0.10.5", 50, 5)}, at, at + 60)
    tm.store(con, {CAM: ("10.0.10.230", 400, 4000), tm.WAN: ("", 9000, 900)}, at, at + 60)
    tm.store(con, {NAS: ("10.0.10.10", 7, 7)}, NOW - 2 * 86400, NOW - 2 * 86400 + 60)  # outside the range
    s = tm.summary(con, lab["hosts"], lab["subnets"], "24h", NOW)
    assert s["hosts"] == {lab["nas"]["id"]: (1000, 100), lab["pve"]["id"]: (50, 5)}
    assert s["wan"] == (9000, 900)
    assert [(e["host"]["hostname"] if e["host"] else e["dev"]) for e in s["top"]] == [CAM, "nas", "pve"]
    phone = s["top"][0]
    assert phone["discovery"] and phone["ip"] == "10.0.10.230"  # linked to its row in the inbox
    assert [(x["subnet"]["name"], x["rx"], x["tx"]) for x in s["subnets"]] == [("Servers", 1450, 4105)]


def test_subnet_totals_count_a_host_in_its_own_subnet_and_an_unknown_device_in_its_network(con, inv, lab):
    low, _ = inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/26"})  # a block of Servers, around nas and pve
    pc, _ = inv.save_host({"hostname": "pc", "subnet_id": low["id"], "ip": "10.0.10.20", "type": "static"})
    at = NOW - 3600
    tm.store(con, {NAS: ("10.0.10.10", 1000, 0), "aa:bb:cc:00:00:20": ("10.0.10.20", 200, 0)}, at, at + 60)
    tm.store(con, {"aa:bb:cc:00:00:30": ("10.0.10.30", 30, 0)}, at, at + 60)  # unknown, in Low's range
    s = tm.summary(con, inv.hosts(), inv.subnets(), "24h", NOW)
    assert [(x["subnet"]["name"], x["rx"]) for x in s["subnets"]] == [("Servers", 1030), ("Low", 200)]
    assert sum(x["rx"] for x in s["subnets"]) == sum(e["rx"] for e in s["top"])  # nothing counted twice


def test_day_and_longer_totals_read_the_hourly_rows(con, lab):
    # per-minute rows would make every hosts page scan 1,440 rows per device
    start_hour = NOW - NOW % 3600 - 86400  # the hour that holds the start of the window counts
    with con:
        con.execute("INSERT INTO traffic VALUES (3600, ?, ?, '10.0.10.10', 500, 50)", (start_hour, NAS))
        con.execute("INSERT INTO traffic VALUES (3600, ?, ?, '10.0.10.10', 9, 9)", (start_hour - 3600, NAS))
    s = tm.summary(con, lab["hosts"], lab["subnets"], "24h", NOW)
    assert s["hosts"] == {lab["nas"]["id"]: (500, 50)}


def test_summary_without_data_is_empty(con, lab):
    s = tm.summary(con, lab["hosts"], lab["subnets"], "24h", NOW)
    assert s == {"hosts": {}, "top": [], "subnets": [], "wan": None}


def test_series_adds_up_buckets_and_gives_rates(con, lab):
    tm.store(con, {NAS: ("10.0.10.10", 9000, 900)}, NOW - 1830, NOW - 1770)
    tm.store(con, {"aa:bb:cc:00:00:99": ("10.0.10.99", 5, 5)}, NOW - 1830, NOW - 1770)  # someone else
    tm.store(con, {NAS: ("10.0.10.10", 600, 60)}, NOW - 30, NOW)  # the current, unfinished bucket
    c = tm.series(con, "24h", NOW, host=lab["nas"], hosts=lab["hosts"])
    assert c.bucket == 900 and len(c.points) == 96 and c.points[-1][0] == NOW - 30
    assert (c.rx, c.tx) == (9600, 960)
    assert c.points[-3] == (NOW - 1830, 9000, 900)
    assert c.rates()[-3] == (NOW - 1830, 9000 * 8 / 900, 900 * 8 / 900)
    assert c.rates()[-1] == (NOW - 30, 600 * 8 / 30, 60 * 8 / 30)  # over the part of the bucket that has passed
    assert c.peak() == (600 * 8 / 30, NOW - 30)


def test_series_for_long_ranges_reads_hourly_rows(con, lab):
    tm.store(con, {tm.WAN: ("", 3600, 36)}, NOW - 5 * 86400, NOW - 5 * 86400 + 60)
    c = tm.series(con, "7d", NOW)
    assert c.bucket == 3600 and len(c.points) == 7 * 24 and (c.rx, c.tx) == (3600, 36)


def test_series_of_a_host_without_mac_skips_devices_that_belong_to_another_host(con, lab):
    # nas's MAC once had pve's address: that traffic is still nas's
    tm.store(con, {NAS: ("10.0.10.5", 70, 7), "aa:bb:cc:00:00:99": ("10.0.10.5", 30, 3)}, NOW - 600, NOW - 540)
    c = tm.series(con, "1h", NOW, host=lab["pve"], hosts=lab["hosts"])
    assert (c.rx, c.tx) == (30, 3) and c.bucket == 60


def test_a_reading_is_due_when_turned_on_and_the_interval_has_passed(con, settings):
    assert not tm.due(settings, T0)  # off by default: the router needs nlbwmon first
    settings.set("telemetry.enabled", True)
    assert tm.due(settings, T0)
    tm.poll(con, settings, OpenWrtAdapter(nlbw_router()), at=T0)
    assert not tm.due(settings, T0 + 59) and tm.due(settings, T0 + 60)
    settings.set("telemetry.interval", 1)
    assert not tm.due(settings, T0 + tm.MIN_INTERVAL - 1)
    settings.set("router.host", "")
    assert not tm.due(settings, T0 + 3600)


def test_a_year_reads_the_daily_rows(con, lab):
    tm.store(con, {NAS: ("10.0.10.10", 8000, 800)}, NOW - 200 * 86400, NOW - 200 * 86400 + 60)
    with con:
        con.execute("DELETE FROM traffic WHERE step != 86400")  # long gone at the default retention
    c = tm.series(con, "1y", NOW, host=lab["nas"], hosts=lab["hosts"])
    assert c.bucket == 86400 and len(c.points) == 365 and (c.rx, c.tx) == (8000, 800)
    assert tm.summary(con, lab["hosts"], lab["subnets"], "1y", NOW)["hosts"] == {lab["nas"]["id"]: (8000, 800)}
    assert tm.summary(con, lab["hosts"], lab["subnets"], "30d", NOW)["hosts"] == {}


class Broken:
    def traffic(self):
        raise RuntimeError("boom")


def test_an_unexpected_error_is_recorded_so_the_next_try_waits_an_interval(con, settings):
    settings.set("telemetry.enabled", True)
    status = tm.poll(con, settings, Broken(), at=T0)
    assert not status["ok"] and not status["unsupported"] and status["error"] == "Unexpected error: boom"
    assert settings.state("telemetry.status") == status
    assert not tm.due(settings, T0 + 5)


def test_a_failed_write_keeps_no_rows_and_the_old_baseline(con, settings, monkeypatch):
    router = nlbw_router()
    adapter = OpenWrtAdapter(router)
    tm.poll(con, settings, adapter, at=T0)
    router.nlbw = NLBW.replace("5000000", "5000600")
    real_store = tm.store

    def store_then_fail(*args):
        real_store(*args)
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(tm, "store", store_then_fail)
    status = tm.poll(con, settings, adapter, at=T0 + 60)
    assert not status["ok"] and "database is locked" in status["error"]
    assert rows(con, 60) == [] and settings.state("telemetry.baseline")["at"] == T0
    monkeypatch.setattr(tm, "store", real_store)
    tm.poll(con, settings, adapter, at=T0 + 120)  # the next reading counts the interval it missed
    assert sum(r[3] for r in rows(con, 60) if r[1] == NAS) == 600


def test_rates_are_those_of_the_last_reading_until_it_is_old(con, settings):
    class Router:
        def traffic(self):
            return self.now

    router, nas = Router(), {"id": 7, "mac": NAS, "ip": "10.0.10.10"}
    settings.set("telemetry.enabled", True)
    assert tm.rates(settings, [nas], T0) == {}
    router.now = reading((NAS, "10.0.10.10", 1000, 100), ("", "10.0.10.10", 0, 0))
    tm.poll(con, settings, router, T0)
    assert tm.rates(settings, [nas], T0) == {}  # only a baseline
    router.now = reading(
        (NAS, "10.0.10.10", 7000, 400), ("", "10.0.10.10", 1500, 75), (CAM, "10.0.40.203", 50, 0), wan=(9, 9)
    )
    tm.poll(con, settings, router, T0 + 60)  # part of the NAS's traffic came without its MAC: added up
    assert tm.rates(settings, [nas], T0 + 60) == {7: (pytest.approx(1000), pytest.approx(50))}
    assert tm.rates(settings, [nas], T0 + 60 + 180) and tm.rates(settings, [nas], T0 + 60 + 181) == {}
    tm.poll(con, settings, router, T0 + 120)  # nothing moved
    assert tm.rates(settings, [nas], T0 + 120) == {}
