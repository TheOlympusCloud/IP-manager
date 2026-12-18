from pathlib import Path

import pytest
from fake_router import FakeRouter

from ip_manager.sync import AdapterError, Counter, Entry, Lease, RouterState, Unsupported
from ip_manager.sync import openwrt as ow

FIXTURE = (Path(__file__).parent / "fixtures" / "uci_show_dhcp.txt").read_text()
NAS = Entry("dns", "nas.home.arpa", "10.0.10.10")
CAM = Entry("reservation", "cam", "10.0.40.11", "aa:bb:cc:00:00:02")


def test_parse_show_handles_named_anonymous_and_list_values():
    s = ow.parse_show(FIXTURE)
    assert s["cfg07fe63"] == {
        ".type": "host",
        "name": "printer",
        "mac": "aa:bb:cc:00:00:01",
        "ip": "10.0.20.50",
    }
    assert s["ipm_cam"]["mac"] == ["aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03"]
    assert s["lan"][".type"] == "dhcp"
    assert ow.parse_show("dhcp.x.name='it'\\''s'\n")["x"]["name"] == "it's"


def test_read_splits_managed_and_foreign():
    state = ow.OpenWrtAdapter(FakeRouter.from_uci(FIXTURE)).read()
    assert state.entries == [Entry("dns", "old-wiki.home.arpa", "10.0.10.40"), CAM]
    assert [(rid, e.name) for rid, e in state.foreign] == [
        ("cfg07fe63", "printer"),
        ("cfg08aa01", "files.home.arpa"),
    ]
    assert "config host 'ipm_cam'" in state.backup
    assert not state.uncommitted


def test_render_is_uci_config_syntax():
    text = ow.OpenWrtAdapter(None).render([NAS, CAM])
    assert text == (
        "config host 'ipm_cam'\n\toption name 'cam'\n\toption mac 'aa:bb:cc:00:00:02'\n\toption ip '10.0.40.11'\n"
        "\toption dns '1'\n\nconfig domain 'ipm_nas'\n\toption name 'nas.home.arpa'\n\toption ip '10.0.10.10'\n"
    )


def test_batch_replaces_only_changed_managed_sections():
    state = RouterState([CAM, Entry("dns", "old-wiki.home.arpa", "10.0.10.40")])
    moved = Entry("reservation", "cam", "10.0.40.12", "aa:bb:cc:00:00:02")
    script, touched = ow.batch(state, [moved, NAS], remove=["cfg07fe63"], commit=True)
    assert touched == 4
    assert script.splitlines() == [
        "delete dhcp.ipm_cam",
        "delete dhcp.ipm_old_wiki",
        "delete dhcp.cfg07fe63",
        "set dhcp.ipm_cam=host",
        "set dhcp.ipm_cam.name='cam'",
        "set dhcp.ipm_cam.mac='aa:bb:cc:00:00:02'",
        "set dhcp.ipm_cam.ip='10.0.40.12'",
        "set dhcp.ipm_cam.dns='1'",
        "set dhcp.ipm_nas=domain",
        "set dhcp.ipm_nas.name='nas.home.arpa'",
        "set dhcp.ipm_nas.ip='10.0.10.10'",
        "commit dhcp",
    ]
    assert ow.batch(RouterState([NAS]), [NAS], [], commit=False) == ("\n", 0)


def test_batch_refuses_unsafe_values():
    with pytest.raises(AdapterError):
        ow.batch(RouterState([]), [Entry("dns", "x.home.arpa", "1.2.3.4'; reboot; '")], [], commit=True)


def test_apply_writes_reloads_and_leaves_foreign_sections():
    router = FakeRouter.from_uci(FIXTURE)
    ad = ow.OpenWrtAdapter(router)
    steps = ad.apply(ad.read(), [CAM, NAS], [], dry_run=False)
    assert router.reloads == 1
    assert "ipm_old_wiki" not in router.sections
    assert router.sections["ipm_nas"] == {".type": "domain", "name": "nas.home.arpa", "ip": "10.0.10.10"}
    assert {"cfg07fe63", "cfg08aa01", "lan", "cfg01411c"} <= router.sections.keys()
    assert steps[-1] == "Checked the router matches the inventory"
    assert ad.read().entries == [NAS, CAM]


def test_dry_run_stages_then_discards():
    router = FakeRouter.from_uci(FIXTURE)
    before = dict(router.sections)
    ad = ow.OpenWrtAdapter(router)
    steps = ad.apply(ad.read(), [NAS], [], dry_run=True)
    assert router.sections == before and router.staged is None and router.reloads == 0
    assert "accepted 3 section changes" in steps[0]


@pytest.mark.parametrize("where", ["uci command line", "LuCI session"])
def test_apply_refuses_when_router_has_staged_changes(where):
    router = FakeRouter()
    if where == "LuCI session":
        router.luci_staged = True
    else:
        router.staged = {}
    ad = ow.OpenWrtAdapter(router)
    state = ad.read()
    assert state.uncommitted
    with pytest.raises(AdapterError, match="unsaved DHCP changes") as e:
        ad.apply(state, [NAS], [], dry_run=False)
    assert not e.value.changed and router.reloads == 0


def test_reload_failure_says_config_changed():
    router = FakeRouter()
    router.fail_on = ow.RELOAD_CMD
    ad = ow.OpenWrtAdapter(router)
    with pytest.raises(AdapterError, match="reloading dnsmasq failed") as e:
        ad.apply(ad.read(), [NAS], [], dry_run=False)
    assert e.value.changed


def test_mismatch_after_apply_is_an_error():
    router = FakeRouter()
    router.ignore_batch = True
    ad = ow.OpenWrtAdapter(router)
    with pytest.raises(AdapterError, match="do not match"):
        ad.apply(ad.read(), [NAS], [], dry_run=False)


def test_dry_run_fails_when_nothing_was_staged():
    router = FakeRouter()
    router.ignore_batch = True
    ad = ow.OpenWrtAdapter(router)
    with pytest.raises(AdapterError, match="did not stage"):
        ad.apply(ad.read(), [NAS], [], dry_run=True)


def test_ssh_command_cannot_be_turned_into_options(tmp_path):
    from ip_manager.sync.ssh import SSHTransport

    with pytest.raises(AdapterError):
        SSHTransport("-oProxyCommand=sh", 22, "root", tmp_path / "k", tmp_path / "kh", 5)
    with pytest.raises(AdapterError):
        SSHTransport("192.0.2.1", 22, "-oX", tmp_path / "k", tmp_path / "kh", 5)
    args = SSHTransport("192.0.2.1", 2222, "root", tmp_path / "k", tmp_path / "kh", 5).args(ow.READ_CMD)
    assert args[-3:] == ["--", "192.0.2.1", ow.READ_CMD] and "BatchMode=yes" in args


def test_managed_section_renamed_in_luci_is_replaced_by_its_real_id():
    router = FakeRouter({"ipm_nas": {".type": "domain", "name": "renamed.home.arpa", "ip": "10.0.10.10"}})
    ad = ow.OpenWrtAdapter(router)
    ad.apply(ad.read(), [NAS], [], dry_run=False)
    assert router.sections == {"ipm_nas": {".type": "domain", "name": "nas.home.arpa", "ip": "10.0.10.10"}}


LEASES = Path(__file__).parent / "fixtures" / "openwrt"


def test_parse_leases_keeps_ipv4_leases_with_a_real_mac():
    leases = ow.parse_leases((LEASES / "dhcp.leases").read_text())
    assert leases == [
        Lease("16:1f:0c:cf:5f:79", "10.0.40.203", ""),
        Lease("a8:66:d4:59:9e:20", "10.0.10.231", "nas"),
        Lease("aa:bb:cc:00:00:02", "10.0.40.11", "cam-garage"),
    ]


def test_parse_neighbours_counts_only_recent_contact():
    seen = ow.parse_neighbours((LEASES / "ip-neigh.txt").read_text())
    # STALE, FAILED, INCOMPLETE and static (PERMANENT) entries say nothing about the device being there now
    assert seen == [
        ("aa:bb:cc:00:00:02", "10.0.40.11"),
        ("aa:bb:cc:00:00:10", "10.0.10.10"),
        ("aa:bb:cc:00:00:12", "10.0.10.12"),
    ]


def test_parse_neighbours_falls_back_to_proc_net_arp():
    seen = ow.parse_neighbours((LEASES / "proc-net-arp.txt").read_text())
    assert seen == [("aa:bb:cc:00:00:02", "10.0.40.11")]


def test_leases_reads_both_in_one_call():
    router = FakeRouter()
    router.lease_file = (LEASES / "dhcp.leases").read_text()
    router.neighbours = (LEASES / "ip-neigh.txt").read_text()
    got = ow.OpenWrtAdapter(router).leases()
    assert [x.mac for x in got.leases] == ["16:1f:0c:cf:5f:79", "a8:66:d4:59:9e:20", "aa:bb:cc:00:00:02"]
    assert ("aa:bb:cc:00:00:10", "10.0.10.10") in got.seen
    assert router.commands == [ow.LEASES_CMD]


def test_leases_rejects_an_unexpected_answer():
    router = FakeRouter()
    router.lease_answer = "garbage"
    with pytest.raises(AdapterError):
        ow.OpenWrtAdapter(router).leases()


def test_parse_nlbw_reads_columns_by_name():
    counters = ow.parse_nlbw((LEASES / "nlbw.json").read_text())
    assert counters == [
        Counter("aa:bb:cc:00:00:10", "10.0.10.10", 5000000, 800000),
        Counter("16:1f:0c:cf:5f:79", "10.0.40.203", 300, 9000),
        Counter("", "10.0.20.77", 2000, 1000),  # nlbwmon did not know the MAC
        Counter("aa:bb:cc:00:00:10", "fd00::10", 1000, 500),
    ]
    reordered = '{"columns":["ip","tx_bytes","mac","rx_bytes"],"data":[["10.0.10.10",7,"AA:BB:CC:00:00:10",9]]}'
    assert ow.parse_nlbw(reordered) == [Counter("aa:bb:cc:00:00:10", "10.0.10.10", 9, 7)]


def traffic_router(**kw) -> FakeRouter:
    router = FakeRouter()
    router.nlbw = (LEASES / "nlbw.json").read_text()
    router.__dict__.update(kw)
    return router


def test_traffic_reads_counters_wan_and_boot_in_one_call():
    router = traffic_router(wan_bytes=(900, 100), boot_id="3f2a")
    got = ow.OpenWrtAdapter(router).traffic()
    assert got.boot == "3f2a" and got.wan == (900, 100) and len(got.counters) == 4
    assert router.commands == [ow.traffic_cmd("wan")]


def test_traffic_without_a_wan_interface_still_reports_hosts():
    got = ow.OpenWrtAdapter(traffic_router(wan_bytes=None)).traffic()
    assert got.wan is None and len(got.counters) == 4


def test_traffic_without_nlbwmon_is_unsupported():
    with pytest.raises(Unsupported, match="luci-app-nlbwmon"):
        ow.OpenWrtAdapter(traffic_router(nlbw=None)).traffic()


def test_traffic_reports_what_nlbw_said_when_it_fails():
    router = traffic_router(nlbw="Error while processing command: Connection refused\n")
    with pytest.raises(AdapterError, match="Connection refused"):
        ow.OpenWrtAdapter(router).traffic()


def test_a_bad_wan_interface_name_breaks_only_the_traffic_reading():
    adapter = ow.OpenWrtAdapter(FakeRouter.from_uci(FIXTURE), wan="wan; reboot")  # e.g. from the config file
    assert adapter.read().entries  # sync keeps working
    with pytest.raises(AdapterError, match="not an OpenWrt interface name"):
        adapter.traffic()
    assert adapter.t.commands == [ow.READ_CMD]  # nothing was sent for the traffic reading


@pytest.mark.parametrize(
    "answer",
    ['{"columns":["mac","ip","rx_bytes","tx_bytes"],"data":[["aa:bb:cc:00:00:10",5,1,1]]}', '{"data":[]}', "[]"],
)
def test_parse_nlbw_rejects_an_unexpected_answer(answer):
    with pytest.raises(AdapterError, match="nlbwmon did not answer as expected"):
        ow.parse_nlbw(answer)


MEDIA = Entry("cname", "media.home.arpa", "", target="nas.home.arpa")


def test_aliases_are_cname_sections():
    text = ow.OpenWrtAdapter(None).render([MEDIA])
    assert text == "config cname 'ipm_media'\n\toption cname 'media.home.arpa'\n\toption target 'nas.home.arpa'\n"
    assert ow.to_entry({".type": "cname", "cname": "media.home.arpa", "target": "nas.home.arpa"}) == MEDIA
    script, _ = ow.batch(RouterState([]), [MEDIA], [], commit=False)
    assert script.splitlines() == [
        "set dhcp.ipm_media=cname",
        "set dhcp.ipm_media.cname='media.home.arpa'",
        "set dhcp.ipm_media.target='nas.home.arpa'",
    ]
