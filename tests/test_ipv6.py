"""IPv6: subnet prefixes (static, ULA, tracked), host interface IDs, AAAA records and DHCPv6 hostids
on the router, DHCPv6 leases in the inbox, and IPv6 in the pages, the API and the exports."""

import ipaddress
import json

import pytest
from fake_router import FakeRouter

from ip_manager import devices, export
from ip_manager import validation as val
from ip_manager.inbox import Inbox, scan
from ip_manager.sources import Device, Report
from ip_manager.sync import AdapterError, Entry, Lease, Syncer, desired_entries
from ip_manager.sync import openwrt as ow

PREFIX = "2001:db8:0:10::/64"
ULA48 = "fd12:3456:789a"
CAM_MAC = "aa:bb:cc:00:00:02"
PHONE_MAC = "aa:bb:cc:00:00:31"
ULA64 = f"{ULA48}:64::/64"


def subnet_form(**kw):
    base = {"name": "Servers", "cidr": "10.0.10.0/24", "vlan": "10", "gateway": "10.0.10.1"}
    return {**base, **kw}


def problems_of(problems, field):
    return [p for p in problems if p.field == field]


@pytest.fixture
def v6net(inv):
    s, p = inv.save_subnet(
        subnet_form(ipv6_mode="static", ipv6_prefix=PREFIX, dhcp_start="10.0.10.200", dhcp_end="10.0.10.249")
    )
    assert s, p
    return s


@pytest.fixture
def tracked(inv):
    s, p = inv.save_subnet(
        {"name": "Lan", "cidr": "10.0.20.0/24", "ipv6_mode": "tracked", "ipv6_iface": "lan", "gateway": "10.0.20.1"}
    )
    assert s, p
    return s


def dump(**prefixes):
    """`ubus call network.interface dump` with an ISP prefix and the router's ULA one per interface."""
    out = []
    for name, prefix in prefixes.items():
        net = ipaddress.IPv6Network(prefix)
        assignments = [
            {"address": f"{ULA48}:20::", "mask": 64},
            {"address": str(net.network_address), "mask": net.prefixlen},
        ]
        out.append({"interface": name, "up": True, "ipv6-prefix-assignment": assignments})
    return json.dumps({"interface": out})


# --- validation -----------------------------------------------------------------------------------------------------


def test_static_prefix_is_normalised_and_checked(inv):
    values, problems = val.validate_subnet(subnet_form(ipv6_mode="static", ipv6_prefix="2001:DB8:0:10::/64"), [])
    assert not problems and values["ipv6_prefix"] == PREFIX and values["ipv6_iface"] == ""
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="static", ipv6_prefix="2001:db8::/48"), [])
    assert [(p.field, p.fix_value) for p in problems] == [("ipv6_prefix", "2001:db8::/64")]
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="static", ipv6_prefix="2001:db8:0:10::1/64"), [])
    assert [(p.message, p.fix_value) for p in problems] == [("2001:db8:0:10::1/64 has host bits set.", PREFIX)]
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="static", ipv6_prefix="fe80::/64"), [])
    assert "global prefix" in problems[0].message
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="static", ipv6_prefix=f"{ULA48}:10::/64"), [])
    assert [(p.field, p.fix_value) for p in problems] == [("ipv6_mode", "ula")]
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="static", ipv6_prefix="not a prefix"), [])
    assert problems_of(problems, "ipv6_prefix")
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="sideways"), [])
    assert problems_of(problems, "ipv6_mode")


def test_prefixes_may_not_overlap(v6net):
    form = subnet_form(name="Other", cidr="10.0.30.0/24", gateway="", ipv6_mode="static", ipv6_prefix=PREFIX)
    _, problems = val.validate_subnet(form, [v6net])
    assert [p.message for p in problems] == [f"Overlaps Servers ({PREFIX})."]


def test_ula_prefix_is_suggested_in_the_site_48_by_vlan():
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="ula"), [])
    fix = ipaddress.IPv6Network(problems[0].fix_value)
    assert fix.prefixlen == 64 and fix.subnet_of(val.ULA) and fix.network_address.packed[6:8] == b"\x00\x10"
    site = [{"name": "Iot", "cidr": "10.0.40.0/24", "ipv6_mode": "ula", "ipv6_prefix": f"{ULA48}:10::/64"}]
    assert val.ula_prefix(site, 10) == f"{ULA48}::/64"  # VLAN 10's ID is taken: the lowest free one
    assert val.ula_prefix(site, 40) == f"{ULA48}:40::/64"
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="ula", ipv6_prefix=PREFIX), site)
    assert problems[0].message == "A ULA prefix starts with fd." and problems[0].fix_value == f"{ULA48}::/64"


def test_tracked_needs_a_free_interface_name(tracked):
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="tracked", ipv6_iface="br lan"), [tracked])
    assert problems_of(problems, "ipv6_iface")
    _, problems = val.validate_subnet(subnet_form(ipv6_mode="tracked", ipv6_iface="lan"), [tracked])
    assert [p.message for p in problems] == ["Lan already tracks lan."]
    values, problems = val.validate_subnet(
        subnet_form(ipv6_mode="tracked", ipv6_iface="servers", ipv6_prefix=PREFIX), []
    )
    assert not problems and values["ipv6_prefix"] == ""  # a tracked prefix only comes from the router


def test_host_ipv6_is_stored_as_the_interface_id(inv, v6net):
    form = {"hostname": "nas", "subnet_id": v6net["id"], "ip": "10.0.10.10", "type": "static"}
    host, problems = inv.save_host({**form, "ipv6": "2001:db8:0:10::a"})
    assert host and not problems
    assert (host["ipv6"], host["ipv6_address"]) == ("::a", "2001:db8:0:10::a")
    other = {"hostname": "nas2", "subnet_id": v6net["id"], "ip": "10.0.10.11", "type": "static"}
    cases = {
        "::a": "::a already belongs to nas in Servers.",
        "2001:db8:0:99::5": f"2001:db8:0:99::5 is outside Servers ({PREFIX}).",
        "::": "The interface ID ::0 is the subnet's own address. Use another one.",
        "10": "Enter an interface ID such as ::10, or a full IPv6 address in the subnet's prefix.",
    }
    for value, message in cases.items():
        _, problems = inv.check_host({**other, "ipv6": value})
        assert [p.message for p in problems] == [message], value
    _, problems = inv.check_host({**other, "ipv6": "2001:db8:0:99::5"})
    assert problems[0].fix_value == "::5"
    _, problems = inv.check_host({**other, "ipv6": "::1"})
    assert problems[0].warning and not val.errors(problems)


def test_ipv6_needs_ipv6_on_in_the_subnet(inv, servers, tracked):
    form = {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static", "ipv6": "::a"}
    _, problems = inv.check_host(form)
    assert [p.message for p in problems] == ["IPv6 is off in Servers. Turn it on in the subnet first."]
    assert inv.save_host({**form, "subnet_id": tracked["id"], "ip": "10.0.20.10"})[0]
    _, problems = inv.save_subnet({**tracked, "ipv6_mode": ""}, tracked["id"])
    assert [p.message for p in problems] == ["1 host(s) have an IPv6 address: nas. Clear them first."]


def test_same_interface_id_is_fine_in_another_subnet(inv, v6net, tracked):
    a = {"hostname": "a", "subnet_id": v6net["id"], "ip": "10.0.10.10", "type": "static", "ipv6": "::10"}
    b = {"hostname": "b", "subnet_id": tracked["id"], "ip": "10.0.20.10", "type": "static", "ipv6": "::10"}
    assert inv.save_host(a)[0] and inv.save_host(b)[0]
    assert [h["ipv6_address"] for h in inv.hosts()] == ["2001:db8:0:10::10", ""]  # the tracked prefix is unknown
    _, problems = inv.check_host({**b, "hostname": "c", "ip": "10.0.20.11", "ipv6": "2001:db8:0:20::10"})
    assert problems[0].message.startswith("The prefix of Lan is not known yet") and problems[0].fix_value == "::10"


# A network of its own inside Servers (10.0.10.0/24, pool .200-.249), with its own prefix
LAB = {"name": "Lab", "cidr": "10.0.10.64/26", "gateway": "10.0.10.65", "ipv6_mode": "ula", "ipv6_prefix": ULA64}


def test_turning_ipv6_off_counts_only_the_subnets_own_hosts(inv, v6net):
    lab, p = inv.save_subnet(LAB)
    assert lab, p
    assert inv.save_host({"hostname": "nas", "subnet_id": v6net["id"], "ip": "10.0.10.10", "ipv6": "::10"})[0]
    saved, problems = inv.save_subnet({**lab, "ipv6_mode": ""}, lab["id"])  # nas is in Servers, around Lab
    assert saved and saved["ipv6_mode"] == "", problems
    _, problems = inv.save_subnet({**v6net, "vlan": "10", "ipv6_mode": ""}, v6net["id"])
    assert [p.message for p in problems] == ["1 host(s) have an IPv6 address: nas. Clear them first."]


def test_hosts_a_subnet_change_moves_must_keep_a_free_interface_id(inv, v6net):
    lab, _ = inv.save_subnet(LAB)
    assert inv.save_host({"hostname": "nas", "subnet_id": v6net["id"], "ip": "10.0.10.10", "ipv6": "::10"})[0]
    assert inv.save_host({"hostname": "pi", "subnet_id": lab["id"], "ip": "10.0.10.100", "ipv6": "::10"})[0]
    # deleting or shrinking Lab moves pi to Servers, where ::10 is nas's: refused, not a database error
    assert inv.delete_subnet(lab["id"]) == (
        "pi would move to Servers, where ::10 is taken. Change or clear their IPv6 interface ID first."
    )
    saved, problems = inv.save_subnet({**lab, "cidr": "10.0.10.64/27"}, lab["id"])
    assert saved is None and [p.message for p in problems] == [
        "pi would move to Servers, where ::10 is taken. Change or clear their IPv6 interface ID first."
    ]
    inv.save_subnet({**v6net, "vlan": "10", "ipv6_mode": "", "ipv6_prefix": ""}, v6net["id"])  # refused: nas
    nas = next(h for h in inv.hosts() if h["hostname"] == "nas")
    assert inv.save_host({**nas, "ipv6": ""}, nas["id"])[0]
    assert inv.save_subnet({**v6net, "vlan": "10", "ipv6_mode": "", "ipv6_prefix": ""}, v6net["id"])[0]
    assert inv.delete_subnet(lab["id"]) == (
        "pi would move to Servers, where IPv6 is off. Change or clear their IPv6 interface ID first."
    )
    pi = next(h for h in inv.hosts() if h["hostname"] == "pi")
    assert inv.save_host({**pi, "ipv6": ""}, pi["id"])[0]
    assert inv.delete_subnet(lab["id"]) is None and inv.host(pi["id"])["subnet_id"] == v6net["id"]


def test_a_device_known_only_by_ipv6_in_a_nested_subnet_avoids_the_pool_around_it(con, inv, v6net):
    top, p = inv.save_subnet({**LAB, "name": "Top", "cidr": "10.0.10.192/26", "gateway": "10.0.10.193"})
    assert top, p
    for n in range(194, 200):
        assert inv.save_host({"hostname": f"h{n}", "subnet_id": top["id"], "ip": f"10.0.10.{n}"})[0]
    phone = str(ipaddress.IPv6Network(top["ipv6_prefix"]).network_address + 0x31)
    Inbox(con).record("lease", Report([Device(PHONE_MAC, PHONE_MAC, "", "phone", dhcp=True, ipv6=phone)]))
    [d] = Inbox(con).pending(devices.BUNDLED)
    assert d["subnet"]["id"] == top["id"] and not d["in_pool"]
    s = d["suggestion"]  # Servers' pool .200-.249 lies inside Top
    assert (s["subnet_id"], s["ip"], s["ipv6"], s["ok"]) == (top["id"], "10.0.10.250", "::31", True)


def test_helpers():
    assert val.ipv6_address(PREFIX, "::1:2:3:4") == "2001:db8:0:10:1:2:3:4"
    assert val.ipv6_address("", "::10") == val.ipv6_address(PREFIX, "") == ""
    assert val.hostid("::10") == "10" and val.hostid("::1:0:0:a") == "100000000000a"


# --- router entries -------------------------------------------------------------------------------------------------


def test_desired_entries_add_aaaa_records_and_hostids():
    hosts = [
        {
            "hostname": "nas",
            "ip": "10.0.10.10",
            "type": "static",
            "mac": None,
            "ipv6": "::a",
            "ipv6_address": "2001:db8::a",
        },
        {
            "hostname": "cam",
            "ip": "10.0.10.11",
            "type": "reservation",
            "mac": CAM_MAC,
            "ipv6": "::b",
            "ipv6_address": "",
        },
    ]
    assert desired_entries(hosts, "home.arpa", {}) == [
        Entry("dns", "nas.home.arpa", "10.0.10.10"),
        Entry("dns6", "nas.home.arpa", "2001:db8::a"),
        Entry("reservation", "cam", "10.0.10.11", CAM_MAC, hostid="b"),  # prefix unknown: hostid only
    ]


def test_aaaa_and_hostid_are_written_read_back_and_kept(con, settings, inv, v6net):
    router = FakeRouter()
    for form in (
        {"hostname": "nas", "ip": "10.0.10.10", "type": "static", "ipv6": "::a"},
        {"hostname": "nas-aaaa", "ip": "10.0.10.12", "type": "static", "ipv6": "::c"},  # cannot take nas's AAAA id
        {"hostname": "cam", "ip": "10.0.10.11", "type": "reservation", "mac": CAM_MAC, "ipv6": "::1:0:0:b"},
    ):
        assert inv.save_host({**form, "subnet_id": v6net["id"]})[0]
    sy = Syncer(con, settings, ow.OpenWrtAdapter(router))
    run = dict(con.execute("SELECT * FROM sync_runs WHERE id = ?", (sy.run("admin", dry_run=False),)).fetchone())
    assert run["result"] == "applied", run["error"]
    assert router.sections["ipm_nas_AAAA"] == {".type": "domain", "name": "nas.home.arpa", "ip": "2001:db8:0:10::a"}
    assert router.sections["ipm_nas_aaaa_AAAA"]["ip"] == "2001:db8:0:10::c"
    assert router.sections["ipm_cam"]["hostid"] == "100000000000b"
    assert router.sections["ipm_cam_AAAA"]["ip"] == "2001:db8:0:10:1::b"
    assert sy.preview().changes == [] and sy.pending() == []
    assert "config domain 'ipm_nas_AAAA'" in ow.OpenWrtAdapter(None).render(sy.desired())


def test_a_foreign_ipv6_domain_is_read_as_an_aaaa_record():
    e = ow.to_entry({".type": "domain", "name": "nas.home.arpa", "ip": "fd00::5"})
    assert e == Entry("dns6", "nas.home.arpa", "fd00::5")
    assert ow.to_entry({".type": "host", "name": "cam", "ip": "10.0.0.2", "mac": CAM_MAC, "hostid": "B"}).hostid == "b"


def test_prefixes_take_the_first_global_assignment_as_a_64():
    text = dump(lan="2001:db8:0:10::/64", servers="2001:db8:0:20::/60")
    doc = json.loads(text)
    doc["interface"].append(
        {"interface": "guest", "ipv6-prefix-assignment": [{"address": f"{ULA48}:30::", "mask": 64}]}
    )
    doc["interface"].append({"interface": "wan"})
    assert ow.parse_prefixes(json.dumps(doc)) == {"lan": "2001:db8:0:10::/64", "servers": "2001:db8:0:20::/64"}
    with pytest.raises(AdapterError):
        ow.parse_prefixes("Command failed: Not found")


def test_sync_reads_tracked_prefixes_first_and_only_when_needed(con, settings, inv, servers):
    router = FakeRouter()
    sy = Syncer(con, settings, ow.OpenWrtAdapter(router))
    sy.preview()
    assert ow.PREFIXES_CMD not in router.commands  # no tracked subnet: the router is not asked
    s, _ = inv.save_subnet({**servers, "ipv6_mode": "tracked", "ipv6_iface": "lan"}, servers["id"])
    inv.save_host({"hostname": "nas", "subnet_id": s["id"], "ip": "10.0.10.10", "type": "static", "ipv6": "::a"})
    router.interfaces = dump(lan="2001:db8:5:10::/64")
    assert [c.new for c in sy.preview().changes if c.new.kind == "dns6"] == [
        Entry("dns6", "nas.home.arpa", "2001:db8:5:10::a")
    ]
    router.interfaces = dump(lan="2001:db8:6:10::/64")  # the ISP gave a new prefix
    assert sy.run("admin", dry_run=False)
    assert router.sections["ipm_nas_AAAA"]["ip"] == "2001:db8:6:10::a"
    assert inv.subnet(s["id"])["ipv6_prefix"] == "2001:db8:6:10::/64"
    summaries = [r[0] for r in con.execute("SELECT summary FROM audit WHERE action = 'prefix' ORDER BY id")]
    assert summaries[-1] == "IPv6 prefix of Servers is now 2001:db8:6:10::/64 (was 2001:db8:5:10::/64)"
    assert inv.save_subnet({**inv.subnet(s["id"]), "notes": "x"}, s["id"])[0]["ipv6_prefix"] == "2001:db8:6:10::/64"
    router.interfaces = "{}"
    sy.run("admin", dry_run=False)
    assert (
        "IPv6 prefixes failed" in dict(con.execute("SELECT error FROM sync_runs ORDER BY id DESC").fetchone())["error"]
    )


# --- leases ---------------------------------------------------------------------------------------------------------


def odhcpd(shape="interface", **leases):
    """`ubus call dhcp ipv6leases`; ``leases`` maps a DUID to (hostname, address)."""
    rows = [
        {"duid": duid, "iaid": 1, "hostname": name, "flags": ["bound"], "ipv6-addr": [{"address": a}], "valid": 3000}
        for duid, (name, a) in leases.items()
    ]
    if shape == "device":  # older odhcpd
        return json.dumps({"device": {"br-lan": {"leases": rows}}})
    return json.dumps({"interface": {"lan": {"device": "br-lan", "leases": rows}}})


def test_duid_mac():
    assert ow.duid_mac("00010001" + "2b3c4d5e" + "aabbcc000031") == PHONE_MAC  # DUID-LLT
    assert ow.duid_mac("00030001AABBCC000031") == PHONE_MAC  # DUID-LL
    assert ow.duid_mac("0002000000090c0001020304") == ""  # DUID-EN carries no MAC
    assert ow.duid_mac("00030001000000000000") == ""


def test_ipv6_leases_take_the_mac_from_the_neighbours_then_the_duid():
    text = odhcpd(
        "device",
        **{
            "00030001aabbcc000031": ("phone", "2001:db8:0:10::31"),
            "0002000000090c0001020304": ("laptop", "2001:DB8:0:10::32"),
            "0002000000090c0001020399": ("ghost", "2001:db8:0:10::33"),
        },
    )
    macs = {"2001:db8:0:10::32": "aa:bb:cc:00:00:32", "2001:db8:0:10::31": "aa:bb:cc:00:00:99"}
    assert ow.parse_ipv6_leases(text, macs) == [
        Lease("aa:bb:cc:00:00:99", "2001:db8:0:10::31", "phone"),  # the neighbour table wins over the DUID
        Lease("aa:bb:cc:00:00:32", "2001:db8:0:10::32", "laptop"),
    ]
    assert ow.parse_ipv6_leases("", {}) == []
    with pytest.raises(AdapterError):
        ow.parse_ipv6_leases('{"interface": []}', {})


def test_leases_with_ipv6_read_everything_in_one_call():
    router = FakeRouter()
    router.lease_file = f"1767225600 {CAM_MAC} 10.0.10.207 cam *\n"
    router.ipv6_leases = odhcpd(**{"00030001aabbcc000002": ("cam", "2001:db8:0:10::207")})
    router.neighbours6 = (
        f"2001:db8:0:10::207 dev br-lan lladdr {CAM_MAC} REACHABLE\n"
        f"fe80::31 dev br-lan lladdr {PHONE_MAC} STALE\n"
        "fe80::99 dev br-lan  FAILED\n"
    )
    router.interfaces = dump(lan=PREFIX)
    got = ow.OpenWrtAdapter(router, ipv6_leases=True).leases()
    assert got.leases == [Lease(CAM_MAC, "10.0.10.207", "cam"), Lease(CAM_MAC, "2001:db8:0:10::207", "cam")]
    assert got.seen == [(CAM_MAC, "2001:db8:0:10::207")]  # STALE does not count
    assert got.prefixes == {"lan": PREFIX}
    assert router.commands == [ow.LEASES6_CMD]
    router.interfaces = "garbage"
    assert ow.OpenWrtAdapter(router, ipv6_leases=True).leases().prefixes is None  # the tracked prefix stays
    assert ow.OpenWrtAdapter(router).leases().prefixes is None and router.commands[-1] == ow.LEASES_CMD


def test_inbox_gets_one_device_per_mac_with_its_ipv6(con, inv, settings, v6net, tracked):
    router = FakeRouter()
    router.lease_file = f"1767225600 {CAM_MAC} 10.0.10.207 cam *\n"
    router.ipv6_leases = odhcpd(
        **{
            "00030001aabbcc000002": ("cam", "2001:db8:0:10::207"),
            "00030001aabbcc000031": ("phone", "2001:db8:7:20::31"),
        }
    )
    router.neighbours6 = f"fe80::31 dev br-lan lladdr {PHONE_MAC} REACHABLE\n"
    router.interfaces = dump(lan="2001:db8:7:20::/64")
    settings.set("leases.ipv6", True)
    inv.save_host(
        {"hostname": "phone", "subnet_id": tracked["id"], "ip": "10.0.20.31", "type": "static", "mac": PHONE_MAC}
    )
    result = scan(con, settings, ow.OpenWrtAdapter(router, ipv6_leases=True))
    assert result["lease"]["ok"], result
    assert inv.subnet(tracked["id"])["ipv6_prefix"] == "2001:db8:7:20::/64"  # read with the leases
    assert inv.host(inv.hosts()[0]["id"])["last_seen"]  # heard over IPv6 only
    [d] = Inbox(con).pending(devices.BUNDLED)
    assert (d["mac"], d["ip"], d["ipv6"]) == (CAM_MAC, "10.0.10.207", "2001:db8:0:10::207")
    s = d["suggestion"]
    assert (s["ip"], s["ipv6"], s["type"]) == ("10.0.10.2", "::207", "reservation")
    host, problems = Inbox(con).approve(d["id"], s)
    assert host and host["ipv6_address"] == "2001:db8:0:10::207", problems


def test_device_known_only_by_ipv6_is_placed_by_its_prefix(con, v6net):
    Inbox(con).record("lease", Report([Device(PHONE_MAC, PHONE_MAC, "", "phone", dhcp=True, ipv6="2001:db8:0:10::31")]))
    [d] = Inbox(con).pending(devices.BUNDLED)
    assert d["subnet"]["id"] == v6net["id"] and not d["in_pool"]
    s = d["suggestion"]
    assert (s["subnet_id"], s["ip"], s["ipv6"], s["ok"]) == (v6net["id"], "10.0.10.2", "::31", True)


def test_record_keeps_the_last_ipv6_when_a_report_has_none(con, v6net):
    ib = Inbox(con)
    ib.record("lease", Report([Device(PHONE_MAC, PHONE_MAC, "10.0.10.231", ipv6="2001:db8:0:10::31")]))
    ib.record("lease", Report([Device(PHONE_MAC, PHONE_MAC, "10.0.10.231")]))
    assert ib.pending(devices.BUNDLED)[0]["ipv6"] == "2001:db8:0:10::31"


# --- pages, API, exports --------------------------------------------------------------------------------------------


def test_subnet_and_host_pages(client, inv):
    r = client.post(
        "/subnets/new",
        {"name": "Servers", "cidr": "10.0.10.0/24", "ipv6_mode": "ula", "ipv6_prefix": f"{ULA48}:10::/64"},
    )
    assert r.status_code == 302
    sid = inv.subnets()[0]["id"]
    r = client.post(
        "/hosts/new", {"hostname": "nas", "subnet_id": sid, "ip": "10.0.10.10", "type": "static", "ipv6": "::a"}
    )
    assert r.status_code == 302
    page = client.get(f"/subnets/{sid}").get_data(as_text=True)
    assert f"{ULA48}:10::a" in page and "1 of 1 host with an IPv6 address" in page
    hid = inv.hosts()[0]["id"]
    assert f"{ULA48}:10::a" in client.get(f"/hosts/{hid}").get_data(as_text=True)
    assert "nas" in client.get(f"/hosts?q={ULA48}:10::a").get_data(as_text=True)
    assert client.get("/hosts/export.csv").get_data(as_text=True).splitlines()[1].endswith(f",{ULA48}:10::a")
    r = client.post(
        "/hosts/new", {"hostname": "nas2", "subnet_id": sid, "ip": "10.0.10.11", "type": "static", "ipv6": "::a"}
    )
    assert r.status_code == 422 and "already belongs to nas" in r.get_data(as_text=True)
    assert f"{ULA48}:10::/64" in client.get("/subnets").get_data(as_text=True)
    assert '<option value="ula" selected>' in client.get(f"/subnets/{sid}/edit").get_data(as_text=True)
    r = client.post("/subnets/new", {"name": "Iot", "cidr": "10.0.40.0/24", "ipv6_mode": "ula"})
    assert r.status_code == 422 and f"Use {ULA48}::/64" in r.get_data(as_text=True)  # the site's /48, no VLAN
    r = client.post("/subnets/new", {"name": "Iot", "cidr": "10.0.40.0/24"})
    assert "IPv6 is off in Iot" in client.get(r.headers["Location"]).get_data(as_text=True)


def test_inbox_and_settings_pages(client, con, settings, v6net):
    Inbox(con).record("lease", Report([Device(PHONE_MAC, PHONE_MAC, "", "phone", dhcp=True, ipv6="2001:db8:0:10::31")]))
    page = client.get("/inbox").get_data(as_text=True)
    assert "2001:db8:0:10::31" in page and 'name="ipv6" value="::31"' in page
    assert 'name="leases.ipv6"' in client.get("/settings").get_data(as_text=True)
    client.post(
        "/settings/sources",
        {"leases.enabled": "1", "leases.interval": "5", "leases.ipv6": "1", "proxmox.interval": "15"},
    )
    assert settings.get("leases.ipv6") is True


def test_api_reads_and_writes_ipv6(client, inv, v6net):
    r = client.c.post(
        "/api/v1/hosts",
        json={
            "hostname": "nas",
            "subnet_id": v6net["id"],
            "ip": "10.0.10.10",
            "type": "static",
            "ipv6": "2001:db8:0:10::a",
        },
        headers={"X-CSRF-Token": client.token},
    )
    assert r.status_code == 201, r.json
    assert (r.json["host"]["ipv6"], r.json["host"]["ipv6_address"]) == ("::a", "2001:db8:0:10::a")
    subnet = client.c.get(f"/api/v1/subnets/{v6net['id']}").json["subnet"]
    assert (subnet["ipv6_mode"], subnet["ipv6_prefix"], subnet["ipv6_iface"]) == ("static", PREFIX, "")


def test_git_export_keeps_fixed_prefixes_and_leaves_tracked_ones_out(inv, v6net, tracked):
    inv.track_prefixes({"lan": "2001:db8:9:20::/64"})
    inv.save_host({"hostname": "nas", "subnet_id": v6net["id"], "ip": "10.0.10.10", "type": "static", "ipv6": "::a"})
    text = export.inventory_yaml(inv, "home.arpa")
    assert f"ipv6_prefix: {PREFIX}" in text and "ipv6: ::a" in text and "ipv6_interface: lan" in text
    assert "2001:db8:9:20" not in text
