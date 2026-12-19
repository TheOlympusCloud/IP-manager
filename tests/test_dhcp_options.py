"""Per-host DHCP options: validation, subnet defaults, and what the OpenWrt adapter writes for them."""

import json
from dataclasses import replace

import pytest
from fake_router import FakeRouter, FakeUbus

from ip_manager import validation as val
from ip_manager.sync import AdapterError, Entry, Syncer, desired_entries, dhcp_extras, dhcp_rows
from ip_manager.sync import openwrt as ow

SERVERS = {"id": 1, "name": "Servers", "cidr": "10.0.10.0/24", "gateway": "10.0.10.1"}
NONE = dict.fromkeys(val.DHCP_FIELDS, "")


def host(**kw):
    form = {"hostname": "pxe", "subnet_id": 1, "ip": "10.0.10.30", "type": "reservation", "mac": "9c:6b:00:00:00:30"}
    return val.validate_host(form | kw, {1: {**SERVERS, **NONE}}, [])


def problems(kw, field="") -> list[str]:
    return [p.message for p in val.errors(host(**kw)[1]) if not field or p.field == field]


def test_valid_options_are_normalised():
    v, p = host(
        dhcp_lease="12H",
        dhcp_gateway="10.0.10.254",
        dhcp_dns="10.0.10.53, 1.1.1.1 10.0.10.53",
        dhcp_boot="pxelinux.0",
        dhcp_server="10.0.10.5",
        dhcp_options="42,10.0.10.1\r\noption:domain-search,home.arpa\n 66 ",
    )
    assert p == []
    assert (v["dhcp_lease"], v["dhcp_dns"]) == ("12h", "10.0.10.53,1.1.1.1")
    assert v["dhcp_options"] == "42,10.0.10.1\noption:domain-search,home.arpa\n66"


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"dhcp_lease": "soon"}, "Enter a lease time"),
        ({"dhcp_lease": "90s"}, "at least 2 minutes"),
        ({"dhcp_gateway": "10.0.20.1"}, "must be an address in 10.0.10.0/24"),
        ({"dhcp_gateway": "10.0.10.255"}, "must be an address in 10.0.10.0/24"),
        ({"dhcp_gateway": "router"}, "not an IPv4 address"),
        ({"dhcp_dns": "1.1.1.1, dns.google"}, "dns.google is not an IPv4 address"),
        ({"dhcp_dns": "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9"}, "at most 4"),
        ({"dhcp_boot": "my boot.efi"}, "no spaces"),
        ({"dhcp_server": "10.0.10.5"}, "Give the file the boot server hands out"),
        ({"dhcp_options": "ntp=10.0.10.1"}, "is not a DHCP option"),
        ({"dhcp_options": "42,'x'"}, "is not a DHCP option"),
        ({"dhcp_options": "255,1"}, "is not a DHCP option"),
        ({"dhcp_options": "51,3600"}, "lease time in its own field"),
        ({"dhcp_options": "option:router,10.0.10.9", "dhcp_gateway": "10.0.10.254"}, "is the Gateway field"),
        ({"dhcp_options": "6,1.1.1.1", "dhcp_dns": "9.9.9.9"}, "is the DNS servers field"),
        ({"dhcp_options": "42,10.0.10.1 42,10.0.10.2"}, "Option 42 is given twice"),
        ({"dhcp_options": " ".join(f"{n},1" for n in range(100, 121))}, "at most 20"),
        # dnsmasq refuses these and then does not start: no DHCP and no DNS on the network
        ({"dhcp_options": "option:ntp-sever,10.0.0.1"}, "dnsmasq knows no option called ntp-sever"),
        ({"dhcp_options": "option:client-id,abc"}, "dnsmasq knows no option called client-id"),
        ({"dhcp_options": "3,notanip"}, "Option 3 takes IPv4 addresses"),
        ({"dhcp_options": "42,abc"}, "Option 42 takes IPv4 addresses"),
        ({"dhcp_options": "option:router,x"}, "Option 3 takes IPv4 addresses"),
        ({"dhcp_options": "44,host.lan"}, "Option 44 takes IPv4 addresses"),
        ({"dhcp_options": "42,10.0.10.1,"}, "Option 42 takes IPv4 addresses"),
        ({"dhcp_options": "46,1.5"}, "dnsmasq reads 1.5 as IPv4 addresses"),
        ({"dhcp_options": "119,home.arpa,bad/name"}, "Option 119 takes domain names"),
        ({"dhcp_options": "42,10.0.10.1 option:ntp-server,10.0.10.2"}, "Option 42 is given twice"),
    ],
)
def test_bad_options_say_what_is_wrong(kw, message):
    assert any(message in m for m in problems(kw)), problems(kw)


@pytest.mark.parametrize(
    "option",
    [
        "3",
        "option:ntp-server,10.0.10.1",
        "option:nis+-server,10.0.10.1",
        "42,10.0.10.1,10.0.10.2",
        "252,http://10.0.10.1/wpad.dat",
        "66,tftp.lan",
        "119,home.arpa,lab.home.arpa",
        "120,sip.home.arpa",
        "121,10.0.0.0/8,10.0.10.1",
        "26,1500",
        "58,1h",
        "60,PXEClient:Arch:00007",
        "93,7",
    ],
)
def test_options_dnsmasq_takes_pass(option):
    assert problems({"dhcp_options": option}) == []


def test_lease_time_suggests_the_minimum_and_takes_infinite():
    _, p = host(dhcp_lease="1m")
    assert p[0].fix_value == "2m"
    assert problems({"dhcp_lease": "infinite"}) == problems({"dhcp_lease": "2m"}) == []


def test_a_boot_server_may_use_the_subnets_boot_file():
    form = {"hostname": "pxe", "subnet_id": 1, "ip": "10.0.10.30", "type": "reservation", "mac": "9c:6b:00:00:00:30"}
    subnet = {**SERVERS, **NONE, "dhcp_boot": "ipxe.efi"}
    assert val.validate_host({**form, "dhcp_server": "10.0.10.5"}, {1: subnet}, [])[1] == []


def test_a_static_host_gets_no_dhcp_options():
    v, p = host(type="static", dhcp_lease="nonsense", dhcp_options="bad")
    assert p == [] and all(v[k] == "" for k in val.DHCP_FIELDS)


def test_subnet_defaults_are_checked_against_the_subnet():
    form = {"name": "IoT", "cidr": "10.0.40.0/24", "dhcp_gateway": "10.0.10.1", "dhcp_lease": "7D"}
    v, p = val.validate_subnet(form, [])
    assert [x.message for x in p] == ["The gateway must be an address in 10.0.40.0/24, where the device is."]
    assert v["dhcp_lease"] == "7d"


def test_a_block_and_its_hosts_take_the_gateway_of_the_network_around_it():
    low = {"name": "Low", "cidr": "10.0.10.0/26"}  # a block of Servers: no gateway, so on Servers' link
    assert val.validate_subnet({**low, "dhcp_gateway": "10.0.10.254"}, [SERVERS])[1] == []
    routed = {**low, "gateway": "10.0.10.62", "dhcp_gateway": "10.0.10.254"}  # a network of its own
    assert [x.message for x in val.validate_subnet(routed, [SERVERS])[1]] == [
        "The gateway must be an address in 10.0.10.0/26, where the device is."
    ]
    form = {"hostname": "pxe", "subnet_id": 2, "ip": "10.0.10.30", "type": "reservation", "mac": "9c:6b:00:00:00:30"}
    subnets = {1: {**SERVERS, **NONE}, 2: {**low, "id": 2, **NONE, "gateway": ""}}
    # the block's edges are ordinary addresses of the network, so a router there is fine
    assert val.validate_host({**form, "dhcp_gateway": "10.0.10.63"}, subnets, [])[1] == []
    assert [x.message for x in val.validate_host({**form, "dhcp_gateway": "10.0.10.255"}, subnets, [])[1]] == [
        "The gateway must be an address in 10.0.10.0/24, where the device is."
    ]


def test_clearing_a_subnets_boot_file_a_host_relies_on_is_refused(inv, servers):
    form = {"hostname": "pxe", "subnet_id": servers["id"], "ip": "10.0.10.30", "type": "reservation"}
    sid = servers["id"]
    subnet, _ = inv.save_subnet({**servers, "vlan": "10", "dhcp_boot": "ipxe.efi"}, sid)
    inv.save_host(form | {"mac": "9c:6b:00:00:00:30", "dhcp_server": "10.0.10.5"})
    saved, p = inv.save_subnet({**subnet, "vlan": "10", "dhcp_boot": ""}, sid)
    assert saved is None and "pxe set only a boot server" in p[0].message


def test_clearing_a_boot_file_counts_only_the_subnets_own_hosts(inv, servers):
    sid = servers["id"]
    inv.save_subnet({**servers, "vlan": "10", "dhcp_boot": "ipxe.efi"}, sid)
    low, p = inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/26", "dhcp_boot": "lab.efi"})
    assert low, p
    pxe = {"hostname": "pxe", "subnet_id": sid, "ip": "10.0.10.30", "type": "reservation", "mac": "9c:6b:00:00:00:30"}
    assert inv.save_host({**pxe, "dhcp_server": "10.0.10.5"})[0]  # in Servers, in Low's range
    saved, p = inv.save_subnet({**low, "dhcp_boot": ""}, low["id"])
    assert saved and saved["dhcp_boot"] == "", p


def test_host_values_replace_the_subnet_defaults_field_by_field():
    subnet = {
        "dhcp_lease": "1d",
        "dhcp_gateway": "10.0.10.254",
        "dhcp_dns": "10.0.10.53",
        "dhcp_boot": "pxelinux.0",
        "dhcp_server": "10.0.10.5",
        "dhcp_options": "42,10.0.10.1\n119,home.arpa",
    }
    h = {**NONE, "dhcp_lease": "infinite", "dhcp_options": "3\n42,10.0.10.2", "dhcp_boot": "ipxe.efi"}
    assert dhcp_extras(h, subnet) == {
        "leasetime": "infinite",
        "options": "3 6,10.0.10.53 42,10.0.10.2 119,home.arpa",  # no gateway: the host's own 3
        "boot": "ipxe.efi,10.0.10.5",
    }
    assert dhcp_extras(NONE, NONE) == {"leasetime": "", "options": "", "boot": ""}
    assert dhcp_rows(h, subnet) == [
        ("Lease time", "infinite", False),
        ("Gateway", "none", False),
        ("DNS servers", "10.0.10.53", True),
        ("Option 42", "10.0.10.2", False),
        ("Option 119", "home.arpa", True),
        ("Boot file", "ipxe.efi", False),
        ("Boot server", "10.0.10.5", True),
    ]


def test_only_reservations_carry_options_to_the_router():
    subnets = {1: {**SERVERS, **NONE, "dhcp_lease": "12h"}}
    hosts = [
        {"hostname": "nas", "ip": "10.0.10.10", "type": "static", "subnet_id": 1},
        {"hostname": "pxe", "ip": "10.0.10.30", "mac": "9c:6b:00:00:00:30", "type": "reservation", "subnet_id": 1},
    ]
    assert desired_entries(hosts, "home.arpa", subnets) == [
        Entry("dns", "nas.home.arpa", "10.0.10.10"),
        Entry("reservation", "pxe", "10.0.10.30", "9c:6b:00:00:00:30", leasetime="12h"),
    ]


PXE = Entry(
    "reservation",
    "pxe-box",
    "10.0.10.30",
    "9c:6b:00:00:00:30",
    leasetime="12h",
    options="3,10.0.10.254 6,10.0.10.53,1.1.1.1",
    boot="pxelinux.0,10.0.10.5",
)
CAM = Entry("reservation", "cam", "10.0.40.11", "aa:bb:cc:00:00:02")


def test_options_go_in_the_host_section_and_the_boot_file_in_a_boot_section():
    router = FakeRouter()
    ad = ow.OpenWrtAdapter(router)
    steps = ad.apply(ad.read(), [CAM, PXE], [], dry_run=False)
    assert steps[-1] == "Checked the router matches the inventory"  # read back, the entries are the same
    assert router.sections["ipm_pxe_box"] == {
        ".type": "host",
        "name": "pxe-box",
        "mac": "9c:6b:00:00:00:30",
        "ip": "10.0.10.30",
        "dns": "1",
        "leasetime": "12h",
        "networkid": "ipm_pxe_box",
        "dhcp_option": ["3,10.0.10.254", "6,10.0.10.53,1.1.1.1"],
    }
    assert router.sections["ipm_pxe_box_PXE"] == {
        ".type": "boot",
        "networkid": "ipm_pxe_box",
        "filename": "pxelinux.0",
        "servername": "10.0.10.5",
        "serveraddress": "10.0.10.5",
    }
    assert "networkid" not in router.sections["ipm_cam"]  # a reservation without options is as before
    assert "\tlist dhcp_option '3,10.0.10.254'\n" in ad.render([PXE])
    assert "config boot 'ipm_pxe_box_PXE'\n\toption networkid 'ipm_pxe_box'\n" in ad.render([PXE])
    assert ow.batch(ad.read(), [CAM, PXE], [], commit=True) == ("commit dhcp\n", 0)


def test_a_boot_file_on_the_router_itself_has_no_server():
    router = FakeRouter()
    ad = ow.OpenWrtAdapter(router)
    ad.apply(ad.read(), [Entry("reservation", "pxe", "10.0.10.30", "9c:6b:00:00:00:30", boot="ipxe.efi")], [], False)
    assert router.sections["ipm_pxe"]["networkid"] == "ipm_pxe" and "dhcp_option" not in router.sections["ipm_pxe"]
    assert router.sections["ipm_pxe_PXE"] == {".type": "boot", "networkid": "ipm_pxe", "filename": "ipxe.efi"}


@pytest.mark.parametrize(
    ("after", "left"),
    [
        (replace(PXE, boot=""), {"ipm_pxe_box"}),
        (Entry("dns", "pxe-box.home.arpa", "10.0.10.30"), {"ipm_pxe_box"}),
        (None, set()),
    ],
)
def test_the_boot_section_goes_with_its_reservation(after, left):
    router = FakeRouter()
    ad = ow.OpenWrtAdapter(router)
    ad.apply(ad.read(), [PXE], [], dry_run=False)
    ad.apply(ad.read(), [after] if after else [], [], dry_run=False)
    assert set(router.sections) == left


def test_a_boot_section_left_without_its_reservation_is_deleted():
    router = FakeRouter({"ipm_old_PXE": {".type": "boot", "networkid": "ipm_old", "filename": "x.efi"}})
    ad = ow.OpenWrtAdapter(router)
    assert ad.read().entries == []
    ad.apply(ad.read(), [CAM], [], dry_run=False)
    assert set(router.sections) == {"ipm_cam"}


def test_values_that_would_break_the_router_config_are_refused():
    bad = Entry("reservation", "pxe", "10.0.10.30", "9c:6b:00:00:00:30", options="42,a'b")
    with pytest.raises(AdapterError, match="unexpected characters"):
        ow.batch(ow.OpenWrtAdapter(FakeRouter()).read(), [bad], [], commit=True)


def test_over_ubus_a_list_option_is_sent_as_an_array():
    fake = FakeUbus()
    ad = ow.OpenWrtUbusAdapter(fake)
    ad.apply(ad.read(), [PXE], [], dry_run=False)
    adds = {p["name"]: p["values"] for o, m, p in fake.calls if (o, m) == ("uci", "add")}
    assert adds["ipm_pxe_box"]["dhcp_option"] == ["3,10.0.10.254", "6,10.0.10.53,1.1.1.1"]
    assert adds["ipm_pxe_box_PXE"]["filename"] == "pxelinux.0"
    assert ad.read().entries == [PXE]


def test_an_option_named_with_a_plus_reaches_the_router():
    router = FakeRouter()
    ad = ow.OpenWrtAdapter(router)
    nis = Entry("reservation", "pxe", "10.0.10.30", "9c:6b:00:00:00:30", options="option:nis+-server,10.0.10.7")
    ad.apply(ad.read(), [nis], [], dry_run=False)
    assert router.sections["ipm_pxe"]["dhcp_option"] == ["option:nis+-server,10.0.10.7"]


def test_a_single_option_read_back_over_ssh_is_still_a_list():
    router = FakeRouter()
    ad = ow.OpenWrtAdapter(router)
    one = Entry("reservation", "pxe", "10.0.10.30", "9c:6b:00:00:00:30", options="42,10.0.10.1")
    ad.apply(ad.read(), [one], [], dry_run=False)
    assert router.sections["ipm_pxe"]["dhcp_option"] == ["42,10.0.10.1"]
    assert ad.read().entries == [one]


def test_host_form_and_page(client, inv, servers):
    sid = servers["id"]
    r = client.post(
        f"/subnets/{sid}/edit",
        {**{k: servers[k] or "" for k in ("name", "cidr", "vlan", "gateway", "dhcp_start", "dhcp_end")}}
        | {"dhcp_dns": "10.0.10.53", "dhcp_server": "10.0.10.5", "dhcp_boot": "pxelinux.0"},
    )
    assert r.status_code == 302, r.get_data(as_text=True)
    form = {"hostname": "pxe", "subnet_id": sid, "ip": "10.0.10.30", "type": "reservation", "mac": "9c:6b:00:00:00:30"}
    r = client.post("/hosts/new", form | {"dhcp_lease": "45m", "dhcp_options": "42,10.0.10.1"})
    assert r.status_code == 302, r.get_data(as_text=True)
    h = inv.hosts()[0]
    assert (h["dhcp_lease"], h["dhcp_options"]) == ("45m", "42,10.0.10.1")
    page = client.get(f"/hosts/{h['id']}").get_data(as_text=True)
    assert "DHCP options" in page and "pxelinux.0" in page and "from Servers" in page
    assert 'name="dhcp_lease" value="45m"' in client.get(f"/hosts/{h['id']}/edit").get_data(as_text=True)
    r = client.post("/hosts/new", form | {"hostname": "bad", "ip": "10.0.10.31", "dhcp_lease": "x"})
    assert r.status_code == 422 and "Enter a lease time" in r.get_data(as_text=True)


def test_the_sync_page_shows_a_changed_option(client, inv, servers, settings, router):
    form = {"hostname": "pxe", "subnet_id": servers["id"], "ip": "10.0.10.30", "type": "reservation"}
    host, _ = inv.save_host(form | {"mac": "9c:6b:00:00:00:30"})
    Syncer(inv.con, settings, ow.OpenWrtAdapter(router)).run("admin", dry_run=False)
    inv.save_host({**host, "dhcp_lease": "12h"}, host["id"])
    page = client.get("/sync").get_data(as_text=True)
    assert "lease 12h" in page and "option leasetime" in page


def test_api_reads_and_writes_the_options(client, servers):
    body = {"hostname": "pxe", "subnet_id": servers["id"], "ip": "10.0.10.30", "type": "reservation"}
    body |= {"mac": "9c:6b:00:00:00:30", "dhcp_dns": ["1.1.1.1", "9.9.9.9"], "dhcp_options": ["42,10.0.10.1", "3"]}
    r = client.c.post("/api/v1/hosts", json=body, headers={"X-CSRF-Token": client.token})
    assert r.status_code == 201, r.get_json()
    h = r.get_json()["host"]
    assert h["dhcp_dns"] == ["1.1.1.1", "9.9.9.9"] and h["dhcp_options"] == ["42,10.0.10.1", "3"]
    r = client.c.patch(f"/api/v1/hosts/{h['id']}", json={"dhcp_lease": "1d"}, headers={"X-CSRF-Token": client.token})
    assert r.get_json()["host"]["dhcp_options"] == ["42,10.0.10.1", "3"]  # kept
    assert json.loads(client.get("/api/v1/openapi.json").data)["components"]["schemas"]["Host"]["properties"][
        "dhcp_options"
    ]


def test_the_git_export_keeps_them(inv, servers):
    import yaml

    from ip_manager.export import inventory_yaml

    form = {"hostname": "pxe", "subnet_id": servers["id"], "ip": "10.0.10.30", "type": "reservation"}
    inv.save_host(form | {"mac": "9c:6b:00:00:00:30", "dhcp_options": "42,10.0.10.1\n3"})
    exported = yaml.safe_load(inventory_yaml(inv, "home.arpa"))["hosts"][0]
    assert exported["dhcp_options"] == ["42,10.0.10.1", "3"] and "dhcp_lease" not in exported
