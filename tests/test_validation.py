from ip_manager import validation as val

SERVERS = {
    "id": 1,
    "name": "Servers",
    "cidr": "10.0.10.0/24",
    "gateway": "10.0.10.1",
    "dhcp_start": "10.0.10.200",
    "dhcp_end": "10.0.10.249",
}
NAS = {"id": 7, "hostname": "nas", "ip": "10.0.10.10", "mac": "9c:6b:00:1f:a2:4e"}


def host(**kw):
    form = {"hostname": "web", "subnet_id": 1, "ip": "10.0.10.20", "type": "static", "mac": ""}
    form.update(kw)
    return val.validate_host(form, {1: SERVERS}, [NAS])


def messages(problems, field=None):
    return [p.message for p in problems if field is None or p.field == field]


def test_valid_static_host():
    values, problems = host()
    assert problems == []
    assert values["mac"] is None and values["ip"] == "10.0.10.20"


def test_hostname_rules_and_suggestion():
    _, p = host(hostname="Media Server")
    assert messages(p, "hostname") == ["Use lowercase letters, digits and hyphens only."]
    assert p[0].fix_value == "media-server"
    for bad in ("-web", "web-", "a" * 64, "web_1", "web.lan"):
        assert val.errors(host(hostname=bad)[1]), bad


def test_duplicate_hostname_ip_and_mac():
    _, p = host(hostname="nas")
    assert "nas is already a host." in messages(p, "hostname")
    _, p = host(ip="10.0.10.10")
    assert messages(p, "ip") == ["10.0.10.10 already belongs to nas."]
    assert p[0].fix_value == "10.0.10.2"
    _, p = host(type="reservation", mac="9C-6B-00-1F-A2-4E")
    assert messages(p, "mac") == ["Already used by nas (10.0.10.10)."]


def test_ip_outside_subnet_system_and_pool():
    assert messages(host(ip="10.0.20.5")[1]) == ["10.0.20.5 is outside Servers (10.0.10.0/24)."]
    assert messages(host(ip="10.0.10.0")[1]) == ["10.0.10.0 is the network address of Servers."]
    assert messages(host(ip="10.0.10.255")[1]) == ["10.0.10.255 is the broadcast address of Servers."]
    assert messages(host(ip="10.0.10.1")[1]) == ["10.0.10.1 is the gateway address of Servers."]
    # static IPs and reservations both stay out of the pool
    for t, mac in (("static", ""), ("reservation", "02:00:00:00:00:01")):
        p = val.errors(host(ip="10.0.10.214", type=t, mac=mac)[1])
        assert [x.message for x in p] == [
            "Inside the DHCP pool (.200–.249). The router could hand this address to another device."
        ]


def test_reservation_needs_mac_and_warns_on_random_mac():
    assert messages(host(type="reservation")[1]) == ["A reservation needs a MAC address."]
    values, p = host(type="reservation", mac="DA:A1:19:00:00:01")
    assert values["mac"] == "da:a1:19:00:00:01"
    assert len(p) == 1 and p[0].warning and not val.errors(p)
    assert messages(host(mac="zz:00")[1]) == ["Not a MAC address. Use the form aa:bb:cc:dd:ee:ff."]


def test_mac_formats():
    assert val.normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert val.normalize_mac("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"
    assert val.normalize_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff"
    assert val.normalize_mac("aa:bb:cc:dd:ee") is None


def test_next_free_skips_system_pool_and_used_and_wraps():
    used = ["10.0.10.2", "10.0.10.3"]
    assert val.next_free(SERVERS, used) == "10.0.10.4"
    assert val.next_free(SERVERS, used, after="10.0.10.4") == "10.0.10.5"
    assert val.next_free(SERVERS, used, after="10.0.10.199") == "10.0.10.250"
    assert val.next_free(SERVERS, used, after="10.0.10.254") == "10.0.10.4"
    full = {"cidr": "10.0.0.0/30", "gateway": "10.0.0.1", "dhcp_start": "", "dhcp_end": ""}
    assert val.next_free(full, ["10.0.0.2"]) is None


def test_tags_are_cleaned():
    assert host(tags="Media, proxmox,,media , a b")[0]["tags"] == "media,proxmox,a-b"


def subnet(**kw):
    form = {
        "name": "IoT",
        "cidr": "10.0.30.0/24",
        "gateway": "10.0.30.1",
        "dhcp_start": "10.0.30.100",
        "dhcp_end": "10.0.30.199",
        "vlan": "30",
    }
    form.update(kw)
    return val.validate_subnet(form, [SERVERS])


def test_valid_subnet():
    v, p = subnet()
    assert p == [] and v["vlan"] == 30


def test_subnet_rules():
    assert subnet(name="servers")[1][0].message == "There is already a subnet called servers."
    p = subnet(cidr="10.0.30.5/24")[1]
    assert p[0].fix_value == "10.0.30.0/24"
    assert "Overlaps Servers (10.0.10.0/24)." in messages(
        subnet(cidr="10.0.0.0/16", gateway="", dhcp_start="", dhcp_end="")[1]
    )
    assert messages(subnet(cidr="fd00::/64", gateway="", dhcp_start="", dhcp_end="")[1]) == [
        "Only IPv4 subnets are supported."
    ]
    assert messages(subnet(vlan="5000")[1]) == ["A VLAN ID is a number from 1 to 4094."]
    assert messages(subnet(gateway="10.0.31.1")[1]) == ["10.0.31.1 is outside 10.0.30.0/24."]
    assert messages(subnet(dhcp_end="")[1]) == ["Give both ends of the DHCP pool, or neither."]
    assert messages(subnet(dhcp_start="10.0.30.150", dhcp_end="10.0.30.120")[1]) == ["The pool ends before it starts."]
    assert messages(subnet(gateway="10.0.30.150")[1]) == ["The gateway is inside the DHCP pool."]


def test_subnet_edit_keeps_existing_hosts_valid():
    hosts = [{"hostname": "nas", "ip": "10.0.30.10"}, {"hostname": "tv", "ip": "10.0.30.120"}]
    p = val.validate_subnet(
        {**subnet()[0], "cidr": "10.0.30.0/28", "dhcp_start": "", "dhcp_end": "", "gateway": ""}, [], hosts
    )[1]
    assert messages(p) == ["1 host(s) would end up outside the subnet: tv."]
    p = val.validate_subnet(subnet()[0] | {"vlan": "30"}, [], hosts)[1]
    assert messages(p) == ["1 host(s) would be inside the pool: tv."]


def test_aliases_are_cleaned_and_must_not_clash_with_any_name():
    values, problems = host(aliases="Wiki, docs  wiki")
    assert problems == [] and values["aliases"] == "wiki,docs"
    _, problems = host(aliases="web, nas, bad_name")
    assert messages(problems, "aliases") == [
        "web is already this host's name.",
        "nas is already a host.",
        "“bad_name” is not a valid name. Use letters, digits and hyphens, no domain.",
    ]
    nas = {**NAS, "aliases": "files,media"}
    form = {"hostname": "web", "subnet_id": 1, "ip": "10.0.10.20", "type": "static", "aliases": "media"}
    _, problems = val.validate_host(form, {1: SERVERS}, [nas])
    assert messages(problems) == ["media is already an alias of nas."]
    _, problems = val.validate_host({**form, "hostname": "files", "aliases": ""}, {1: SERVERS}, [nas])
    assert messages(problems) == ["files is already an alias of nas."]
