from pathlib import Path

from ip_manager import netbox
from ip_manager.inventory import Inventory

FIX = Path(__file__).parent / "fixtures" / "netbox"


def files():
    return {
        k: (FIX / f).read_text()
        for k, f in (
            ("prefixes", "prefixes.csv"),
            ("ranges", "ip-ranges.csv"),
            ("addresses", "ip-addresses.csv"),
        )
    }


def test_full_import(con):
    rep = netbox.run(con, **files())
    inv = Inventory(con)
    subnets = {s["name"]: s for s in inv.subnets()}
    assert set(subnets) == {"Servers", "Cameras", "Overlapping"}  # 10.0.10.0/25 sits inside Servers
    assert subnets["Servers"]["vlan"] == 10 and subnets["Cameras"]["vlan"] == 40
    # the range's /24 mask puts the pool on Servers, not on the /25 inside it
    assert (subnets["Servers"]["dhcp_start"], subnets["Servers"]["dhcp_end"]) == (
        "10.0.10.200",
        "10.0.10.249",
    )
    assert rep["prefixes"].skipped == [
        "row 4: status Deprecated",
        "row 6 (10.0.40.0/24): There is already a subnet with this CIDR: Cameras.",
    ]
    assert rep["ranges"].skipped == ["row 4 (192.168.5.10-192.168.5.20): no subnet contains it"]

    hosts = {h["hostname"]: h for h in inv.hosts()}
    assert set(hosts) == {"nas", "jellyfin", "cam-garage"}
    assert hosts["nas"]["type"] == "static" and hosts["nas"]["tags"] == "storage,backup"
    assert hosts["nas"]["notes"] == "Synology in the rack" and hosts["nas"]["source"] == "import"
    assert hosts["jellyfin"]["type"] == "reservation" and hosts["jellyfin"]["mac"] == "bc:24:11:00:00:01"
    assert hosts["nas"]["subnet_id"] == subnets["Servers"]["id"]  # its /24 mask names Servers, not the /25 inside
    skipped = rep["addresses"].skipped
    assert any("in-pool" in s and "DHCP pool" in s for s in skipped)
    assert any("no DNS name" in s for s in skipped)
    assert any("no subnet contains it" in s for s in skipped)
    assert "row 8: status deprecated" in skipped
    assert any("nas2" in s and "already belongs to nas" in s for s in skipped)


def test_dry_run_saves_nothing(con):
    rep = netbox.run(con, dry_run=True, **files())
    assert len(rep["addresses"].created) == 3
    assert Inventory(con).subnets() == [] and Inventory(con).hosts() == []


def test_table_export_headers_work(con):
    netbox.run(con, prefixes="Prefix,VLAN,Description\n10.1.0.0/24,VLAN 5,Lab\n")
    netbox.run(con, addresses="IP Address,DNS Name,MAC Address\n10.1.0.9/24,printer.lan,00:11:22:33:44:55\n")
    (h,) = Inventory(con).hosts()
    assert (h["hostname"], h["mac"], h["type"]) == ("printer", "00:11:22:33:44:55", "reservation")


def test_aliases_come_from_a_custom_field_column(con):
    netbox.run(con, prefixes="Prefix,Description\n10.1.0.0/24,Lab\n")
    rep = netbox.run(
        con,
        addresses="address,dns_name,cf_dns_aliases\n"
        '10.1.0.9/24,nas.lan,"media.home.arpa, tv, Media.lan"\n'
        '10.1.0.10/24,web.lan,"nas.lan, docs, web, bad_name!"\n',
    )
    hosts = {h["hostname"]: h["aliases"] for h in Inventory(con).hosts()}
    assert hosts == {"nas": "media,tv", "web": "docs,bad-name"}  # full names keep their first label, as dns_name
    assert rep["addresses"].created == ["nas 10.1.0.9", "web 10.1.0.10"]
    assert rep["addresses"].skipped == [  # a bad alias is left out, not the host
        "row 3 (web 10.1.0.10): alias left out: nas is already a host.",
        "row 3 (web 10.1.0.10): alias left out: web is already this host's name.",
    ]


def test_aliases_of_an_address_in_a_nested_prefix(con):
    netbox.run(con, prefixes="Prefix,Description\n10.1.0.0/16,Lab\n10.1.9.0/24,Rack\n")
    rows = 'address,dns_name,cf_dns_aliases\n10.1.9.5/24,db.lan,"sql"\n10.1.9.6/16,app.lan,"sql, web"\n'
    netbox.run(con, addresses=rows)
    inv = Inventory(con)
    subnets = {s["id"]: s["name"] for s in inv.subnets()}
    hosts = {h["hostname"]: (subnets[h["subnet_id"]], h["aliases"]) for h in inv.hosts()}
    assert hosts == {"db": ("Rack", "sql"), "app": ("Lab", "web")}  # aliases clash across nested subnets too
