import itertools
import math
import re
import time

import pytest

from ip_manager import sources, topology
from ip_manager import telemetry as tm
from ip_manager.inbox import scan
from ip_manager.sources import Device, Report

SERVERS = {"id": 1, "name": "Servers", "cidr": "10.0.10.0/24", "vlan": 10}
PVE_MAC = "aa:bb:cc:00:00:02"
IOT = {"id": 2, "name": "IoT", "cidr": "10.0.40.0/24", "vlan": None}


def host(i, name, ip, subnet=1, mac="", ref="", online=False, last_seen=None, ping=0):
    return {
        "id": i,
        "hostname": name,
        "ip": ip,
        "subnet_id": subnet,
        "mac": mac,
        "source_ref": ref,
        "online": online,
        "last_seen": last_seen,
        "check_ping": ping,
        "check_ports": "",
    }


HOSTS = [
    host(1, "pve1", "10.0.10.2", online=True),
    host(2, "media", "10.0.10.21", ref="proxmox:qemu/101", online=True),  # on pve1, same subnet: nested
    host(3, "cam", "10.0.40.11", 2, ref="proxmox:lxc/120"),  # on pve1, other subnet: a dotted line
    host(4, "wiki", "10.0.10.30", ref="proxmox:lxc/131"),  # on pve2, which is not a host
    host(5, "phone", "10.0.40.20", 2, mac="16:1f:0c:cf:5f:79", last_seen="2026-01-01T00:00:00+00:00"),
    host(6, "nas", "10.0.10.10", ping=1),
]
RUNS_ON = {"proxmox:qemu/101": "pve1", "proxmox:lxc/120": "pve1", "proxmox:lxc/131": "pve2"}
CLIENTS = {
    "16:1f:0c:cf:5f:79": {
        "ifname": "phy1-ap0",
        "radio": "phy1",
        "ssid": "Home",
        "band": "5 GHz",
        "channel": 36,
        "signal": -60,
    },
    "02:00:00:00:00:99": {
        "ifname": "phy1-ap0",
        "radio": "phy1",
        "ssid": "Home",
        "band": "5 GHz",
        "channel": 36,
        "signal": -80,
    },
}


def build(**kw):
    args = {
        "router": ("router", "192.0.2.1"),
        "subnets": [SERVERS, IOT],
        "hosts": HOSTS,
        "checks": {6: {"up": 0}},
        "clients": CLIENTS,
        "runs_on": RUNS_ON,
        "traffic": {},
        "rates": {},
    } | kw
    return topology.build(**args)


def titles(nodes):
    return [n.title for n in nodes]


def test_hosts_sit_in_their_subnet_and_guests_under_their_node():
    m = build()
    servers, iot, pve2, ap = m.root.children
    assert titles(m.root.children) == ["Servers", "IoT", "pve2", "Home"]
    assert (servers.sub, iot.sub, pve2.kind, ap.kind) == ("VLAN 10 · 10.0.10.0/24", "10.0.40.0/24", "pve", "wifi")
    assert titles(servers.children) == ["pve1", "nas", "wiki"]  # by IP
    pve1 = servers.children[0]
    assert titles(pve1.children) == ["media"] and pve1.children[0].guest
    assert titles(iot.children) == ["cam", "phone"]
    # The lines that are not part of the tree: pve1 to its guest in IoT, pve2 to its guest, the access point
    # to the one client that is a host (the other is unknown).
    assert titles(pve1.linked) == ["cam"] and titles(pve2.linked) == ["wiki"] and titles(ap.linked) == ["phone"]
    assert ap.sub == "5 GHz · 2 devices"
    kinds = [e.kind for e in m.edges]
    assert kinds.count("vm") == 2 and kinds.count("wifi") == 1


def test_a_nested_proxmox_node_is_linked_not_nested():
    """A guest that is a Proxmox node itself does not take guests under it, so the tree cannot loop."""
    hosts = [host(1, "pve1", "10.0.10.2"), host(2, "pve-lab", "10.0.10.3", ref="proxmox:qemu/1")]
    hosts.append(host(3, "inner", "10.0.10.4", ref="proxmox:qemu/2"))
    m = build(hosts=hosts, runs_on={"proxmox:qemu/1": "pve1", "proxmox:qemu/2": "pve-lab"}, clients={})
    servers = m.root.children[0]
    pve1, inner = servers.children
    assert titles(servers.children) == ["pve1", "inner"] and titles(pve1.children) == ["pve-lab"]
    assert titles(pve1.children[0].linked) == ["inner"] and len(m.root.children) == 2  # no extra node
    # A guest named like its own node is not joined to itself.
    m = build(hosts=[host(1, "pve1", "10.0.10.2", ref="proxmox:qemu/1")], runs_on={"proxmox:qemu/1": "pve1"})
    assert titles(m.root.children[2].linked) == ["pve1"] and m.root.children[2].kind == "pve"


def label(n):
    """The box of a node's address lines: 11 px monospace, 6.6 px a character (see topology.html)."""
    lines = n.sub.split(" · ")
    half = 3.3 * max(map(len, lines))
    return n.x - half, n.y + n.r + 18, n.x + half, n.y + n.r + 18 + 13 * len(lines)


def overlap(a, b):
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


@pytest.mark.parametrize("sizes", [(1,), (3, 1), (14, 5, 2), (30, 15, 1), (120, 41, 8, 3)])
def test_layout_keeps_every_node_clear_of_the_others(sizes):
    subnets = [
        {"id": k, "name": f"n{k}", "cidr": f"192.168.{100 + k}.0/24", "vlan": 100 + k} for k in range(len(sizes))
    ]
    hosts = [
        host(
            k * 1000 + i,
            f"h{k}-{i}",
            f"192.168.{100 + k}.{100 + i}",
            k,
            ref=f"proxmox:qemu/{k}{i}" if 0 < i < size // 3 else "",
        )
        for k, size in enumerate(sizes)
        for i in range(size)
    ]
    runs_on = {h["source_ref"]: f"h{h['subnet_id']}-0" for h in hosts if h["source_ref"]}  # a third are guests
    m = build(subnets=subnets, hosts=hosts, runs_on=runs_on, clients={})
    assert len(m.nodes) == 1 + len(sizes) + sum(sizes)
    for a, b in itertools.combinations(m.nodes, 2):
        assert math.dist((a.x, a.y), (b.x, b.y)) > 1.8 * topology.ROOM, (a.title, b.title)
        assert not overlap(label(a), label(b)), (a.title, b.title)
    for n in m.nodes:
        for at, size in ((n.x, m.width), (n.y, m.height)):
            assert topology.ROOM - 0.01 <= at <= size - topology.ROOM + 0.01
    assert len(m.edges) == len(m.nodes) - 1  # one arrow per node but the router


def test_layout_leaves_a_margin_between_staggered_hosts_and_a_subnet_beside_them():
    subnets = [
        {"id": k, "name": f"n{k}", "cidr": c, "vlan": None}
        for k, c in enumerate(("10.0.0.0/16", "10.0.1.0/24", "10.0.2.0/24"))
    ]
    hosts = [
        host(k * 100 + i, f"h{k}-{i}", f"10.0.{k}.{i + 1}", k) for k, n in enumerate((22, 3, 31)) for i in range(n)
    ]
    m = build(subnets=subnets, hosts=hosts, runs_on={}, clients={})
    assert min(math.dist((a.x, a.y), (b.x, b.y)) for a, b in itertools.combinations(m.nodes, 2)) > 1.8 * topology.ROOM


def test_an_arrow_runs_along_its_line_the_way_most_traffic_goes():
    m = build(rates={6: (8e6, 1e6), 4: (1e3, 5e3)})  # nas downloads, wiki uploads
    to = {e.b.title: e for e in m.edges if e.kind == "tree"}

    def ends(e):
        x, y, deg = map(float, re.fullmatch(r"translate\((\S+) (\S+)\) rotate\((\S+)\)", e.transform).groups())
        turn = math.radians(deg)
        return (x, y), (x + e.length * math.cos(turn), y + e.length * math.sin(turn))

    for title, down in (("nas", True), ("wiki", False)):
        e = to[title]
        start, end = (e.a, e.b) if down else (e.b, e.a)
        assert ends(e)[0] == pytest.approx((start.x, start.y), abs=0.5)
        assert ends(e)[1] == pytest.approx((end.x, end.y), abs=0.5)
    assert all(int(x) + topology.ARROW <= to["nas"].length for x in re.findall(r"M(\d+)", to["nas"].arrows))


def test_a_line_carries_the_traffic_of_everything_behind_it():
    m = build(rates={2: (4e6, 1e6), 1: (1e6, 0), 3: (500, 0)})  # media runs on pve1, which is in Servers
    to = {e.b.title: e for e in m.edges if e.kind == "tree"}
    assert [(to[t].b.down, to[t].b.up) for t in ("media", "pve1", "Servers", "IoT")] == [
        (4e6, 1e6),
        (5e6, 1e6),
        (5e6, 1e6),
        (500, 0),
    ]
    assert (m.root.down, m.root.up) == (5_000_500, 1e6)
    assert to["nas"].flow == 0 < to["IoT"].flow < to["media"].flow < to["Servers"].flow


def test_flow_is_a_fixed_log_scale():
    assert [topology.flow(n) for n in (0, 1, 1e3, 1e6, 1e8, 1e9, 1e11)] == [0, 0.05, 0.05, 0.5, 0.83, 1, 1]


def test_a_subnet_inside_another_sits_under_it():
    low = {"id": 3, "name": "Low", "cidr": "10.0.10.0/26", "vlan": None}
    lab = {"id": 4, "name": "Lab", "cidr": "10.0.10.0/28", "vlan": None}
    hosts = [host(1, "nas", "10.0.10.30"), host(2, "pi", "10.0.10.5", 4), host(3, "pc", "10.0.10.20", 3)]
    m = build(subnets=[SERVERS, low, lab, IOT], hosts=hosts, clients={}, runs_on={})
    servers, iot = m.root.children
    assert titles(m.root.children) == ["Servers", "IoT"] and titles(servers.children) == ["Low", "nas"]
    low_node = servers.children[0]
    assert titles(low_node.children) == ["Lab", "pc"] and titles(low_node.children[0].children) == ["pi"]
    assert len(m.edges) == len(m.nodes) - 1  # still one tree


def test_an_empty_network_is_only_the_router():
    m = build(subnets=[], hosts=[], clients={}, runs_on={})
    assert m.nodes == [m.root] and m.edges == [] and m.height == 2 * topology.ROOM


@pytest.mark.parametrize(
    ("h", "check", "expected"),
    [
        (host(1, "a", "10.0.10.1", ping=1), {"up": 1}, "up"),
        (host(1, "a", "10.0.10.1", ping=1, online=True), {"up": 0}, "down"),  # the check wins over the router
        (host(1, "a", "10.0.10.1", ping=1, online=True), {"up": None}, "up"),
        (host(1, "a", "10.0.10.1", ping=1), None, "unknown"),
        (host(1, "a", "10.0.10.1"), {"up": 0}, "unknown"),  # a leftover state without a check counts for nothing
        (host(1, "a", "10.0.10.1", online=True), None, "up"),
        (host(1, "a", "10.0.10.1", last_seen="2026-01-01T00:00:00+00:00"), None, "offline"),
    ],
)
def test_state(h, check, expected):
    assert topology.state(h, check) == expected


def test_heat_is_a_log_scale_up_to_the_busiest():
    assert [topology.heat(n, 10**9) for n in (0, 1, 10**5, 5 * 10**6, 5 * 10**7, 2 * 10**8, 10**9)] == [
        0,
        1,
        1,
        2,
        3,
        4,
        4,
    ]
    assert topology.heat(5, 0) == 0
    m = build(traffic={1: 10**9, 2: 10**3})
    by_title = {n.title: n.heat for n in m.nodes if n.kind == "host"}
    assert (by_title["pve1"], by_title["media"], by_title["nas"]) == (4, 1, 0)


def test_the_proxmox_scan_keeps_the_node_of_each_guest(con, settings, monkeypatch):
    class Fake(sources.Source):
        def scan(self):
            return Report(
                [Device("qemu/101", "bc:24:11:aa:00:01", "10.0.10.21", "media")], runs_on={"qemu/101": "pve1"}
            )

    kind = sources.Kind("Proxmox", lambda s: True, lambda s, a: Fake(), "proxmox.interval", tracks_removal=True)
    monkeypatch.setitem(sources.SOURCES, "proxmox", kind)
    assert scan(con, settings, only="proxmox")["proxmox"]["ok"]
    assert settings.state("runs_on.proxmox") == {"qemu/101": "pve1"}


@pytest.fixture
def lab(inv, servers, settings):
    pve, _ = inv.save_host(
        {"hostname": "pve1", "subnet_id": servers["id"], "ip": "10.0.10.2", "type": "static", "mac": PVE_MAC}
    )
    media, _ = inv.save_host(
        {"hostname": "media", "subnet_id": servers["id"], "ip": "10.0.10.21", "type": "static"},
        source="proxmox",
        source_ref="proxmox:qemu/101",
    )
    settings.set_state("runs_on.proxmox", {"qemu/101": "pve1"})
    return pve, media


def text(r):
    return r.get_data(as_text=True)


def test_map_page_draws_and_links_every_node(client, lab, servers):
    pve, media = lab
    page = text(client.get("/map"))
    assert 'class="topo-svg by-state"' in page
    assert f'href="/hosts/{media["id"]}"' in page and f'href="/subnets/{servers["id"]}"' in page
    assert 'aria-label="media, 10.0.10.21, Not seen yet, Proxmox guest"' in page
    assert "Traffic, 24 h" not in page  # telemetry is off
    assert 'class="topo-svg by-state"' in text(client.get("/map?color=traffic"))
    assert "Show as a list" in page and "Read Wi-Fi clients" in page
    assert 'href="/map"' in text(client.get("/")) and 'href="/map"' in text(client.get("/subnets"))


def test_map_colours_hosts_by_traffic_while_telemetry_is_on(client, con, lab, settings):
    pve, _ = lab
    settings.set("telemetry.enabled", True)
    t = time.time() - 1800
    with con:
        tm.store(con, {PVE_MAC: ("10.0.10.2", 2_000_000_000, 1_000_000_000)}, t, t + 60)
    page = text(client.get("/map?color=traffic"))
    assert 'class="topo-svg by-traffic"' in page and "Traffic, 24 h" in page
    node = re.search(rf'<a class="([^"]+)" data-live="host-{pve["id"]}"[^>]* href="/hosts/{pve["id"]}"', page)
    assert node[1].endswith("heat-4")


def test_map_arrows_follow_the_last_reading(client, lab, servers, settings):
    pve, media = lab

    def arrow(page, node):
        return re.search(
            rf'class="topo-edge is-tree( has-flow)?" data-live="to-{node}".*?--flow:([\d.]+)', page
        ).groups()

    page = text(client.get("/map"))
    assert "data-refresh" not in page and arrow(page, f"host-{pve['id']}") == (None, "0")  # telemetry is off
    settings.set("telemetry.enabled", True)
    now = time.time()
    moved = {PVE_MAC: ("10.0.10.2", 7_500_000, 750_000)}
    settings.set_state("telemetry.latest", {"at": now, "from": now - 60, "moved": moved})
    page = text(client.get("/map"))
    assert 'data-refresh="60"' in page and "pve1, 10.0.10.2, Not seen yet, 1.0 Mbit/s down, 100.0 kbit/s up" in page
    assert arrow(page, f"host-{pve['id']}") == arrow(page, f"subnet-{servers['id']}") == (" has-flow", "0.51")
    assert arrow(page, f"host-{media['id']}") == (None, "0")


def test_map_without_subnets_says_what_to_do(client):
    assert "Nothing to map yet" in text(client.get("/map"))
