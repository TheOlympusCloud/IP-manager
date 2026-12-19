"""The network map: the router with its subnets, Wi-Fi access points and Proxmox nodes, the hosts in each
subnet, and the guests on each Proxmox node, laid out as a tree from left to right (see docs/topology.md).

``build`` only arranges what the pages already read, so the template just draws it. A Proxmox guest sits
under its node when the node is a host in the same subnet; otherwise a dotted line joins them. A dashed
line joins each access point to the hosts on it.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Mapping
from dataclasses import dataclass, field

from . import uptime
from . import validation as val
from .wifi import groups

W, H = 200, 38  # node size, px
COL = 248  # from one column's left edge to the next
ROW = 46  # from one leaf node's top to the next
GAP = 18  # extra space after each of the router's groups
BRACKET = 44  # how far a line between two nodes of one column bulges to the right
STATES = {"up": "Up", "down": "Down", "offline": "Offline", "unknown": "Not seen yet"}


@dataclass(eq=False)
class Node:
    kind: str  # router, subnet, host, wifi (an access point) or pve (a Proxmox node that is not a host)
    title: str
    sub: str = ""
    ref: int | None = None  # the host's or subnet's id
    state: str = ""  # hosts: a key of STATES
    heat: int = 0  # hosts: traffic in the last 24 hours, 0 (none) to 4 (near the busiest), see heat()
    guest: bool = False  # hosts: a Proxmox guest
    children: list[Node] = field(default_factory=list)
    linked: list[Node] = field(default_factory=list)  # the Wi-Fi clients or the guests a line joins it to
    x: float = 0
    y: float = 0


@dataclass
class Map:
    root: Node
    nodes: list[Node]  # every node, parents before their children
    edges: list[tuple[str, str]]  # (kind: tree, wifi or vm; SVG path)
    width: float
    height: float


def state(host: Mapping, check: Mapping | None) -> str:
    """Down only when its uptime check says so. Up when the check answers or the router heard from it
    lately (``online``, from inbox.mark_online)."""
    if uptime.checked(host) and check and check["up"] is not None:
        return "up" if check["up"] else "down"
    if host["online"]:
        return "up"
    return "offline" if host["last_seen"] else "unknown"


def heat(moved: int, busiest: int) -> int:
    """4 within a tenth of the busiest host, one step less for each further factor of ten, at least 1; 0 for
    none. Traffic spans many orders of magnitude, so a linear scale would leave all but one host pale."""
    if moved <= 0 or busiest <= 0:
        return 0
    return max(1, 4 - int(math.log10(busiest / moved)))


def build(
    router: tuple[str, str],
    subnets: list[dict],
    hosts: list[dict],
    checks: Mapping[int, Mapping],
    clients: Mapping[str, Mapping],
    runs_on: Mapping[str, str],
    traffic: Mapping[int, int],
) -> Map:
    """``router`` is (name, address); ``checks`` the uptime states by host id; ``clients`` the Wi-Fi clients by
    MAC; ``runs_on`` the Proxmox node of each guest by its hosts.source_ref; ``traffic`` bytes by host id."""
    root = Node("router", router[0], router[1] or "No router address")
    busiest = max(traffic.values(), default=0)
    hosts = sorted(hosts, key=lambda h: ipaddress.IPv4Address(h["ip"]))
    node_of: dict[int, Node] = {}
    for h in hosts:
        node_of[h["id"]] = Node(
            "host",
            h["hostname"],
            h["ip"],
            h["id"],
            state(h, checks.get(h["id"])),
            heat(traffic.get(h["id"], 0), busiest),
            h["source_ref"] in runs_on,
        )
    subnet_of = {s["id"]: Node("subnet", s["name"], _subnet_sub(s), s["id"]) for s in subnets}
    for s in subnets:  # a subnet inside another sits under the smallest one around it
        up = val.around(s, subnets)
        (subnet_of[up[0]["id"]] if up else root).children.append(subnet_of[s["id"]])
    # A Proxmox node is the host with its name. Guests go under it only when it is in their subnet and is
    # not a guest itself (nested virtualisation), so the tree cannot loop; otherwise a line joins them.
    by_name = {h["hostname"]: h for h in hosts}
    pve: dict[str, Node] = {}
    links: list[tuple[str, Node, Node]] = []
    for h in hosts:
        node, parent = node_of[h["id"]], subnet_of[h["subnet_id"]]
        name = runs_on.get(h["source_ref"])
        if name is not None:
            on = by_name.get(name.lower())
            on = None if on is h else on
            if on and on["subnet_id"] == h["subnet_id"] and on["source_ref"] not in runs_on:
                parent = node_of[on["id"]]
            else:
                if on:
                    src = node_of[on["id"]]
                else:
                    src = pve.setdefault(name, Node("pve", name, "Proxmox node"))
                links.append(("vm", src, node))
        parent.children.append(node)
    root.children += pve.values()
    host_by_mac = {h["mac"]: node_of[h["id"]] for h in hosts if h["mac"]}
    for g in groups(list(clients.values())):
        ap = Node("wifi", g["ssid"] or "Hidden network", _ap_sub(g))
        root.children.append(ap)
        for mac, c in clients.items():
            if c["ifname"] == g["ifname"] and mac in host_by_mac:
                links.append(("wifi", ap, host_by_mac[mac]))

    bottom = _place(root)
    nodes = list(_walk(root))
    edges = [("tree", _curve(p, c)) for p in nodes for c in p.children]
    for kind, a, b in links:
        a.linked.append(b)
        edges.append((kind, _curve(a, b)))
    right = max(n.x for n in nodes) + W + (BRACKET if links else 0)
    return Map(root, nodes, edges, right, bottom + H)


def _subnet_sub(s: Mapping) -> str:
    return f"VLAN {s['vlan']} · {s['cidr']}" if s["vlan"] is not None else s["cidr"]


def _ap_sub(g: Mapping) -> str:
    n = g["count"]
    return " · ".join(x for x in (g["band"], f"{n} device{'s' if n != 1 else ''}") if x)


def _place(root: Node) -> float:
    """Give every node its x (its depth) and y: a leaf takes the next row, a parent sits halfway between
    its first and last child. Returns the y of the lowest node."""
    cursor = [0.0]

    def place(n: Node, depth: int) -> None:
        n.x = depth * COL
        if not n.children:
            n.y = cursor[0]
            cursor[0] += ROW
            return
        for c in n.children:
            place(c, depth + 1)
            if depth == 0:
                cursor[0] += GAP
        n.y = (n.children[0].y + n.children[-1].y) / 2

    place(root, 0)
    return max(n.y for n in _walk(root))


def _walk(n: Node):
    yield n
    for c in n.children:
        yield from _walk(c)


def _curve(a: Node, b: Node) -> str:
    """From the right of ``a`` to the left of ``b``; when ``b`` is not further right, from the right of
    ``a`` to the right of ``b``, bulging out like a bracket."""
    y1, y2 = a.y + H / 2, b.y + H / 2
    x1 = a.x + W
    if b.x > a.x:
        x2 = b.x
        mid = (x1 + x2) / 2
        return f"M{x1:g} {y1:g}C{mid:g} {y1:g} {mid:g} {y2:g} {x2:g} {y2:g}"
    x2 = b.x + W
    out = max(x1, x2) + BRACKET
    return f"M{x1:g} {y1:g}C{out:g} {y1:g} {out:g} {y2:g} {x2:g} {y2:g}"
