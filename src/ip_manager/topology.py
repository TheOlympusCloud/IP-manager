"""The network map: the router with its subnets, Wi-Fi access points and Proxmox nodes, the hosts in each
subnet, and the guests on each Proxmox node, laid out as a graph with every node's children around it
(see docs/topology.md).

``build`` only arranges what the pages already read, so the template just draws it. A Proxmox guest is
next to its node when the node is a host in the same subnet; otherwise a dotted line joins them. A dashed
line joins each access point to the hosts on it. The other lines are arrows that carry the traffic of
everything behind them.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Mapping
from dataclasses import dataclass, field

from . import uptime
from . import validation as val
from .wifi import groups

RADIUS = {"router": 34, "subnet": 27, "wifi": 24, "pve": 24, "host": 20}  # of each kind's circle, px
ROOM = 70  # the radius a node needs with its lines of text
ARROW = 28  # from one arrowhead on a line to the next; app.css moves them by this much
FLOW = (1e3, 1e9)  # the rates, in bits per second, with the slowest and the fastest arrows
STATES = {"up": "Up", "down": "Down", "offline": "Offline", "unknown": "Not seen yet"}


@dataclass(eq=False)
class Node:
    kind: str  # router, subnet, host, wifi (an access point) or pve (a Proxmox node that is not a host)
    title: str
    sub: str = ""  # each part between " · " is a line under the title
    ref: int | None = None  # the host's or subnet's id
    state: str = ""  # hosts: a key of STATES
    heat: int = 0  # hosts: traffic in the last 24 hours, 0 (none) to 4 (near the busiest), see heat()
    guest: bool = False  # hosts: a Proxmox guest
    children: list[Node] = field(default_factory=list)
    linked: list[Node] = field(default_factory=list)  # the Wi-Fi clients or the guests a line joins it to
    down: float = 0  # traffic now, bits per second, with that of everything behind it
    up: float = 0
    room: float = ROOM  # the radius of the circle that holds it and everything behind it
    x: float = 0  # its centre
    y: float = 0

    @property
    def r(self) -> int:
        return RADIUS[self.kind]


@dataclass
class Edge:
    kind: str  # tree, wifi or vm
    a: Node
    b: Node

    @property
    def path(self) -> str:
        """Wi-Fi and "runs on" lines: slightly bent, so they do not lie along the arrows."""
        a, b = self.a, self.b
        mx, my = (a.x + b.x) / 2 - (b.y - a.y) * 0.12, (a.y + b.y) / 2 + (b.x - a.x) * 0.12
        return f"M{a.x:.1f} {a.y:.1f}Q{mx:.1f} {my:.1f} {b.x:.1f} {b.y:.1f}"

    @property
    def length(self) -> float:
        return math.dist((self.a.x, self.a.y), (self.b.x, self.b.y))

    @property
    def transform(self) -> str:
        """Lays a line drawn along the x axis from ``a`` to ``b``, or back when more is sent than received."""
        a, b = (self.b, self.a) if self.b.up > self.b.down else (self.a, self.b)
        return f"translate({a.x:.1f} {a.y:.1f}) rotate({math.degrees(math.atan2(b.y - a.y, b.x - a.x)):.2f})"

    @property
    def arrows(self) -> str:
        """One arrowhead every ARROW px. They run under the circles at both ends, so nothing clips them."""
        return "".join(f"M{x} -4l5 4l-5 4" for x in range(0, max(int(self.length) - ARROW, 1), ARROW))

    @property
    def flow(self) -> float:
        return flow(self.b.down + self.b.up)


@dataclass
class Map:
    root: Node
    nodes: list[Node]  # every node, parents before their children
    edges: list[Edge]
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


def flow(bps: float) -> float:
    """How fast and bright a line's arrows are, from just above 0 to 1; 0 for no traffic. A log scale over
    FLOW, for the same reason as heat(), but fixed, so that a line looks the same whatever the others do."""
    if bps <= 0:
        return 0
    low, high = (math.log10(x) for x in FLOW)
    return round(min(1, max(0.05, (math.log10(bps) - low) / (high - low))), 2)


def build(
    router: tuple[str, str],
    subnets: list[dict],
    hosts: list[dict],
    checks: Mapping[int, Mapping],
    clients: Mapping[str, Mapping],
    runs_on: Mapping[str, str],
    traffic: Mapping[int, int],
    rates: Mapping[int, tuple[float, float]],
) -> Map:
    """``router`` is (name, address); ``checks`` the uptime states by host id; ``clients`` the Wi-Fi clients by
    MAC; ``runs_on`` the Proxmox node of each guest by its hosts.source_ref; ``traffic`` bytes by host id;
    ``rates`` the bits per second (down, up) now, by host id."""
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
            down=rates.get(h["id"], (0, 0))[0],
            up=rates.get(h["id"], (0, 0))[1],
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

    _place(root)
    nodes = list(_walk(root))
    for n in reversed(nodes):  # children before their parents
        n.down += sum(c.down for c in n.children)
        n.up += sum(c.up for c in n.children)
    left, top = min(n.x for n in nodes) - ROOM, min(n.y for n in nodes) - ROOM
    for n in nodes:
        n.x, n.y = n.x - left, n.y - top
    edges = [Edge("tree", p, c) for p in nodes for c in p.children]
    for kind, a, b in links:
        a.linked.append(b)
        edges.append(Edge(kind, a, b))
    return Map(root, nodes, edges, max(n.x for n in nodes) + ROOM, max(n.y for n in nodes) + ROOM)


def _subnet_sub(s: Mapping) -> str:
    return f"VLAN {s['vlan']} · {s['cidr']}" if s["vlan"] is not None else s["cidr"]


def _ap_sub(g: Mapping) -> str:
    n = g["count"]
    return " · ".join(x for x in (g["band"], f"{n} device{'s' if n != 1 else ''}") if x)


def _place(root: Node) -> None:
    """Put every node's children in a ring around it, starting from its own parent's side.

    Each child gets a wedge as wide as the circle that holds everything behind it. Many leaves share
    wedges, two or three deep and staggered, so a big subnet does not become a huge ring."""

    def arrange(n: Node, is_root: bool) -> None:
        """Place the children relative to ``n``, with its parent at angle 0 (to the right)."""
        for c in n.children:
            arrange(c, False)
        if not n.children:
            return
        leaves = [c for c in n.children if not c.children]
        deep = 1 if len(leaves) <= 14 else 2 if len(leaves) <= 40 else 3
        wedges = [leaves[i : i + deep] for i in range(0, len(leaves), deep)]
        wedges += [[c] for c in n.children if c.children]
        # Next to staggered leaves, which reach out of their wedge, a bigger circle needs a margin.
        sizes = [w[0].room + (ROOM if deep > 1 and w[0].children else 0) for w in wedges]
        gap = [] if is_root else [ROOM]  # the way to the parent stays free
        ring = _ring(sizes + gap)
        used = sum(2 * math.asin(r / ring) for r in sizes + gap)
        spare = (2 * math.pi - used) / len(sizes + gap)
        angle = -math.pi / 2 if is_root else math.asin(ROOM / ring) + spare / 2
        for wedge, size in zip(wedges, sizes, strict=True):
            half = min(math.asin(size / ring) + spare / 2, math.pi / 2)
            near = max(size + ROOM, size / math.sin(half))  # as close as it fits in its wedge
            for k, c in enumerate(wedge):
                at, far = angle + 2 * half * (k + 0.5) / len(wedge), near + k * 1.7 * ROOM
                c.x, c.y = far * math.cos(at), far * math.sin(at)
            angle += 2 * math.asin(size / ring) + spare
        n.room = max(math.hypot(c.x, c.y) + c.room for c in n.children)

    def turn(n: Node) -> None:
        """From places relative to the parent to places on the map: turn each ring to face its parent."""
        for c in n.children:
            c.x, c.y = c.x + n.x, c.y + n.y
            back = math.atan2(n.y - c.y, n.x - c.x)
            for g in c.children:
                g.x, g.y = (
                    g.x * math.cos(back) - g.y * math.sin(back),
                    g.x * math.sin(back) + g.y * math.cos(back),
                )
            turn(c)

    arrange(root, True)
    turn(root)


def _ring(sizes: list[float]) -> float:
    """About the smallest radius at which circles of these sizes fit around a node."""
    ring = max(sizes) + ROOM
    while sum(2 * math.asin(r / ring) for r in sizes) > 2 * math.pi:
        ring *= 1.02
    return ring


def _walk(n: Node):
    yield n
    for c in n.children:
        yield from _walk(c)
