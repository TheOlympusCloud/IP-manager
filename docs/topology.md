# Network map

The **Map** page (the Map button on the Overview and on Subnets, or `/map`) draws the network as a
graph, with the router in the middle and everything else around what it is connected to:

- the router, named and addressed as under Settings › Router;
- its subnets, with their VLAN and CIDR, a subnet inside another under the smallest one around it;
- the hosts in each subnet, by IP address;
- the Proxmox guests around their node, when the node is a host in the same subnet;
- the router's Wi-Fi access points, one per network and band, with a dashed line to each host on them;
- Proxmox nodes that are not hosts, with a dotted line to their guests.

A dotted line also joins a Proxmox node to a guest that lives in another subnet, so every host stays in
its own subnet and you still see where it runs. Click a host or a subnet to open its page, an access
point for the Wi-Fi page, or the router for the Sync page. Read-only users see the map too.

## Moving around

Drag to move the map. Zoom with the mouse wheel, by pinching, with the + and − buttons, or with the + and
− keys once the map has the focus; 0 or the frame button shows all of it, and the arrow keys move it.
The map opens whole. Without JavaScript it is drawn the same way and scrolls. The layout is made anew
from the inventory each time, so nodes cannot be moved by hand.

**Show as a list** under the map has the same tree as text, with the Wi-Fi clients of each access point
and the guests of each Proxmox node.

## Traffic arrows

While [telemetry](telemetry.md) is on, arrows move along every line that carries traffic. The more
traffic, the faster, brighter and thicker they are.

- The rate is that between the last two readings of the router. The page updates itself after every
  `telemetry.interval` (60 seconds by default, at least 10), while its tab is visible. This counts as
  using the app, so an open map does not sign you out.
- The line to a host carries the host's own traffic; the line to a subnet or a Proxmox node carries that
  of everything behind it. Point at a line or a node for the rates down and up.
- The arrows point the way most of the traffic goes: away from the router for a download, towards it for
  an upload.
- The scale is logarithmic and fixed, from 1 kbit/s to 1 Gbit/s, so a line looks the same whatever the
  others do. A line without traffic is a plain grey line.
- When the router has not answered for three intervals, the arrows stop.
- Only traffic to and from the internet is counted, as everywhere in IP Manager. A copy between two of
  your own machines does not show.
- The dashed Wi-Fi lines and the dotted lines only say where a host is; its traffic is on its own line.

With *reduce motion* set in the operating system the arrows stand still, and brightness and thickness
still show the traffic.

## Colours

**State** (the default) colours each host:

| | Ring | Meaning |
|---|---|---|
| Up | green | its [uptime check](uptime.md) answers, or the router heard from it within `offline_after` minutes |
| Down | thick red | its uptime check finds it down, whatever the router says |
| Offline | thin grey | seen before, but not within `offline_after` minutes |
| Not seen yet | dashed | never seen, and no check result |

**Traffic, 24 h** appears while telemetry is on. It shades each host by what it moved,
down plus up, in the last 24 hours: the darkest step is within a tenth of the busiest host, and each
lighter step is ten times less. Hosts with no traffic stay plain. The state ring stays.

## Where the data comes from

The map only reads what IP Manager already has; it contacts nothing.

- Access points and their clients: the last read of the router's Wi-Fi, so **Read Wi-Fi clients** must
  be on (see [Wi-Fi](wifi.md)). Clients that are not hosts are counted on their access point only.
- Proxmox nodes: each [Proxmox scan](import-sources.md) records which node every guest runs on. After an
  upgrade, the nodes show from the next scan. A guest's node is the host with the node's name (for
  example a host `pve1` for node `pve1`); with no such host, the node is drawn on its own under the router.
- A guest that is a Proxmox node itself (nested) is not given guests of its own around it, so the graph
  cannot loop; its guests get a dotted line instead.
