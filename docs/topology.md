# Network map

The **Map** page (the Map button on the Overview and on Subnets, or `/map`) draws the network as a tree,
from left to right:

- the router, named and addressed as under Settings › Router;
- its subnets, with their VLAN and CIDR, a subnet inside another under the smallest one around it;
- the hosts in each subnet, by IP address;
- the Proxmox guests under their node, when the node is a host in the same subnet;
- the router's Wi-Fi access points, one per network and band, with a dashed line to each host on them;
- Proxmox nodes that are not hosts, with a dotted line to their guests.

A dotted line also joins a Proxmox node to a guest that lives in another subnet, so every host stays in
its own subnet and you still see where it runs. Click a host or a subnet to open its page, an access
point for the Wi-Fi page, or the router for the Sync page. Read-only users see the map too.

## Moving around

Drag to move the map. Zoom with the mouse wheel, by pinching, with the + and − buttons, or with the + and
− keys once the map has the focus; 0 or the frame button shows all of it, and the arrow keys move it.
A large map opens at its full size from the top, a small one whole. Without JavaScript the map is drawn
the same way and scrolls.

**Show as a list** under the map has the same tree as text, with the Wi-Fi clients of each access point
and the guests of each Proxmox node.

## Colours

**State** (the default) colours each host:

| | Dot | Meaning |
|---|---|---|
| Up | filled green | its [uptime check](uptime.md) answers, or the router heard from it within `offline_after` minutes |
| Down | red with a ring | its uptime check finds it down, whatever the router says |
| Offline | hollow | seen before, but not within `offline_after` minutes |
| Not seen yet | dashed | never seen, and no check result |

**Traffic, 24 h** appears while [telemetry](telemetry.md) is on. It shades each host by what it moved,
down plus up, in the last 24 hours: the darkest step is within a tenth of the busiest host, and each
lighter step is ten times less. Hosts with no traffic stay white. The state dot stays.

## Where the data comes from

The map only reads what IP Manager already has; it contacts nothing.

- Access points and their clients: the last read of the router's Wi-Fi, so **Read Wi-Fi clients** must
  be on (see [Wi-Fi](wifi.md)). Clients that are not hosts are counted on their access point only.
- Proxmox nodes: each [Proxmox scan](import-sources.md) records which node every guest runs on. After an
  upgrade, the nodes show from the next scan. A guest's node is the host with the node's name (for
  example a host `pve1` for node `pve1`); with no such host, the node is drawn on its own under the router.
- A guest that is a Proxmox node itself (nested) is not given guests of its own under it, so the tree
  cannot loop; its guests get a dotted line instead.
