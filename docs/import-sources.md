# Import sources and the inbox

Import sources look for devices so you do not have to type them in. These ship with IP Manager; all
but router leases are off until you set them up:

| Source | Finds | Also gives |
|---|---|---|
| **Router leases** | Devices with a DHCP lease from the router | "Last seen" and online state for every host |
| **Proxmox** | VMs and containers | A flag on hosts whose guest was deleted |
| **Docker** | Containers with an address of their own (macvlan, ipvlan), from Docker, Podman or Portainer | A flag on hosts whose container was deleted |
| **Tailscale** | The devices of your tailnet, with their tailnet addresses | DNS names at home for them; a flag when one leaves the tailnet |
| **WireGuard peers** | The peers set up on the router, with their tunnel addresses | DNS names for them; a flag when one is removed |
| **mDNS and SSDP** | Devices with a static address that announce themselves | Names and models ("Living Room TV", a printer's model) for inbox items and hosts |
| **DNS query log** | Devices that ask Pi-hole or AdGuard Home for names, with the name it knows them by | "Last seen" for every host that asks it |

Each source has a **Test** button in Settings › Import sources: it reads the source and says how many
devices it lists, without changing the inbox.

A device that is not in the inventory lands in the **inbox**. Nothing is added, changed or deleted
in the inventory until you act on it there.

## The inbox

Each pending device comes with a suggestion: a hostname (from the name the device or Proxmox
reports, or `device-` plus the end of its MAC), the subnet its address belongs to, an address, and a
type. Its own address is kept when it is free and outside the DHCP pool; otherwise it gets the next
free address. It becomes a DHCP reservation when it takes its address from DHCP or has to move, and
static otherwise. It also shows the vendor of the device's MAC, and a guess at what the device is
(phone, camera, IoT device…), which the suggestion adds as a tag. See [devices](devices.md).

- **Approve** saves the suggestion as shown. **Edit** opens the fields first. The new host waits on
  the Sync page until you apply, like any other change.
- **Merge** says the device is a host you already have, for example the NAS with a new network card.
  The host keeps its name and address and takes the device's MAC. A device whose name matches a host
  is marked *Possible duplicate* and offers this first.
- **Ignore** hides the device for good: it stays ignored when it shows up again. The *Ignored* list
  has a Restore button.

Rules behind it:

- A device is known when a host has its MAC address, or is linked to it (see removed guests below).
  Known devices never show up in the inbox.
- A pending device that a source no longer reports (a phone that left, a deleted test VM) drops out
  of the inbox at that source's next scan.
- A device two sources report (a VM that also has a DHCP lease) is listed once, as the Proxmox guest,
  with the lease's address if Proxmox does not know it.
- A device that announced itself over mDNS or SSDP shows *Announces itself as* with its name and
  model. When it has no name of its own (no DHCP hostname), the announced one is used for it and
  for the suggested hostname, and the model helps the type guess. See [mDNS and SSDP](#mdns-and-ssdp-discovery).
- When a scan fails, nothing changes: the inbox keeps what it had and shows the error.

## Scans

Each source scans on its own interval: router leases and the DNS query log every 5 minutes; Proxmox,
Docker, Tailscale and mDNS/SSDP every 15 minutes; WireGuard peers every hour, by default (Settings ›
Import sources, or `<source>.interval`, such as `leases.interval`). 0 means only on demand. **Scan
now** on the Inbox page scans every source; the buttons in Settings scan one.

From the command line, for cron or a systemd timer:
`ip-manager scan [--source lease|proxmox|docker|tailscale|wireguard|discovery|dnslog]`. It prints what each
source found and exits with 1 if one failed.

## Router leases (`lease`)

Turned on by default once a router is connected. Nothing needs installing on the router: the source
reads, in one SSH call (or a few ubus calls, see [adapters](adapters.md#over-ubus-instead-of-ssh)), the dnsmasq lease file (`/tmp/dhcp.leases`, or the file set in
`dhcp.@dnsmasq[0].leasefile`) and the router's neighbour table (`ip -4 neigh show`, or
`/proc/net/arp` when the `ip` command is missing).

- Every IPv4 lease whose MAC is not a host becomes a pending device, with the address it has now and
  the name it asked for.
- With **Read IPv6 too** (`leases.ipv6`), DHCPv6 leases from odhcpd and the IPv6 neighbour table are
  read as well: a device's IPv6 address shows in the inbox and fills in its IPv6 ID, and devices heard
  over IPv6 count for "last seen". See [IPv6](ipv6.md#dhcpv6-leases).
- **Last seen**: a host is seen when the neighbour table shows that the router heard from its MAC
  (or, for a host without a MAC, its IP) in the last few seconds: states REACHABLE, DELAY or PROBE.
  STALE entries do not count, because the kernel can keep them for hours after a device left.
  Without the `ip` command, every complete ARP entry counts. A host without a MAC is matched by its
  IP only, so another device using that address also makes it look online.
- **Online** means seen within the last 15 minutes (`offline_after`, Settings › General). A host
  that only talks to devices on its own VLAN or bridge never reaches the router and shows as offline,
  and so can a device that is idle when the scans run. Most devices ask the router for DNS often
  enough to stay online.
- Phones use a different random MAC per Wi-Fi network. Turn off the private address for your home
  network on the phone before approving it, or the reservation stops matching. The inbox marks such
  devices *Private MAC* and says how ([details](devices.md#private-macs)). Guests' phones are best
  ignored.

## Proxmox (`proxmox`)

Reads every VM and container of a Proxmox VE cluster (or single node) through its API, with a
read-only API token:

- the guest's name and the MAC address of its first network device (`net0`, or the lowest `netN`);
- a VM's IPv4 address from the QEMU guest agent, when the agent is enabled and running;
- a container's address from its static IP setting. A container on DHCP shows no address here; its
  lease fills it in.

Templates are skipped. A guest on a node that is down is still listed, with what was known before.
Each scan also records the node every guest runs on, for the [network map](topology.md).

**Removed guests.** Hosts approved from Proxmox, and hosts whose MAC matches a guest (for example ones
imported from NetBox), are linked to that guest. When a scan no longer lists it, the host gets a
*Missing* badge in the hosts table. It is never deleted: delete it yourself if the guest is gone for
good. The badge goes away if the guest comes back.

A link is the guest's ID plus its MAC. Proxmox gives a new guest the lowest free ID, often the one a
deleted guest had: a guest with that ID but another MAC is a new device for the inbox, and the old
host is flagged. A guest that comes back under another ID with the same MAC (restored from a backup)
keeps its host, and the link follows it.

### Proxmox setup

In the Proxmox web interface:

1. **Datacenter › Permissions › Roles › Create**: name `IPManager`, privileges `VM.Audit` plus
   `VM.GuestAgent.Audit` (Proxmox VE 9) or `VM.Monitor` (Proxmox VE 8) to read guest agent addresses.
2. **Datacenter › Permissions › Users › Add**: user `ipmanager`, realm *Proxmox VE authentication
   server*. Give it a long random password; nothing uses it.
3. **Datacenter › Permissions › API Tokens › Add**: user `ipmanager@pve`, token ID `scan`, keep
   *Privilege Separation* ticked. Copy the secret: Proxmox shows it only once.
4. **Datacenter › Permissions › Add › User Permission**: path `/vms`, user `ipmanager@pve`, role
   `IPManager`, *Propagate* ticked. Then **Add › API Token Permission** with the same path, role and
   *Propagate* for `ipmanager@pve!scan`. A separated token only gets what both the user and the token
   have. A guest the token cannot see is left out of the scan, so its host would show as *Missing*.

On the IP Manager container, store the secret where only the service can read it:

```sh
install -m 600 -o ip-manager -g ip-manager /dev/null /var/lib/ip-manager/proxmox-token
nano /var/lib/ip-manager/proxmox-token     # paste the secret, save
```

(or set `IPM_PROXMOX_TOKEN_SECRET=...` in `/etc/ip-manager/env`). Then, in IP Manager,
**Settings › Import sources**: set the address (`https://<node>:8006`) and the token ID
(`ipmanager@pve!scan`), save, and press **Scan now**.

**Certificate.** Unless your nodes have a certificate from a public CA (for example through ACME),
Proxmox uses its own CA. Copy `/etc/pve/pve-root-ca.pem` from a node to the container, for example to
`/etc/ip-manager/pve-root-ca.pem`, and set `proxmox.ca_file` to that path in `config.yaml`. Use the
node's name or IP address as it appears in its certificate. On a network you trust you can instead
untick *Check the Proxmox TLS certificate*.

Only `https://` addresses are accepted, and the app never follows a redirect, so the token cannot be
sent anywhere else.

## Docker (`docker`)

Reads the containers of one Docker or Podman host, directly or through Portainer, and lists every
container that has an **address of its own on a macvlan or ipvlan network**. Each such network of a
container is one device: the container's name, its address, its IPv6 address if it has one, and the
ports it offers (*Container on lan · 53/tcp, 80/tcp*). Approving it makes a static host, a DNS name
for the container: Docker hands out these addresses itself, not the router's DHCP.

- A stopped container is still listed, with the address it is set to get (`ipv4_address` in Compose),
  so its host is not flagged. A deleted one flags its host as *Missing*.
- Containers on a **bridge network** are not devices of their own: they are reached through ports
  published on the Docker host's address. To give one a name, add it as a
  [DNS alias](devices.md) of the Docker host, such as `jellyfin` on `docker1`.
- A container's MAC is not used: Docker makes a new random one each time a container is recreated.
  Approved containers are linked by name and network instead, so keep the container's name.

Only `GET /networks` and `GET /containers/json` are called. Set `docker.url` to one of:

| Address | When |
|---|---|
| `unix:///var/run/docker.sock` | IP Manager runs on the Docker host. The service user must be in the `docker` group, which is as good as root on that host: prefer a socket proxy |
| `unix:///run/podman/podman.sock` | Podman's Docker-compatible API (`systemctl enable --now podman.socket`) |
| `http://<host>:2375` | A read-only socket proxy, such as `tecnativa/docker-socket-proxy` with `CONTAINERS=1` and `NETWORKS=1` and nothing else. Never expose the Docker socket itself over TCP |
| `https://<portainer>:9443/api/endpoints/<id>/docker` | Portainer. `<id>` is the environment's ID, in its URL in Portainer. Make an access token under *My account › Access tokens* and store it like the Proxmox secret, in `/var/lib/ip-manager/docker-token` (or `IPM_DOCKER_TOKEN`) |

An API key is only sent over `https://`, and the app never follows a redirect. For Portainer's own
certificate, set `docker.ca_file`, or untick *Check the TLS certificate* on a network you trust. One
Docker host or Portainer environment per installation.

## Tailscale (`tailscale`)

Lists the devices of your tailnet through the Tailscale API: each device's machine name (the first
part of its MagicDNS name), its tailnet IPv4 and IPv6 addresses, and its OS. Devices shared with you
from another tailnet are left out. Approving a device makes a static host, so the router answers for
`<machine>.<your domain>` with its tailnet address. A device removed from the tailnet flags its host
as *Missing*.

**A subnet for the tailnet.** Tailscale gives each device an address anywhere in `100.64.0.0/10`, which
is bigger than a subnet here can be (/16 at most). Pick a /16 inside it, such as `100.100.0.0/16`, give
your devices addresses in it (admin console › the device's ⋯ menu › *Edit machine IPv4*), and add that
/16 as a subnet in IP Manager, with no gateway and no DHCP pool. Devices outside every subnet still
show in the inbox, but have to be given a subnet by hand.

**Setup.** In the Tailscale admin console, **Settings › Keys › Generate access token**. It expires
after at most 90 days, so the scan fails then with *401*: generate a new one. Store it where only the
service can read it:

```sh
install -m 600 -o ip-manager -g ip-manager /dev/null /var/lib/ip-manager/tailscale-api-key
nano /var/lib/ip-manager/tailscale-api-key     # paste the token, save
```

(or set `IPM_TAILSCALE_API_KEY=...` in `/etc/ip-manager/env`). Then tick **Read the tailnet's
devices** in Settings › Import sources and press **Test**. Leave *Tailnet* at `-` (the token's own
tailnet) unless the token can see several.

## WireGuard peers (`wireguard`)

Lists the WireGuard peers set up on the router, through the router adapter: each peer's tunnel
address, the first of its allowed IPs that is a single address (`10.8.0.2/32`, and the same for IPv6).
A peer whose allowed IPs are only whole networks, such as a site-to-site link, has no address to name
and is left out. Approving a peer makes a static host, a DNS name for its tunnel address; add a subnet
for the tunnel network (such as `10.8.0.0/24`) first. A peer removed from the router flags its host.

It needs `wireguard-tools` on the router (the `wg` command), which a WireGuard interface set up in
LuCI already has. Over SSH, one call reads `wg show all allowed-ips` and, for the peers' names, only
the `public_key` and `description` lines of `/etc/config/network`: the private keys in that file never
leave the router. **Over ubus**, peers come without names, because a login allowed to read
`/etc/config/network` could read the private keys too; name them when you approve them. The ubus ACL
needs one more line, see [adapters](adapters.md#over-ubus-instead-of-ssh).

## mDNS and SSDP (`discovery`)

With **Listen for announcements** on, `ip-manager serve` listens on UDP 5353 (mDNS) and 1900 (SSDP)
and keeps what devices say about themselves: their `.local` name, the name of a service they offer
(*Living Room TV* for a Chromecast, the name of a printer) and a model (*Chromecast Ultra*,
*HP LaserJet M110w*). For an SSDP device, the name and model come from its UPnP description, read
from the address the announcement came from at most every 6 hours. The listener only listens: it
never sends a query.

What it heard shows on inbox items and host pages, matched by IPv4 address, within half a minute. At
each scan, devices that announced themselves and that no host and no other source has (a printer with a
static address, say) become inbox items; only addresses inside one of your subnets count. What is not
heard for 7 days is forgotten, and so is everything when you turn it off.

Devices show up when they announce themselves: over mDNS within minutes on a network where something
browses (a phone opening a cast menu), over SSDP within about 30 minutes, when they repeat their
announcement.

**Network reach.** Multicast does not cross routers: the listener hears only the devices on the same
network segment (VLAN) as the IP Manager host. For devices on other VLANs:

- **mDNS**: turn on a reflector that repeats mDNS between the VLANs, such as `avahi-daemon` on the
  router with `enable-reflector=yes` (and `reflect-filters` to limit what crosses). The listener reads
  each device's address from its own answer, not from the reflector that sent it, so names land on
  the right host.
- **SSDP**: a relay that keeps the sender's address, such as `udpbroadcastrelay`. A
  description is only fetched from the address an announcement came from, so announcements a relay
  sends from its own address give nothing: that keeps a forged announcement from making the app
  fetch an address on another VLAN.

The listener joins the groups on the interface of the default route only, so a second network
interface on the IP Manager host does not help. Both ports are opened with `SO_REUSEADDR`, so the listener runs next to `avahi-daemon` or `minissdpd`
on the same host. If it cannot open them, Settings shows why. The CLI's `scan --source discovery` reads
what the running server heard; it has no listener of its own.

## DNS query log (`dnslog`)

Needs a [DNS server](dns-servers.md) and **Read the query log** on, under Settings › DNS server. Each
scan reads the queries since the last one: a host whose IPv4 address asked for a name gets the time of
its last query as "last seen", and a client in one of your subnets that no host and no other source
has becomes an inbox item, with the name the DNS server knows it by. Only clients that ask the DNS
server themselves show up. See [DNS servers](dns-servers.md#query-log).

## Writing a source

A source lives in this package, like the router adapters. Adding one takes three steps:

1. **The class**, in `src/ip_manager/sources/<name>.py`: a `Source` whose `scan()` returns a
   `Report`, or raises `SourceError` with a short message when it cannot read its devices. Put the
   network protocol behind a small object you can replace with a fake in tests, as `ProxmoxAPI` is
   in `sources/proxmox.py`.

   ```python
   from . import Device, Report, Source, SourceError


   class Unifi(Source):
       def __init__(self, api):
           self.api = api

       def scan(self) -> Report:
           clients = self.api.clients()  # raises SourceError when the controller cannot be read
           return Report(
               [Device(ref=c["mac"], mac=c["mac"], ip=c["ip"], name=c["hostname"], dhcp=True) for c in clients],
               seen=[(c["mac"], c["ip"]) for c in clients if c["online"]],
           )
   ```

2. **Its settings**, in `FIELDS` in `src/ip_manager/config.py`, so they can be set in the config file,
   as `IPM_*` variables and (with `ui=True`) on the Settings page. At least an interval:

   ```python
   "unifi.url": Field("", str, ui=True, help="UniFi controller address; empty means off"),
   "unifi.interval": Field(10, int, ui=True, help="Minutes between UniFi scans; 0 scans only on demand"),
   ```

3. **The registration**, in `SOURCES` in `src/ip_manager/sources/__init__.py`:

   ```python
   "unifi": Kind(
       "UniFi",
       lambda s: bool(s.get("unifi.url")),
       lambda s, adapter: Unifi(UnifiAPI(s.get("unifi.url"))),
       "unifi.interval",
   ),
   ```

| Part | Meaning |
|---|---|
| `Device.ref` | Stable ID within the source (a MAC, a VM ID). Ignoring and removal tracking use it |
| `Device.mac`, `ip`, `name`, `label` | What the inbox shows; `label` is the grey badge, such as `VM 101 on pve1` |
| `Device.dhcp` | The device takes its address from DHCP, so it is suggested as a reservation |
| `Report.devices` | Everything the source knows about now; pending devices it no longer lists drop out |
| `Report.runs_on` | Optional: the machine each device runs on, by `ref`, such as a guest's Proxmox node. The [map](topology.md) joins the device's host to the host with that name. Needs `tracks_removal`, which links hosts to their device |
| `Report.seen` | `(mac, ip)` pairs heard from just now; they set "last seen" |
| `Kind(label, enabled, make, interval, tracks_removal=False, reports_seen=False)` | `enabled(settings)` says whether the source is set up and turned on; `make(settings, router_adapter)` builds it for a scan and may raise `SourceError`. `interval` names the setting with the minutes between scans. With `tracks_removal`, hosts are linked to their device and flagged when a full report no longer lists it. With `reports_seen`, each successful scan is when [offline and back-online notifications](notifications.md#events) are checked |

New devices a scan finds are sent as a [notification](notifications.md) without any code in the source.

The key in `SOURCES` is stored as the host's source and appears in the hosts table's Source filter.
When two sources report the same MAC, the inbox shows the one that comes first in `SOURCES`. The
scan, the schedule, *Scan now* and `ip-manager scan --source <name>` pick the new source up with no
other change, and so does the **Test** button. The Settings page lists the built-in sources by
hand; a new one needs its own block in `templates/settings.html` to be edited there. `tests/test_inbox.py` shows how to test a source
with fixed data.
