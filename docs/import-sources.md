# Import sources and the inbox

Import sources look for devices so you do not have to type them in. Two ship with IP Manager:

| Source | Finds | Also gives |
|---|---|---|
| **Router leases** | Devices with a DHCP lease from the router | "Last seen" and online state for every host |
| **Proxmox** | VMs and containers | A flag on hosts whose guest was deleted |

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
- When a scan fails, nothing changes: the inbox keeps what it had and shows the error.

## Scans

Each source scans on its own interval: router leases every 5 minutes, Proxmox every 15 minutes by
default (Settings › Import sources, or `leases.interval` and `proxmox.interval`). 0 means only on
demand. **Scan now** on the Inbox page scans every source; the buttons in Settings scan one.

From the command line, for cron or a systemd timer: `ip-manager scan [--source proxmox|lease]`. It
prints what each source found and exits with 1 if one failed.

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
| `Report.seen` | `(mac, ip)` pairs heard from just now; they set "last seen" |
| `Kind(label, enabled, make, interval, tracks_removal=False, reports_seen=False)` | `enabled(settings)` says whether the source is set up and turned on; `make(settings, router_adapter)` builds it for a scan and may raise `SourceError`. `interval` names the setting with the minutes between scans. With `tracks_removal`, hosts are linked to their device and flagged when a full report no longer lists it. With `reports_seen`, each successful scan is when [offline and back-online notifications](notifications.md#events) are checked |

New devices a scan finds are sent as a [notification](notifications.md) without any code in the source.

The key in `SOURCES` is stored as the host's source and appears in the hosts table's Source filter.
When two sources report the same MAC, the inbox shows the one that comes first in `SOURCES`. The
scan, the schedule, *Scan now* and `ip-manager scan --source <name>` pick the new source up with no
other change. The Settings page lists only the two built-in sources; a new one needs its own block
in `templates/settings.html` to be edited there. `tests/test_inbox.py` shows how to test a source
with fixed data.
