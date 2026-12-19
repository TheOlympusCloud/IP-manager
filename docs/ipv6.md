# IPv6

IPv6 is optional, per subnet. A subnet with IPv6 has one /64 prefix, and each of its hosts may have
an IPv6 address in it. For those hosts the router gets an AAAA record, and a reservation also gets
the same address by DHCPv6. Every host still has its IPv4 address.

A host keeps only its **interface ID**, the last 64 bits of the address (`::10`). Its full address is
the subnet's prefix followed by that ID. When the prefix changes, every address in the subnet moves
with it, and nothing in the inventory has to be edited.

## Choosing a prefix

Edit the subnet and pick one under **IPv6**:

| | ULA prefix | Tracked from the router | Static prefix |
|---|---|---|---|
| What it is | A local prefix in `fd00::/8` that you or the router made up | The /64 the router gives this interface from the prefix your ISP delegates | A fixed /64 from your ISP |
| Changes | Never | When the ISP hands out a new prefix, on some ISPs at every reconnect | Never |
| Reachable from the internet | No | Yes, where the router's firewall allows it | Yes, where the firewall allows it |
| Best for | Names used inside the house | AAAA records that must be global addresses | Lines with a fixed prefix |

**Our advice: use ULA for names inside your network.** The AAAA records never go stale, and devices
still reach the internet with the global addresses they make for themselves (SLAAC). Use *tracked*
only if a host's name has to resolve to its global address, for example a server you reach over IPv6
from outside. A subnet has one prefix in IP Manager, so pick one of the two per subnet.

### ULA

OpenWrt makes a ULA /48 at first boot (**Network › Interfaces › Global network options › IPv6
ULA-Prefix**) and gives each LAN interface a /64 from it. The interface's page in LuCI shows that
/64; enter the same one in IP Manager. If you leave the prefix empty, IP Manager suggests one: in the
/48 your other ULA subnets use, or a random one (RFC 4193), with the VLAN number as the subnet ID
(`fd12:3456:789a:10::/64` for VLAN 10). If you take the suggestion, set the router's ULA prefix to the
same /48, or the devices never get addresses in it.

### Tracked

Give the name of the router's interface for this subnet, as shown under **Network › Interfaces**
(`lan`, `iot`…). On the router, that interface needs *IPv6 assignment length* set (`ip6assign`, usually
64), and *IPv6 assignment hint* (`ip6hint`) picks which /64 of the delegated prefix it gets.

IP Manager reads the interface's prefix with `ubus call network.interface dump`: the first global (not
ULA) prefix assigned to the interface, or the first /64 of it when the assignment is larger. It reads
it:

- before every preview, dry run and apply on the Sync page, when at least one subnet is tracked;
- at every lease scan, when *Read IPv6 too* is on (see [DHCPv6 leases](#dhcpv6-leases)).

A new prefix is recorded in the [audit log](audit-log.md) under Subnets. The AAAA records on the router
change at the next apply: the Sync page lists them as pending, and nothing is applied by itself. If
the interface has no global prefix (the ISP link is down), the subnet's prefix shows as *not known yet*;
its hosts keep their interface IDs and reservations their DHCPv6 ID, but their AAAA records are removed
at the next apply. If the router cannot be asked, the sync stops with an error instead of writing
records for an old prefix.

## Host addresses

The host form takes the interface ID (`::10`) or a full address inside the subnet's prefix, which is
stored as its ID. The checks:

- the subnet must have IPv6 turned on, and a full address must be inside its prefix;
- no two hosts of a subnet may have the same ID (the same ID in another subnet is fine);
- `::0` is refused: it is the subnet's own address;
- `::1` gets a warning: OpenWrt gives itself `::1` in each prefix it hands out, unless the interface's
  *IPv6 suffix* (`ip6ifaceid`) says otherwise.

Turning IPv6 off on a subnet is refused while any of its hosts has an IPv6 address. So is a change
that moves a host with an IPv6 ID to another subnet (deleting or shrinking a subnet inside another one
hands its hosts to the one around it) when IPv6 is off there or another host there has the same ID.

What each host type gets:

- **Static**: an AAAA record. Set the address on the device. On Linux, an IPv6 token keeps the ID and
  takes the prefix from the router's announcements, so it follows a tracked prefix by itself:
  `ip token set ::10/64 dev eth0`, or in NetworkManager `ipv6.token ::10` with `ipv6.addr-gen-mode eui64`.
- **Reservation**: an AAAA record, and the ID as `hostid` on its `config host` section. odhcpd then
  hands that ID out by DHCPv6, in whatever prefix the interface has. For this to work:
  - the interface's DHCPv6 service must be in server mode (**Interfaces › lan › DHCP Server › IPv6
    Settings**);
  - odhcpd matches a DHCPv6 client by its DUID, and failing that by the MAC inside the DUID. Only
    DUID-LL and DUID-LLT carry a MAC, so a client with another DUID type is not matched and keeps a
    dynamic address, while its AAAA record points to the reserved one;
  - Android does not use DHCPv6 at all, only SLAAC, so a phone's reservation only gets the AAAA record.

  Without a `hostid`, odhcpd already gives a reservation an ID made from the last IPv4 octet
  (`10.0.40.11` gets `::11`). Setting the IPv6 address replaces it. If dnsmasq runs DHCPv6 itself
  instead of odhcpd, it uses only the low 32 bits of `hostid`.

## What is written to the router

For a reservation `cam` at `10.0.40.11` with the ID `::11`, in a subnet with the prefix
`2001:db8:0:40::/64`:

```
config host 'ipm_cam'
	option name 'cam'
	option mac 'aa:bb:cc:dd:ee:01'
	option ip '10.0.40.11'
	option dns '1'
	option hostid '11'

config domain 'ipm_cam_AAAA'
	option name 'cam.home.arpa'
	option ip '2001:db8:0:40::11'
```

The AAAA record is a second `config domain` section, with `_AAAA` after the host's section ID.
dnsmasq's start script writes it to its hosts file, which dnsmasq answers with an AAAA record.
`hostid` is the ID in hex digits without colons, which is how odhcpd reads it (`::1:0:0:b` is
`100000000000b`). Like every `ipm_` section, these belong to IP Manager; see
[adapters](adapters.md#what-it-changes).

## DHCPv6 leases

Turn on **Settings › Import sources › Read IPv6 too** (`leases.ipv6`, off by default). The router
lease scan then also reads, in the same SSH call (or over ubus), `ubus call dhcp ipv6leases` (odhcpd's DHCPv6 leases),
`ip -6 neigh show` and the interface dump above. It only reads.

- **MAC of a lease**: from the IPv6 neighbour table for that address, or else from the client's DUID
  (DUID-LL or DUID-LLT). A lease with neither is skipped.
- **Inbox**: one device per MAC, with its IPv4 lease and its first DHCPv6 address. When that address is
  inside a subnet's prefix, the suggestion fills in the host's IPv6 ID. A device with only a DHCPv6
  lease goes to the subnet whose prefix holds its address, with the next free IPv4 address suggested,
  since every host needs one.
- **Last seen**: a device the router heard from over IPv6 in the last few seconds counts, by its MAC
  (neighbour states REACHABLE, DELAY or PROBE, link-local addresses included). A DHCPv6 lease alone does
  not count, for the same reason as an IPv4 lease: it stays for hours after the device left.
- **Tracked prefixes** are refreshed from the same call. If that part of the answer cannot be read,
  the stored prefixes stay as they are and the next sync reports the problem.

IPv6 traffic is counted per MAC, as before; see [telemetry](telemetry.md).

## Limits

- One /64 per subnet; hosts always have an IPv4 address too.
- Uptime checks use the IPv4 address.
- The NetBox import skips IPv6 addresses.
- The answers of `ubus call dhcp ipv6leases` and `ubus call network.interface dump` are read as the
  odhcpd and netifd sources describe them (both the older and the newer odhcpd layout). They have not
  been checked on a router yet.
