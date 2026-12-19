# Router adapters

IP Manager turns the inventory into four kinds of entries and hands them to a router adapter for
OpenWrt, OPNsense or MikroTik RouterOS:

| Entry | Comes from | Means |
|---|---|---|
| `reservation` (name, IP, MAC, hostid) | host of type *DHCP reservation* | The router gives this IP to this MAC and resolves the hostname. `hostid`, when set, is the host's IPv6 interface ID in hex, for DHCPv6 |
| `dns` (FQDN, IP) | host of type *static* | DNS record only; the device sets its own address |
| `dns6` (FQDN, IPv6) | any host with an IPv6 address whose prefix is known | AAAA record; see [IPv6](ipv6.md) |
| `cname` (FQDN, target) | each DNS alias of a host | `<alias>.<domain>` is another name for `<hostname>.<domain>` |

The sync core (`ip_manager/sync/__init__.py`) asks the adapter for the router's current entries,
computes the difference, shows it, and asks the adapter to apply it. Everything router-specific lives
in the adapter.

When Pi-hole or AdGuard Home answers DNS for the network, IP Manager can also write the DNS names
there, next to the router: see [DNS servers](dns-servers.md).

## Which routers

Choose the router under **Settings › Router › Type** (`router.adapter`).

| | OpenWrt (`openwrt`) | OPNsense (`opnsense`) | MikroTik RouterOS 7 (`mikrotik`) |
|---|---|---|---|
| Reached over | SSH as root, or ubus with a limited rpcd login | REST API, with an API key that has only the privileges below | REST API, with a user whose group has only the policies below |
| DHCP reservations | dnsmasq `config host` | a dnsmasq host, or a Kea DHCPv4 reservation | a static DHCP lease |
| DNS names (A) | dnsmasq | dnsmasq, or an Unbound host override | a static DNS record |
| IPv6 addresses (AAAA) | yes | yes | yes |
| DNS aliases | CNAME | dnsmasq: CNAME (OPNsense 25.7 and later). Unbound: a copy of the host's records, as Unbound has no CNAME | CNAME |
| DHCPv6 reservation (`hostid`) | yes, with odhcpd | no | no |
| Lease time, DHCP options, network boot per host | yes | no | no |
| Diff, history, clash check | yes | yes | yes |
| Dry run | the router stages the change, then throws it away | checked in the app only: nothing is sent, as OPNsense cannot stage API changes | the same as OPNsense |
| Backup before an apply | `/etc/config/dhcp` | the entries of the tables it writes, as JSON. OPNsense also keeps its own config history | the static leases and DNS records, as JSON |
| All or nothing | yes, one `uci commit` | no: entry by entry. A failure stops the apply, and applying again finishes it | the same as OPNsense |
| DHCP leases for the inbox | IPv4 and DHCPv6 | IPv4 | IPv4 |
| "Last seen" | neighbour table | no: FreeBSD's ARP table does not say when a device was last heard | ARP table, RouterOS 7.14 and later |
| IPv6 prefix tracking, traffic, Wi-Fi clients, WireGuard peers, Wake-on-LAN | yes | no | no |

Fields an adapter cannot write are left out of what the router should have, so they never show as a
change: a host's lease time, DHCP options and boot settings stay in the inventory and are not sent to
OPNsense or MikroTik, and the host's page says so. Features the router cannot do say so where they are
used, and nothing else depends on them. A subnet that tracks the router's IPv6 prefix needs OpenWrt.

pfSense is not supported, see [pfSense](#pfsense-not-supported). Neither is OPNsense's ISC DHCP, which
has no API for its static mappings: move to dnsmasq or Kea first (both import ISC's mappings).

## OpenWrt (`openwrt`)

Written for OpenWrt 21.02 and later (dnsmasq and UCI). By default everything goes through SSH as the
configured user, normally `root`. It can instead use ubus with a limited login, see
[Over ubus instead of SSH](#over-ubus-instead-of-ssh).

### Router setup over SSH (LuCI only)

1. **System › Administration › SSH Access**: keep Dropbear enabled on the LAN interface the app can reach.
2. **System › Administration › SSH-Keys**: paste the app's public key, `/var/lib/ip-manager/ssh/id_ed25519.pub`
   (the install script prints it). Click *Add key*, then *Save & Apply*.
3. **Network › DHCP and DNS › General**: set *Local domain* to the same value as the app's home domain.
   Reservations resolve under the router's local domain; static hosts get the full name the app builds.
4. In the app, **Settings › Router**: set the address and press **Test**. It should show the OpenWrt
   version. The first connection records the router's SSH host key in
   `/var/lib/ip-manager/ssh/known_hosts` (trust on first use). If the router is reinstalled, delete
   that file so the new key is accepted.

### Over ubus instead of SSH

With **Connect over: ubus** (`router.transport: ubus`), the adapter does the same work through rpcd's
JSON-RPC API, the one LuCI itself uses, at `https://<router>/ubus`. It signs in with an rpcd login of its
own whose ACL allows only the calls listed below. The server keeps no root key, and the login cannot
open a shell, read other files or change anything outside `/etc/config/dhcp`.

It needs `uhttpd`, `uhttpd-mod-ubus`, `rpcd`, `rpcd-mod-file` and, for the Wi-Fi view, `rpcd-mod-iwinfo`.
LuCI already brings all of them.

**1. The ACL** (once, as root). LuCI cannot create ACL files, so this step uses the shell or `scp`. Save
this as `/usr/share/rpcd/acl.d/ip-manager.json` on the router:

```json
{
  "ip-manager": {
    "description": "IP Manager: DHCP reservations and DNS names, leases, traffic and Wi-Fi clients",
    "read": {
      "ubus": {
        "system": ["board"],
        "uci": ["get", "changes"],
        "file": ["read", "list", "exec"],
        "dhcp": ["ipv6leases"],
        "network.interface": ["dump"],
        "network.device": ["status"],
        "iwinfo": ["devices", "info", "assoclist"]
      },
      "uci": ["dhcp"],
      "file": {
        "/etc/config/dhcp": ["read"],
        "/tmp/dhcp.leases": ["read"],
        "/proc/sys/kernel/random/boot_id": ["read"],
        "/tmp/.uci": ["list"],
        "/sbin/ip -4 neigh show": ["exec"],
        "/sbin/ip -6 neigh show": ["exec"],
        "/bin/cat /proc/net/arp": ["exec"],
        "/usr/sbin/nlbw -c json -g mac,ip": ["exec"],
        "/usr/bin/wg show all allowed-ips": ["exec"]
      }
    },
    "write": {
      "ubus": {
        "uci": ["add", "delete", "commit", "revert"],
        "file": ["exec"]
      },
      "uci": ["dhcp"],
      "file": {
        "/etc/init.d/dnsmasq reload": ["exec"],
        "/usr/bin/etherwake -i *": ["exec"]
      }
    }
  }
}
```

- Do not add `/var/run/rpcd` to it. On many rpcd versions the folder names there are other sessions'
  tokens, and a login that can list them can act as root.
- `/tmp/dhcp.leases` is dnsmasq's lease file. If you moved it (`leasefile` under Network › DHCP and DNS),
  list that path instead.
- `etherwake -i *` is only for [Wake-on-LAN](wake-on-lan.md): it lets the login run `etherwake` with any
  interface and MAC. Leave it out if you do not use Wake-on-LAN.
- `wg show all allowed-ips` is only for the [WireGuard peers](import-sources.md#wireguard-peers-wireguard)
  source and prints no keys but the public ones. Do not add `network` to the `uci` list for peer names:
  `/etc/config/network` holds the WireGuard private keys.
- The `exec` entries match the whole command line, so the login can run exactly these commands with
  exactly these arguments. It can reload dnsmasq, and nothing else: no stop, no other service.

**2. The login.** Either way, give it a long random password.

- In LuCI, with the `luci-app-acl` package installed (System › Software): open **System › ACL Settings**
  (LuCI marks it experimental) and add a login named `ip-manager`. Choose *Use encrypted password
  hash*, enter the password, and set the `ip-manager` ACL group to *full* access (read and write). Leave
  every other group denied.
- Or in the shell:

  ```sh
  uci add rpcd login
  uci set rpcd.@login[-1].username='ip-manager'
  uci set rpcd.@login[-1].password="$(uhttpd -m 'the long random password')"
  uci add_list rpcd.@login[-1].read='ip-manager'
  uci add_list rpcd.@login[-1].write='ip-manager'
  uci commit rpcd
  /etc/init.d/rpcd reload
  ```

**3. The app side.** Put the password in `/var/lib/ip-manager/ubus-password` (mode 0600, owned by
`ip-manager`), or in `IPM_ROUTER_UBUS_PASSWORD` in `/etc/ip-manager/env`. Then, in **Settings ›
Router**, choose *ubus* and press **Test**. The ubus address defaults to `https://<router address>/ubus`.
If the router has no HTTPS (no `luci-ssl`), use `http://<router>/ubus` on a LAN you trust. The password
then crosses the network in the clear.

**TLS.** The certificate OpenWrt makes for itself is self-signed and names no address, so the
certificate check fails with it. You have two options:

- Give the router a certificate for the name the app uses (for example with `acme` on the router),
  and point `router.ubus_ca_file` at its CA.
- Turn **Check the router's TLS certificate** off on a LAN you trust. The traffic is still encrypted,
  but a device on the LAN could pose as the router and learn the login's password. That password
  can only do what the ACL allows.

**What it calls**, for each job:

| Job | ubus calls |
|---|---|
| Test | `system board`, `uci get dhcp` |
| Read the config | `uci get dhcp`, `file read /etc/config/dhcp`, `file list /tmp/.uci` |
| Apply | `uci delete` and `uci add` per changed section, `uci commit dhcp`, `file exec /etc/init.d/dnsmasq reload`; `uci revert dhcp` after a failure |
| Dry run | the same without `commit`, then `uci changes dhcp` and `uci revert dhcp` |
| Leases and last seen | `file read` of the lease file, `file exec /sbin/ip -4 neigh show` (`/bin/cat /proc/net/arp` when `ip` is missing); with IPv6 also `dhcp ipv6leases`, `/sbin/ip -6 neigh show` and `network.interface dump` |
| IPv6 prefixes | `network.interface dump` |
| Traffic | `file read /proc/sys/kernel/random/boot_id`, `file exec /usr/sbin/nlbw -c json -g mac,ip`, `network.interface dump` and `network.device status` of the internet interface |
| Wi-Fi clients | `iwinfo devices`, then `iwinfo info` and `iwinfo assoclist` per interface |
| WireGuard peers | `file exec /usr/bin/wg show all allowed-ips` |
| Wake-on-LAN | `network.interface dump`, then `file exec /usr/bin/etherwake -i <device> <MAC>` |

Changes are staged in the app's own rpcd session, so unsaved edits in LuCI or from the `uci` command
are never committed with them. Edits staged with the `uci` command still stop the apply, as over SSH,
because a later `uci commit` would put them on top. **LuCI's unsaved edits cannot be seen over ubus**:
they sit in LuCI's own rpcd session, which this login is not allowed to look into. Save & Apply or
Revert them in LuCI before applying from the app, or the next Save & Apply in LuCI may put them on top
of the app's changes. An expired session (rpcd forgets one after 5 idle minutes) is signed in again.
If rpcd restarts in the middle of an apply, the apply stops before committing.

### What it changes

Only `/etc/config/dhcp`, and in it only the named sections whose ID starts with `ipm_`:

```
config host 'ipm_cam_garage'        # a reservation
	option name 'cam-garage'
	option mac 'aa:bb:cc:dd:ee:01'
	option ip '10.0.40.11'
	option dns '1'

config domain 'ipm_nas'             # a static host
	option name 'nas.home.arpa'
	option ip '10.0.10.10'

config cname 'ipm_media'            # a DNS alias of nas
	option cname 'media.home.arpa'
	option target 'nas.home.arpa'

config domain 'ipm_nas_AAAA'        # the IPv6 address of nas
	option name 'nas.home.arpa'
	option ip 'fd12:3456:789a:10::10'
```

A reservation with an IPv6 address also gets `option hostid`. See [IPv6](ipv6.md#what-is-written-to-the-router).
A reservation with [DHCP options](dhcp-options.md#what-is-written-to-the-router) also gets `leasetime`,
`networkid` and a `dhcp_option` list, and one that boots from the network a `config boot` section named
after it (`ipm_<name>_PXE`), which is written and deleted with it.

These sections belong to the app: an edit made to them in LuCI is overwritten at the next apply.
Everything else in the file is left as it is: the dnsmasq options, the pools, and reservations made
in LuCI or by other tools.

The only exception is a foreign entry that clashes with the inventory: the same hostname, or a
reservation for an IP or MAC that a managed entry uses. Applying stops and lists those entries, unless
you tick *Replace them* (or pass `--replace-clashing`), in which case they are deleted in the same apply.

### DNS aliases

A host's aliases (the *DNS aliases* field) become `config cname` sections, which dnsmasq answers with a
CNAME to the host's full name. Aliases follow the hostname rules, and no alias may equal a hostname or
another alias.

dnsmasq only answers a CNAME whose target it knows itself. For a reservation that is the
`<hostname>.<local domain>` record it makes from the `config host` section, so the router's *Local
domain* (step 3 of the setup above) must equal the app's home domain, as it already should. When a host
is renamed, its aliases follow it at the next apply.

### How an apply runs

The steps are over SSH. Over ubus they are the same, made with the calls listed above, except that
step 2 sees only the edits staged with the `uci` command, not LuCI's.

1. Read the router: `uci -q changes dhcp`, `uci -X show dhcp` and `cat /etc/config/dhcp`, in one SSH call.
2. If the router has unsaved DHCP changes, stop. That means changes staged with the `uci` command
   (`uci changes dhcp`), which our `commit` would save too, and changes pending in an open LuCI session
   (non-empty `/var/run/rpcd/uci-*/dhcp`, where rpcd keeps them per session), which LuCI would apply
   on top of ours later. The LuCI part follows rpcd's source and has not been checked on a router yet.
3. If nothing differs, stop. dnsmasq is not reloaded.
4. Save `/etc/config/dhcp` to `<data_dir>/backups/dhcp-<time>.conf` on the app side.
5. Send a `uci batch` that deletes the managed sections that changed or went away, adds the new ones,
   and ends with `commit dhcp`.
6. `/etc/init.d/dnsmasq reload`.
7. Read the router again and check that the managed entries now equal the inventory.

A **dry run** sends the same batch without `commit`, counts the staged edits with `uci changes dhcp`,
then throws them away with `uci revert dhcp`. Nothing is written and nothing reloads.

If a step fails, the history says whether the router config had already been changed. To restore a
backup by hand:

```sh
scp /var/lib/ip-manager/backups/dhcp-20260101-120000-123.conf root@ROUTER:/etc/config/dhcp
ssh root@ROUTER /etc/init.d/dnsmasq reload
```

### DHCP leases and last seen

The router lease import source reads `/tmp/dhcp.leases` (or the file in `dhcp.@dnsmasq[0].leasefile`)
and `ip -4 neigh show`, falling back to `/proc/net/arp`, in one SSH call. With `leases.ipv6` on, the
same call also reads `ubus call dhcp ipv6leases`, `ip -6 neigh show` and `ubus call network.interface
dump`. It only reads. See [import sources](import-sources.md#router-leases-lease) and [IPv6](ipv6.md#dhcpv6-leases).

### IPv6 prefixes

When a subnet tracks a router interface's prefix, every preview, dry run and apply first reads
`ubus call network.interface dump` and stores each tracked interface's /64. See [IPv6](ipv6.md#tracked).

### Traffic per host

Telemetry reads, in one SSH call, the router's boot id, `nlbw -c json -g mac,ip` (the per-host
counters of nlbwmon, which has to be installed from LuCI) and
`/sys/class/net/<device>/statistics/{rx,tx}_bytes` of the internet interface named in
`telemetry.wan_interface`. It only reads. See [telemetry](telemetry.md#router-setup-in-luci).

### Wi-Fi clients

With `wifi.enabled` on, each lease scan also lists the devices connected to the router's access points:
`ubus call iwinfo devices`, then `iwinfo info` and `iwinfo assoclist` for each interface, in one SSH
call. Client and mesh interfaces are skipped. It only reads. See [Wi-Fi](wifi.md).

### WireGuard peers

With `wireguard.enabled` on, the WireGuard peers source reads `wg show all allowed-ips` and the
`public_key` and `description` lines of `uci -X show network`, filtered with `grep` on the router so
the private keys stay there, in one SSH call. It only reads. See
[import sources](import-sources.md#wireguard-peers-wireguard).

### Wake-on-LAN

To [wake a host](wake-on-lan.md), the adapter reads `ubus call network.interface dump`, picks the
interface whose IPv4 network has the host's address, and runs `etherwake -i <its device> <MAC>` on the
router, in two SSH calls. Without the `etherwake` package it says so, and the app may send the packet
itself.

### Limits

- DHCPv6 reservations rely on odhcpd, OpenWrt's default; see [IPv6](ipv6.md#host-addresses) for when it matches a client.
- One router per installation.
- The SSH user needs to run `uci` and `/etc/init.d/dnsmasq`; on OpenWrt that means `root`. The ubus
  transport needs no root login.

## OPNsense (`opnsense`)

Written for OPNsense 25.1 and later, over its REST API (`https://<firewall>/api`). It works with one of
two DHCP servers, chosen under **Settings › Router › DHCP server** (`router.opnsense_dhcp`):

- **Dnsmasq DNS & DHCP** (`dnsmasq`, the default): each host is one entry under Services › Dnsmasq DNS
  & DHCP › Hosts, with its name and domain, its IPv4 and IPv6 address, the MAC of a reservation, and
  its aliases as CNAMEs. Aliases need OPNsense 25.7 or later.
- **Kea DHCP** (`kea`): a reservation is a Kea DHCPv4 reservation, in the Kea subnet that holds its
  address, and every DNS name an Unbound host override: an A record per IPv4 address, AAAA per IPv6.
  Unbound has no CNAME records, so an alias is a copy of its host's records under the alias name, the
  way Unbound's own host aliases work. When the host moves, its aliases move with it at the next apply.

### Firewall setup

1. **The API key's user.** Under System › Access › Users, add a user `ip-manager` with a long random
   password that nobody needs to know. Under *Privileges*, give it only:
   - with dnsmasq: **Services: Dnsmasq DNS/DHCP: Settings**;
   - with Kea: **Services: DHCP: Kea(v4)** and **Services: Unbound**. The narrower *Edit Host and
     Domain Override* privilege does not cover applying the changes.
2. **The API key.** On that user, under *API keys*, press **+**. The browser downloads a file with a
   `key` and a `secret` line. Put the secret in `/var/lib/ip-manager/router-api-secret` (mode 0600,
   owned by `ip-manager`) or in `IPM_ROUTER_API_SECRET` in `/etc/ip-manager/env`, and delete the file.
3. **Kea only:** every reservation's address must be inside one of the subnets under Services › Kea
   DHCP › Kea DHCPv4 › Subnets.
4. **Names.** The entries carry the app's home domain. Clients must ask the DNS server that holds them:
   with dnsmasq, either dnsmasq itself or Unbound forwarding the home domain to it (OPNsense's dnsmasq
   documentation describes both); with Kea, Unbound.
5. **TLS.** The web GUI's own certificate is self-signed. Export its CA under System › Trust ›
   Authorities and point `router.api_ca_file` at it, or turn **Check the router's TLS certificate**
   off on a LAN you trust.
6. In the app, **Settings › Router**: Type *OPNsense*, the address, the DHCP server, and the API key
   (the `key` line) under *API user or key*. Press **Test**: it counts the entries it can read.

### What it changes

Only entries whose description is `ipm` (`ipm alias of <name>` for an alias copy under Unbound). With
dnsmasq, a reservation and a static host with an IPv6 address and an alias look like this:

| host | domain | ip | hwaddr | cnames | descr |
|---|---|---|---|---|---|
| `cam-garage` | `home.arpa` | `10.0.40.11` | `aa:bb:cc:dd:ee:01` | | `ipm` |
| `nas` | `home.arpa` | `10.0.10.10,fd12:3456:789a:10::10` | | `media.home.arpa` | `ipm` |

When dnsmasq also hands out DHCPv6 on that network, the IPv6 address of a reservation's entry is a
DHCPv6 reservation too: that is how OPNsense writes a host with a MAC.

Every other entry is left as it is, except one that clashes with the inventory, as with OpenWrt: the
apply stops and lists it unless you tick *Replace them*. An edit made in the GUI to an `ipm` entry is
overwritten at the next apply.

### How an apply runs

1. Read the entries of the tables it writes (`search_host`, or `search_reservation` and
   `search_host_override`).
2. If nothing differs, stop. Nothing is reconfigured.
3. Save those entries as JSON to `<data_dir>/backups/dhcp-<time>.conf` on the app side.
4. Delete the `ipm` entries that changed or went away, and the clashing ones when asked; add the new
   ones. One API call per entry; a Kea reservation first looks up its subnet.
5. Reconfigure dnsmasq, or Kea and Unbound.
6. Read again and check that the entries now equal the inventory.

The API has no staged changes, so a **dry run** works out the calls and sends none of them. If a call
fails, the apply stops there. When the first call was turned down (for example a missing privilege),
the history says nothing was changed. Otherwise it says the firewall may have changed, since a call
that got no answer or a server error (5xx) may still have been carried out. Apply again to finish:
the next apply compares with what is there. OPNsense keeps the configuration before each change under
System › Configuration › History, where it can be compared and reverted.

### DHCP leases

The lease source reads `api/dnsmasq/leases/search` or `api/kea/leases4/search`: IPv4 leases, with the
name each device asked for. It only reads. OPNsense's ARP table cannot tell a device heard a moment ago
from one gone for minutes, so these leases do not count for "last seen".

## MikroTik RouterOS (`mikrotik`)

Written for RouterOS 7, over its REST API (`https://<router>/rest`). "Last seen" needs 7.14 or later.

### Router setup

1. **The service.** REST runs on the `www-ssl` service, which needs a certificate:

   ```
   /certificate add name=webfig common-name=router.home.arpa
   /certificate sign webfig
   /ip service set www-ssl certificate=webfig disabled=no
   ```

   On a LAN you trust, plain `www` (HTTP, RouterOS 7.9 and later) works too, with `http://` as the API
   address. The password then crosses the network in the clear.
2. **The user.** A group with only the policies REST needs, and a user that can sign in from the app's
   server only:

   ```
   /user group add name=ip-manager policy=read,write,api,rest-api
   /user add name=ip-manager group=ip-manager address=<the app server's IP>/32 password="<a long random password>"
   ```

   RouterOS policies are not per menu: `write` lets this user change any setting. The address limit
   and a password nobody types are what keep it in its lane.
3. **Names.** LAN clients must use the router as their DNS server, and it must answer them:
   `/ip dns set allow-remote-requests=yes`, with your firewall rules keeping port 53 closed from the
   internet.
4. **The app side.** Put the password in `/var/lib/ip-manager/router-api-secret` (mode 0600, owned by
   `ip-manager`) or in `IPM_ROUTER_API_SECRET` in `/etc/ip-manager/env`. In **Settings › Router**:
   Type *MikroTik RouterOS 7*, the address, and the user. Press **Test**: it shows the RouterOS version
   and the board. The certificate made above is self-signed: give the router one from a CA you trust
   and point `router.api_ca_file` at it, or turn the certificate check off on a LAN you trust.

### What it changes

Only static leases whose comment starts with `ipm:` and static DNS records whose comment is `ipm`. As
commands, a reservation, a static host's IPv6 address and an alias are:

```
/ip dhcp-server lease add address=10.0.40.11 mac-address=AA:BB:CC:DD:EE:01 comment=ipm:cam-garage
/ip dns static add name=cam-garage.home.arpa type=A address=10.0.40.11 comment=ipm
/ip dns static add name=nas.home.arpa type=AAAA address=fd12:3456:789a:10::10 comment=ipm
/ip dns static add name=media.home.arpa type=CNAME cname=nas.home.arpa comment=ipm
```

RouterOS does not put a static lease's name in its DNS, so every reservation also gets an A record.
The leases name no DHCP server, so they hold on every one. An `ipm` record disabled on the router is
deleted and written again at the next apply. Dynamic leases and DNS records, such as those
`add-dns-entries` makes (RouterOS 7.23 and later), are never touched. Other static leases and records
are left as they are, except those that clash with the inventory, as with OpenWrt.

### How an apply runs

The same steps as on OPNsense, with `GET`, `DELETE` and `PUT` on `/ip/dhcp-server/lease` and
`/ip/dns/static`, and nothing to reconfigure: RouterOS uses each record as soon as it is added. The
backup holds the static leases and DNS records as the router listed them, as JSON. RouterOS keeps no
config history of its own; to restore, add the records from the backup again, or keep regular
`/system backup save` files on the router.

### DHCP leases and last seen

The lease source reads `/ip/dhcp-server/lease` (bound leases, IPv4) and `/ip/arp`, where a `reachable`,
`delay` or `probe` status counts as heard just now. It only reads.

## pfSense: not supported

pfSense CE and pfSense Plus have no REST API on the firewall itself for DHCP static mappings and DNS
resolver host overrides. Netgate's own API is for pfSense Plus only and goes through its central
controller. The community package pfSense-pkg-RESTAPI has the endpoints, but it is installed from
GitHub outside pfSense's package manager, each build matches one pfSense version, so every pfSense
upgrade needs the matching package installed again, and Netgate does not support it. An adapter
would only be as reliable as that package keeping up, so there is none for now. One could be written
on `ApiAdapter` (see below) the way the OPNsense adapter is.

## Writing an adapter

An adapter is a class that implements `ip_manager.sync.RouterAdapter`:

| Method | Does |
|---|---|
| `test() -> str` | Connect and return a short description (shown in Settings) |
| `read() -> RouterState` | Return the entries the app manages, the foreign entries (with a router-side ID each), a raw copy of the config for the backup, and whether the router has unsaved changes |
| `render(entries) -> str` | The managed part of the config in the router's own syntax; the Sync page diffs two renders. Entries are `reservation`, `dns`, `dns6` and `cname` (an alias: `name` points to `target`, `ip` is empty). A reservation may have a `leasetime`, `options` (DHCP options as `code,value` items, separated by spaces, such as `3,10.0.10.254 42,10.0.10.1`) and `boot` (a boot file, then `,<next server>` when another server has it); see [DHCP options](dhcp-options.md) |
| `apply(state, desired, remove, dry_run) -> list[str]` | Make the managed entries equal `desired`, delete the foreign IDs in `remove`, and return the steps for the history. Raise `AdapterError(message, changed=...)` on failure |
| `leases() -> Leases` | The router's current DHCP leases (`Lease(mac, ip, hostname)`, IPv4 or IPv6) and the `(mac, ip)` pairs it heard from in the last few seconds, and optionally `prefixes` as above. Feeds the inbox and "last seen"; see [import sources](import-sources.md) |
| `prefixes() -> dict` | The global IPv6 /64 each router interface has now, by interface name. Feeds subnets that track a prefix; called only when one does |
| `wifi() -> list[Station]` | The devices on the router's access points now: MAC, interface, radio, SSID, band, channel, signal (dBm), the last download and upload link rates (kbit/s), seconds connected and milliseconds idle. Feeds the [Wi-Fi view](wifi.md) and "last seen" |
| `wireguard() -> list[Peer]` | The WireGuard peers set up on the router: interface, public key, description if known, and the IPv4 and IPv6 tunnel addresses (the first single address among the allowed IPs). Feeds the WireGuard peers source |
| `wake(mac, ip) -> str` | Send a Wake-on-LAN magic packet for `mac` on the router's network that `ip` is in, and say how it went out. See [Wake-on-LAN](wake-on-lan.md) |
| `traffic() -> Traffic` | Byte counters per device (`Counter(mac, ip, rx, tx)`: received and sent since the counter started, `mac` empty when unknown), the internet interface's `(rx, tx)` or `None`, and a `boot` string that changes when the router restarts. Feeds the telemetry; counters may start over at any time. See [telemetry](telemetry.md) |

`leases()`, `traffic()`, `prefixes()`, `wifi()`, `wireguard()` and `wake()` raise `Unsupported` in the base class, so an adapter that cannot do them
leaves them out. The app then says the router cannot do it, and nothing else depends on it.

Register it in `ADAPTERS` in `ip_manager/sync/__init__.py` with a label, a factory that builds it
from the settings, and the reservation fields it cannot write (`EXTRAS`, or none). It then appears
under **Settings › Router › Type**. Put the router's protocol (SSH, HTTP API…) behind a small transport
object, as `sync/ssh.py` does, so tests can swap in a fake; see `tests/fake_router.py` and
`tests/fake_api.py`.

A router whose HTTP API adds and deletes one record per call can build on `ApiAdapter` in
`sync/api.py`, as the OPNsense and MikroTik adapters do. It implements `records(entries)` (the records
the entries need, as the API takes them), `entries(records)` (back again), `_records()` (read the
router: its records IP Manager wrote with their ids, the foreign entries, and the backup text),
`_add(record)`, `_delete(id)` and, if the router needs a call to use the changes, `_commit()`.
`ApiAdapter` compares records, so an apply only touches the records that differ, and gives the dry run
and the check after the apply. `RestAPI` there sends JSON with basic auth and never follows a redirect.
