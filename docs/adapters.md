# Router adapters

IP Manager turns the inventory into four kinds of entries and hands them to a router adapter:

| Entry | Comes from | Means |
|---|---|---|
| `reservation` (name, IP, MAC, hostid) | host of type *DHCP reservation* | The router gives this IP to this MAC and resolves the hostname. `hostid`, when set, is the host's IPv6 interface ID in hex, for DHCPv6 |
| `dns` (FQDN, IP) | host of type *static* | DNS record only; the device sets its own address |
| `dns6` (FQDN, IPv6) | any host with an IPv6 address whose prefix is known | AAAA record; see [IPv6](ipv6.md) |
| `cname` (FQDN, target) | each DNS alias of a host | `<alias>.<domain>` is another name for `<hostname>.<domain>` |

The sync core (`ip_manager/sync/__init__.py`) asks the adapter for the router's current entries,
computes the difference, shows it, and asks the adapter to apply it. Everything router-specific lives
in the adapter.

## OpenWrt (`openwrt`)

Written for OpenWrt 21.02 and later (dnsmasq and UCI). Everything goes through SSH as the configured
user, normally `root`.

### Router setup (LuCI only)

1. **System › Administration › SSH Access**: keep Dropbear enabled on the LAN interface the app can reach.
2. **System › Administration › SSH-Keys**: paste the app's public key, `/var/lib/ip-manager/ssh/id_ed25519.pub`
   (the install script prints it). Click *Add key*, then *Save & Apply*.
3. **Network › DHCP and DNS › General**: set *Local domain* to the same value as the app's home domain.
   Reservations resolve under the router's local domain; static hosts get the full name the app builds.
4. In the app, **Settings › Router**: set the address and press **Test**. It should show the OpenWrt
   version. The first connection records the router's SSH host key in
   `/var/lib/ip-manager/ssh/known_hosts` (trust on first use). If the router is reinstalled, delete
   that file so the new key is accepted.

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

### Limits

- DHCPv6 reservations rely on odhcpd, OpenWrt's default; see [IPv6](ipv6.md#host-addresses) for when it matches a client.
- One router per installation.
- The SSH user needs to run `uci` and `/etc/init.d/dnsmasq`; on OpenWrt that means `root`.

## Writing an adapter

An adapter is a class that implements `ip_manager.sync.RouterAdapter`:

| Method | Does |
|---|---|
| `test() -> str` | Connect and return a short description (shown in Settings) |
| `read() -> RouterState` | Return the entries the app manages, the foreign entries (with a router-side ID each), a raw copy of the config for the backup, and whether the router has unsaved changes |
| `render(entries) -> str` | The managed part of the config in the router's own syntax; the Sync page diffs two renders. Entries are `reservation`, `dns`, `dns6` and `cname` (an alias: `name` points to `target`, `ip` is empty) |
| `apply(state, desired, remove, dry_run) -> list[str]` | Make the managed entries equal `desired`, delete the foreign IDs in `remove`, and return the steps for the history. Raise `AdapterError(message, changed=...)` on failure |
| `leases() -> Leases` | The router's current DHCP leases (`Lease(mac, ip, hostname)`, IPv4 or IPv6) and the `(mac, ip)` pairs it heard from in the last few seconds, and optionally `prefixes` as above. Feeds the inbox and "last seen"; see [import sources](import-sources.md) |
| `prefixes() -> dict` | The global IPv6 /64 each router interface has now, by interface name. Feeds subnets that track a prefix; called only when one does |
| `traffic() -> Traffic` | Byte counters per device (`Counter(mac, ip, rx, tx)`: received and sent since the counter started, `mac` empty when unknown), the internet interface's `(rx, tx)` or `None`, and a `boot` string that changes when the router restarts. Feeds the telemetry; counters may start over at any time. See [telemetry](telemetry.md) |

`leases()`, `traffic()` and `prefixes()` raise `Unsupported` in the base class, so an adapter that cannot do them
leaves them out. The app then says the router cannot do it, and nothing else depends on it.

Register it in `ADAPTERS` in `ip_manager/sync/__init__.py` with a label and a factory that builds it
from the settings. It then appears under **Settings › Router › Type**. Put the router's protocol (SSH,
HTTP API…) behind a small transport object, as `sync/ssh.py` does, so tests can swap in a fake; see
`tests/fake_router.py`.
