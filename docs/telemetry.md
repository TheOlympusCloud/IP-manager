# Telemetry: traffic per host

IP Manager reads traffic counters from the router itself and keeps the history in its own database.
No Prometheus, Grafana or other monitoring software is involved.

With telemetry on you get:

- a **24 h traffic** column in the hosts table (download plus upload, sortable);
- a **host page** (click a hostname) with download and upload over 1 h, 24 h, 7 d, 30 d or 1 y;
- on the **overview**: internet totals and a chart, the busiest hosts and totals per subnet, for the
  last 24 hours;
- on the [network map](topology.md#traffic-arrows): arrows that move faster and brighter the more
  traffic a line carries now;
- a read-only **JSON API** for your own scripts and tools.

## What is counted

Only traffic between a host and the internet. Traffic between your own subnets (inter-VLAN) and
between two devices in the same subnet is not counted. The UI repeats this under every traffic view.

- The router only sees traffic that passes through it. Two devices on the same switch, VLAN or
  Proxmox bridge talk to each other directly, so the router never sees that traffic.
- nlbwmon, the router package IP Manager reads, counts a connection only when exactly one end is in
  its local networks. Inter-VLAN traffic does cross the router, but both of its ends are local, so it
  is not counted either. See [the choice of collector](#why-nlbwmon) for the trade-off.
- The **internet** totals come from the router's internet interface, so they include the router's
  own traffic and every device, known or not.

## Router setup (in LuCI)

Everything below is done in the router's web interface. The menu names are from current LuCI; older
releases may name them slightly differently.

1. **Install nlbwmon.** Go to **System › Software** and click **Update lists…**. In **Filter**, type
   `luci-app-nlbwmon`. On the **Available** tab, click **Install…** next to `luci-app-nlbwmon`, then
   **Install**. This also installs `nlbwmon`, the service that does the counting.
2. **Check what nlbwmon treats as local.** Go to **Services › Bandwidth Monitor › Configuration**, tab
   **General Settings**. Every interface whose hosts you want counted must be covered, either by
   **Local interfaces** (pick each LAN and VLAN interface) or by **Local subnets** (their address
   ranges). The defaults cover `lan` and all private address ranges (10.0.0.0/8, 172.16.0.0/12,
   192.168.0.0/16), which suits most home networks. A host in a subnet that is not local is not counted
   at all. Click **Save & Apply** if you changed something.
3. Leave the other nlbwmon settings as they are. IP Manager keeps its own history, so nlbwmon does not
   need to keep its database on flash. Its accounting period does not matter either.
4. **Optional, if the numbers look too low:** look at **Network › Firewall › General Settings ›
   Routing/NAT Offloading**. With software or hardware flow offloading on, some routers stop counting
   offloaded connections. Download a large known file, then compare it with the host's chart. If the
   chart falls short, set **Flow offloading type** to **None** and **Save & Apply**. Offloading saves
   router CPU, so only turn it off if you need the numbers.

After a minute, **Services › Bandwidth Monitor** shows traffic per host. IP Manager now has data it
can read.

## Turning it on in IP Manager

**Settings › Telemetry**:

1. Click **Check the router now**. It should say how many addresses the router reported. If it says
   the router cannot report traffic per host, nlbwmon is missing (step 1 above).
2. **Internet interface**: the name of the internet interface on the router, as shown under
   **Network › Interfaces**. It is usually `wan`, also for PPPoE.
3. Turn on **Collect traffic per host** and click **Save**.

Telemetry uses the router connection from Settings › Router; nothing else needs setting up. It is
off by default, because it needs nlbwmon on the router.

| Setting | Key | Default | Meaning |
|---|---|---|---|
| Collect traffic per host | `telemetry.enabled` | off | Read the router every interval |
| Read every | `telemetry.interval` | 60 | Seconds between readings, at least 10. Shorter gives finer charts and asks more of the router |
| Internet interface | `telemetry.wan_interface` | `wan` | The router's name for its internet interface; gives the internet totals |
| Keep per-minute samples for | `telemetry.minute_days` | 2 | Days. Used by the 1 h and 24 h charts |
| Keep hourly totals for | `telemetry.hourly_days` | 30 | Days. Used by the 7 d and 30 d charts and the 24 h totals |
| Keep daily totals for | `telemetry.daily_days` | 365 | Days. Used by the 1 y chart and totals |

Each key can also be set in the config file or the environment
([configuration](configuration.md)); it is then locked on the Settings page.

A host whose traffic jumps can send a [traffic spike notification](notifications.md#events).

## How the numbers are made

Each reading is one SSH call to the router (over ubus, a few calls; see [adapters](adapters.md#over-ubus-instead-of-ssh)). It returns nlbwmon's byte counters per MAC and address
(`nlbw -c json -g mac,ip`), the byte counters of the internet interface, and the router's boot id.
IP Manager stores the difference to the previous reading.

The counters only grow, except when they start over, so a reading is compared with the one before it.
Some readings only set a new starting point and add nothing:

- the first reading;
- the first reading after the router restarted (its boot id changed);
- the first reading after a pause longer than an hour, or three intervals if that is longer. This
  happens when IP Manager was stopped or the router was unreachable. The traffic of the pause is not
  counted, rather than shown as one huge spike.

A counter that went down is skipped for one interval, and then counted from its new value. This
happens when nlbwmon starts a new accounting period, or restores an older copy of its data after a
restart. Counting the new value in full could count a whole month twice. At most one interval of
traffic is lost each time. The same applies to the internet interface, whose counters start over
when the link reconnects (PPPoE).

- **Devices**: traffic is kept per MAC. IPv6 addresses count towards their device's MAC. When the
  router does not know the MAC, the address is used instead.
- **Hosts**: a device's traffic belongs to the host with its MAC, else to the host with its address.
  This is decided when the data is shown, so a device's history follows it once you approve it from
  the inbox.
- **Unknown devices** appear as *Unknown* in the overview's busiest hosts. When the device is waiting
  in the inbox, its MAC links there.
- **Subnets**: the sum of their hosts, plus unknown devices whose network is the subnet. A host
  counts only in its own subnet, not again in a subnet around it or a block inside it, so the subnet
  totals add up.
- **Rates** are bytes × 8 divided by the length of the chart's step, in bit/s. The last point covers
  only the part of its step that has passed.

### Storage

Each difference is spread over the minutes it covers. It is added to a per-minute, an hourly and a
daily row in the same write, so there is no separate downsampling job. After each reading, rows older
than their retention are deleted. Daily rows follow UTC days.

A row takes about 50 bytes. With the defaults and every device busy all day: 50 devices take about
10 MB, 200 devices about 40 MB. Idle devices add nothing. **Delete collected data** in Settings
empties the table and compacts the database.

## API

Read only, JSON. `range` is `1h`, `24h` (default), `7d`, `30d` or `1y`. Bytes are bytes; rates are bit/s.
Times are UTC.

| Endpoint | Returns |
|---|---|
| `GET /api/traffic?range=24h` | Totals for the internet link, each host, unknown devices (with `in_inbox`) and each subnet |
| `GET /api/traffic/hosts/<id>?range=24h` | One point per step: `t`, `rx`, `tx`, `rx_bps`, `tx_bps` |
| `GET /api/traffic/wan?range=24h` | The same for the internet link |

`rx` is download (received by the host) and `tx` is upload.

These endpoints are part of the [REST API](api.md) and also answer at `/api/v1/traffic`,
`/api/v1/traffic/hosts/<id>` and `/api/v1/traffic/wan`. They answer to a signed-in browser session
or to a personal [API token](api.md#tokens) with the `read` scope:

```sh
curl -H "Authorization: Bearer $TOKEN" https://ipam.example.org/api/v1/traffic?range=24h
```

**Deprecated:** the shared token from `IPM_API_TOKEN` or `api_token_file` still opens these
endpoints for `GET`, at both addresses, and nothing else. The app logs a warning at start while it is
set, and Settings › API tokens shows a notice. Make a personal token with the `read` scope, move your
scripts to it, then remove the shared token and restart the service. It will be removed in a later
release.

```json
{
  "enabled": true, "range": "24h", "since": "2026-12-16T20:00:00+00:00", "until": "2026-12-17T20:00:00+00:00",
  "wan": {"rx": 134217728000, "tx": 40478597120},
  "hosts": [{"id": 4, "hostname": "nas", "ip": "10.0.10.14", "mac": "22:6a:e1:53:38:ae", "subnet": "Servers",
             "rx": 26843545600, "tx": 8160437862}],
  "unknown": [{"device": "16:1f:0c:cf:5f:79", "ip": "10.0.20.203", "rx": 104857600, "tx": 2097152, "in_inbox": true}],
  "subnets": [{"id": 1, "name": "Servers", "cidr": "10.0.10.0/24", "vlan": 10, "rx": 77094932480, "tx": 23408410624}]
}
```

## Why nlbwmon

| Collector | Counts | On the router | Downside |
|---|---|---|---|
| **nlbwmon** (used) | Each host's traffic to and from the internet, per MAC and address, IPv4 and IPv6 | One package, installed in LuCI. IP Manager only reads | Inter-VLAN traffic is not counted |
| conntrack accounting | Bytes per open connection | A kernel setting | Bytes of connections that close between two readings are lost. nlbwmon exists to fix exactly that |
| nftables counters per address | All routed traffic, inter-VLAN included | IP Manager would write firewall rules and keep them in step with the inventory | A faulty rule can break the router's firewall, and the counters reset on every firewall reload |

nlbwmon is the only option that needs no change to the router's configuration and gets the counts
right for short connections. If inter-VLAN counts are needed later, a second collector based on
nftables counters can be added behind the same adapter method (`RouterAdapter.traffic`, see
[adapters](adapters.md#writing-an-adapter)).

## Troubleshooting

| You see | Check |
|---|---|
| Settings says the router cannot report traffic per host | nlbwmon is not installed: router setup, step 1 |
| `nlbwmon did not answer as expected: Error while processing command…` | The nlbwmon service is not running. Start it under **System › Startup** (`nlbwmon`, **Start**) |
| A host never has traffic | Its subnet is not local in nlbwmon (step 2), or its traffic never leaves your network |
| No internet totals on the overview | The internet interface name in Settings › Telemetry does not match **Network › Interfaces** |
| Numbers look too low | Flow offloading (step 4) |
| A gap in a chart | IP Manager was stopped, the router was unreachable or restarted: [how the numbers are made](#how-the-numbers-are-made) |
