# Uptime checks

IP Manager can check, from the server it runs on, whether a host answers: a ping, one or more TCP
ports, or both. You see the state in the hosts table, the uptime and latency on the host's page,
and the hosts that are down on the Overview. A host going down or coming back can send a
[notification](notifications.md).

Nothing is checked until you turn a check on for a host.

## Turning a check on

Edit the host and fill in **Uptime check**:

- **Ping it**: one ICMP echo per check;
- **TCP ports**, comma separated, such as `22, 443`, at most 8: each one must accept a connection.
  A port that refuses the connection (nothing listens on it) fails the check.

With both, the ping goes first, then each port in turn. A check passes when every one of them
answered, and stops at the first that did not: its error (`port 443: connection refused`,
`ping: no answer within 2 s`) shows on the host's page and in the notification. The latency is the
first one's: the ping round trip, or the first port's connect time.

The [REST API](api.md) takes the same fields on a host: `check_ping` (true or false) and
`check_ports` (a list of numbers).

Checks go out from the IP Manager server, so the router's firewall must let them through when the
host is in another subnet or VLAN. Uptime checks use the host's IPv4 address, also when it has an IPv6 one.

## Ping without root

Ping uses an unprivileged ICMP echo socket (`SOCK_DGRAM`, `IPPROTO_ICMP`). It needs no root and no
capability such as `CAP_NET_RAW`. It only needs the service's group to be inside the sysctl
`net.ipv4.ping_group_range`.

- On a VM or a privileged container, systemd opens that range to every group, so ping works as is.
- In an **unprivileged LXC** (the Proxmox default), the range stays closed (`1 0`). The install
  script then opens it to the `ip-manager` group only, in `/etc/sysctl.d/60-ip-manager-ping.conf`,
  and applies it.

To do the same by hand, as root inside the container:

```sh
echo "net.ipv4.ping_group_range = $(id -g ip-manager) $(id -g ip-manager)" > /etc/sysctl.d/60-ip-manager-ping.conf
sysctl -p /etc/sysctl.d/60-ip-manager-ping.conf
cat /proc/sys/net/ipv4/ping_group_range   # the group's number, twice
```

The change works at once, without a restart. While ping is not allowed, Settings › Uptime checks
says so. A host that also has TCP ports is then checked on those alone. A host with ping only
stays *unknown* and is never reported as down.

## Down, back up, and flapping

A host's first result sets its state at once. After that, the state changes only when
`uptime.flap_threshold` checks in a row (3 by default) disagree with it. One lost ping does not make
a host *down*, and one answer does not make it *back up*. *Down since* is the time of the first
failed check of that run. While a change is being confirmed, the host's page says how many checks
in a row disagreed so far.

| Where | What it shows |
|---|---|
| **Hosts** table | A dot after the name: green up, red down, grey no result yet. Hover it for the latency or the error |
| **Host** page › Uptime | The state and since when, the uptime over 24 h, 7 d and 30 d, the last latency, the last error, and a latency line over the last 24 hours in 15-minute averages, with a red band where a check failed |
| **Overview** › Down now | Every host that is down, with since when and why; or a line saying every checked host answers |

Hosts that have a check but no result yet (the first round has not run, or a ping-only host while
ping is not allowed) are counted apart on the Overview, never as answering. If a round of checks
fails as a whole (a database error, say), Settings, the Overview and the host page say so with the
error, and the next round runs at the next interval.

Uptime is the share of checks that passed. A host that was not checked (checks off, or the app
stopped) does not count as down for that time.

## Notifications

Tick **Uptime check: host down or back up** for a channel in Settings › Notifications. After each
round of checks, the hosts that changed go out in one message: `nas is down`, `nas is back up`, or
`2 hosts down, 1 host back up`. A host's first state, and a host that just got a check, only take
note.

The rules against spam apply as for the other events (same message again after, hourly limit). Each
host's state is remembered as it was last sent. A change that was skipped, or that every channel
failed to deliver, goes out at a later round if it still holds. In quiet hours, changes wait
without being tried, and go out after the quiet hours if they still hold. The webhook gets
`"event": "uptime"`, see the [webhook format](notifications.md#webhook-format).

## Settings

In **Settings › Uptime checks**, or the config file and the environment:

| Setting | Key | Default | Meaning |
|---|---|---|---|
| Check every | `uptime.interval` | 60 | Seconds between rounds, at least 10. `0` (Off) stops every check and keeps the results |
| Wait for an answer for | `uptime.timeout` | 2 | Seconds, per ping or port. A slower answer counts as none |
| Down or back up after | `uptime.flap_threshold` | 3 | Checks in a row that must agree before the state changes |
| Hosts checked at once | `uptime.concurrency` | 16 | At most. The others wait for a free slot |
| Keep per-minute results for | `uptime.minute_days` | 2 | Days. Used by the 24 h uptime and the latency line |
| Keep hourly results for | `uptime.hourly_days` | 31 | Days. Used by the 7 d and 30 d uptime |

A round takes at most about (1 + ports) × timeout per host, divided over the hosts checked at once.
If a round runs longer than the interval, the next one starts when it ends.

## Storage

Each result is added to a per-minute row and an hourly row for its host: the number of checks,
how many passed, and their latency. Nothing else is kept per check. With 20 hosts checked every
minute that is about 58,000 per-minute rows and 15,000 hourly rows. Each kind is deleted after its
own number of days, checked once an hour. Deleting a host deletes its results. Turning its check off
forgets its state and keeps its results until they age out. Backups include all of it.
