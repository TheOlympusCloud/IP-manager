# Notifications

IP Manager can tell you when something happens on the network, without you opening the app: a new
device in the inbox, a host that went offline or came back, a host whose uptime check finds it down
or back up, a sync that failed, or a host whose traffic spikes. Messages go to one or more
**channels**: ntfy, Gotify, a webhook that receives JSON, or email over SMTP.

Nothing is sent until you add a channel, and every channel can be turned off on its own.

## Adding a channel

**Settings › Notifications › Add a channel**, then pick the type:

| Type | Settings | Secret (optional unless noted) |
|---|---|---|
| **ntfy** | Server (`https://ntfy.sh` or your own), topic | Access token, for a protected topic |
| **Gotify** | Server | Application token (**required**): create an application in Gotify and copy its token |
| **Webhook (JSON)** | Address | Bearer token, sent as `Authorization: Bearer <token>` |
| **Email (SMTP)** | SMTP server, port, encryption (STARTTLS, TLS, or none for a LAN relay that takes mail without signing in), user name, From, To | Password, when a user name is set. A user name needs STARTTLS or TLS, so the password never goes out in clear |

Give the channel a **name** (lowercase letters, digits and `-`, such as `phone`), tick the events it
should get, and save. Then press **Send test**: the result shows next to the channel and in the
history. A test ignores quiet hours and the other limits below.

On ntfy.sh, anyone who knows a topic can read it and post to it. Use a long, random topic name, or
an access token on a reserved topic, or your own ntfy server.

### Secrets

Tokens and passwords are never typed into the Settings page or stored in the database. Each channel
reads its secret, by name, from:

1. the environment variable `IPM_NOTIFY_<NAME>_SECRET` (the name in capitals, `-` as `_`): channel
   `my-phone` reads `IPM_NOTIFY_MY_PHONE_SECRET`. Set it in `/etc/ip-manager/env`;
2. otherwise the file `<notify.secret_dir>/<name>`, by default `/var/lib/ip-manager/notify/<name>`.

```sh
install -d -m 700 -o ip-manager -g ip-manager /var/lib/ip-manager/notify
install -m 600 -o ip-manager -g ip-manager /dev/null /var/lib/ip-manager/notify/phone
nano /var/lib/ip-manager/notify/phone     # paste the token, save
```

The Settings page shows where each channel's secret was found, never its value. Renaming a channel
changes where its secret is looked for. The secret is read at every send, so a new token works
without a restart.

## Events

Each channel gets only the events ticked for it.

| Event | When | Title example |
|---|---|---|
| **New device in the inbox** | A scan finds devices that are not in the inventory. One message per scan of a source: the device, or a list when it finds several (the first scan of a network finds them all at once) | `New device: esp32-kitchen` |
| **Host offline or back online** | After each successful router lease scan, IP Manager compares which hosts are online (heard from within `offline_after` minutes, Settings › General) with how each was last reported. All changes of one scan go in one message | `nas is offline`, `nas is back online`, `3 hosts offline, 1 host back online` |
| **Uptime check: host down or back up** | After a round of [uptime checks](uptime.md), the hosts whose state changed. A host is down, or back up, once `uptime.flap_threshold` checks in a row agree. All changes of one round go in one message | `nas is down`, `nas is back up`, `2 hosts down, 1 host back up` |
| **Sync failed** | A dry run or an apply fails, from the Sync page or from `ip-manager sync` | `Sync with openwrt-main failed` |
| **Traffic spike** | After a traffic reading, a host moved more than the spike limit (needs [telemetry](telemetry.md)) | `Traffic spike: nas` |
| **Scheduled backup failed** | A scheduled [backup](backup.md), or `ip-manager backup`, could not be written | `Backup failed` |

Details:

- **Offline**: a host goes offline when the router has not heard from it for `offline_after` minutes,
  so the message comes at the first lease scan after that (by default within 20 minutes). If the lease
  scan fails, for example because the router cannot be reached, nothing is checked, so an unreachable
  router does not make every host look offline. The very first check, and a host that starts being
  watched, only take note. Hosts the router never sees (see
  [last seen](import-sources.md#router-leases-lease)) are never reported.
- **Nothing is left wrong**: each host's state is remembered as it was last *sent*. A change that was
  skipped (quiet hours, a repeat, the hourly limit, every channel failing) goes out at the first scan
  that allows it, if the host is still in that state; if it came back meanwhile, nothing is sent.
  When one channel gets the message and another fails, the failed one misses that change.
- **Only some hosts**: phones that leave home go offline every day. Tag the hosts you care about,
  for example `watch`, and set *Offline alerts for hosts tagged* to that tag; empty means every host.
- **Traffic spike**: the rate is a host's download plus upload between two readings. A spike is a
  rate above *Spike above* (`notify.spike_mbps`, 100 Mbit/s by default; 0 turns spikes off). With
  *And above … × its usual rate* (`notify.spike_factor`) set, the rate must also be that many times the
  host's usual rate: its average over the hours it moved data in the last 7 days. A device with no
  history yet is judged by the limit alone. Devices that are not hosts yet are reported by address.
  The internet link itself is not.

## Rules against spam

All in **Settings › Notifications**, or the config file and environment:

| Setting | Key | Default | Meaning |
|---|---|---|---|
| Same message again after | `notify.cooldown` | 60 | Minutes. The same event about the same thing (this host offline, this device new, a sync with this router failing) is sent once per channel in this time; repeats are skipped. A host that keeps dropping off and coming back sends one *offline* and one *back online* in this time, then its state as it is when the time is up |
| At most | `notify.max_per_hour` | 20 | Messages one channel tries in an hour; more are skipped |
| Quiet from / until | `notify.quiet_start`, `notify.quiet_end` | none | `HH:MM` in the server's local time (in quotes in the config file); the window may run past midnight (`22:00` to `07:00`). Messages in it are skipped, not delayed. Set both or neither |
| Offline alerts for hosts tagged | `notify.watch_tag` | none | See above |
| Spike above | `notify.spike_mbps` | 100 | Mbit/s, see above |
| And above … × its usual rate | `notify.spike_factor` | 0 | See above; 0 uses the limit alone |
| Keep the history for | `notify.history_days` | 30 | Days |

Not on the Settings page: `notify.timeout` (seconds to wait for a channel, 10) and
`notify.secret_dir` (see [secrets](#secrets)).

Sending happens in the background job or the request that found the event, one channel after the
other. A channel that is down costs up to `notify.timeout` seconds and does not stop the others.

## History

**Settings › Notifications › notification history** lists every message: when, which channel, and
whether it was sent, failed (with the channel's error) or skipped (quiet hours, a repeat, or the
hourly limit). Deleting a channel keeps its history.

## Webhook format

The webhook gets a `POST` with `Content-Type: application/json`:

```json
{
  "event": "presence",
  "title": "nas is offline",
  "message": "10.0.10.10 in Servers, last seen 18 Dec, 09:12.",
  "key": "presence:12-",
  "high": true,
  "at": "2026-12-18T09:31:05+00:00",
  "data": {"hosts": [{"id": 12, "hostname": "nas", "ip": "10.0.10.10", "online": false}]}
}
```

`event` is `new_device`, `presence`, `uptime`, `sync_failed`, `traffic_spike`, `backup_failed` or `test`. `high` marks messages
that deserve attention (a host offline or down, a failed sync). `data` holds details for automations:

| Event | `data` |
|---|---|
| `new_device` | `source`, and `devices`: a list of `{mac, ip, ipv6, name}` (`ipv6` is empty unless the device has a DHCPv6 lease, see [IPv6](ipv6.md#dhcpv6-leases)) |
| `presence` | `hosts`: a list of `{id, hostname, ip, online}`, one per host that changed |
| `uptime` | `hosts`: a list of `{id, hostname, ip, up, since}`, one per host that changed, plus `error` (the failed check) for a host that is down |
| `sync_failed` | `run` (its ID in the sync history), `router`, `dry_run`, `actor`, `error` |
| `traffic_spike` | `device` (MAC, or address), `ip`, `host` (hostname or null), `bits_per_second` |
| `backup_failed` | `error` |

Any 2xx answer counts as delivered. Redirects are not followed, so a token is never sent to another
address. ntfy and Gotify get `high` as a higher priority.

## Writing a channel type

A channel type is a class in `src/ip_manager/notify/channels.py`, registered in `KINDS`:

```python
class Pushover(Channel):
    label = "Pushover"
    params = (Param("user", "User key", pattern=r"[A-Za-z0-9]{30}", hint="30 letters and digits."),)
    credential = "Application token"
    credential_required = True

    def target(self) -> str:
        return self.p["user"][:6] + "…"

    def send(self, msg: Message) -> None:
        post_json(
            "https://api.pushover.net/1/messages.json",
            {"token": self.secret, "user": self.p["user"], "title": msg.title, "message": msg.body},
            {},
            self.timeout,
        )


KINDS["pushover"] = Pushover
```

`params` declares the fields; the Settings form, the checks (`type` is `text`, `url`, `port`,
`select`, `email` or `emails`), the secret lookup, *Send test*, the rules and the history then work
with no other change. A check across fields goes in the classmethod `check(values)`, as `Email` does
for a user name without encryption. `send` raises `NotifyError` with a short message when delivery fails.
`tests/test_notify.py` tests the built-in types against a local HTTP server and a fake SMTP server.

To send a new event, add it to `EVENTS` in `src/ip_manager/notify/__init__.py` and call
`notify.emit(con, settings, Message(event, title, body, key))` where it happens. `emit` never raises.
