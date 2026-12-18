# Home Assistant

The IP Manager integration for Home Assistant shows your hosts as presence trackers, the traffic of
the internet link and of chosen hosts, how many hosts are down and how many devices wait in the
inbox, and whether the router is in sync. It reads the [REST API](api.md) with a token that can only
read, so Home Assistant cannot change anything in IP Manager.

It ships in this repository, in `custom_components/ip_manager`, and installs through HACS. Nothing
changes in IP Manager until you set it up in Home Assistant.

## Setting it up

You need Home Assistant 2026.10 or newer with [HACS](https://hacs.xyz), and the address of IP
Manager as Home Assistant can reach it.

1. **Make a token in IP Manager.** Open the user menu (top right), **Password & API tokens**. Name it
   `home-assistant`, tick **read** only, choose when it expires, and press **Create token**. Copy the
   token: it is shown once.
2. **Add the repository to HACS.** In Home Assistant, open **HACS**, then **⋮** (top right) ›
   **Custom repositories**. Paste `https://github.com/TheOlympusCloud/IP-manager`, choose the type
   **Integration**, and press **Add**.
3. **Download it.** Search HACS for **IP Manager**, open it and press **Download**. Then restart Home
   Assistant: **Settings › System**, **⋮** › **Restart Home Assistant**.
4. **Add the integration.** **Settings › Devices & services › Add integration**, search for
   **IP Manager**, and fill in:
   - **URL**: the address you open IP Manager at, such as `https://ipam.home.arpa`;
   - **API token**: the token from step 1;
   - **Verify the SSL certificate**: leave it on, unless IP Manager uses a self-signed certificate.
5. **Choose the hosts.** On the IP Manager card, press **Configure** and pick the hosts to follow.
   None are chosen at first, so a network with 200 hosts does not get 600 entities. Change the
   choice here at any time; the entities of a host you remove are deleted.

Without HACS, copy the `custom_components/ip_manager` folder into the `custom_components` folder of
your Home Assistant configuration, restart, and go on from step 4.

## What you get

Home Assistant asks IP Manager for everything once a minute.

| Entity | On the device | Shows |
|---|---|---|
| **Hosts down** | IP Manager | Hosts whose [uptime check](uptime.md) does not answer |
| **Devices in the inbox** | IP Manager | Found devices waiting for a decision |
| **Router sync** | IP Manager | *Problem* while changes wait to be applied or the last apply failed, *OK* when the router is in sync, unknown without a router. Its attributes: `pending_changes`, `last_result`, `last_run`, `last_error` |
| **Internet download (24 h)**, **Internet upload (24 h)** | IP Manager | Bytes over the last 24 hours, shown in GB |
| Presence tracker, named after the host | each chosen host | *Home* or *Away*, with its IP, MAC and hostname |
| **Download (24 h)**, **Upload (24 h)** | each chosen host | The host's bytes over the last 24 hours |

The traffic sensors exist only while [telemetry](telemetry.md) is on in IP Manager. After turning it
on, reload the integration (**⋮** on its card › **Reload**) to get them. The 24 h totals move with the
window, so they go down as well as up; they are not counters.

**Home or away.** A host with an uptime check is home while the check answers, and away once it
does not, after the same flap threshold as the Overview. A host without a check is home while the
router has heard from it within *Offline after* (Settings › General in IP Manager). While
checks are off in IP Manager, every host follows the router.

Each chosen host is a device in Home Assistant, with a link to its page in IP Manager. A host deleted
in IP Manager turns its entities unavailable; remove it under **Configure** to delete them.

## When the token stops working

When the token expires, is revoked or loses the read scope, Home Assistant lists IP Manager under
**Settings › Devices & services** as needing re-authentication. Make a new token as in step 1, press
the button next to it, and paste the token. The entities and their history stay.

A [restore](backup.md#restore) in IP Manager revokes every token, so this happens after each restore.

## Troubleshooting

| You see | Check |
|---|---|
| *IP Manager refused the token* | The token is complete (`ipm_` and 43 more characters), not expired or revoked, and has the read scope |
| *IP Manager did not answer at this URL* | Open the URL from a browser on the same network as Home Assistant. Behind a reverse proxy, use the proxy's address. With a self-signed certificate, turn off certificate checks |
| No traffic sensors | Telemetry is off in IP Manager, or was turned on after the integration was added: reload it |
| A host stays away | Its uptime check fails (see its page in IP Manager), or, without a check, the router has not heard from it: [last seen](import-sources.md#router-leases-lease) |
| Requests answered `429` in the Home Assistant log | Too many wrong tokens came from Home Assistant's address: fix the token, and the block ends within 15 minutes |

## Development

The integration's tests run on Home Assistant's own test tools, apart from the app's tests, since
they need Python 3.14 and Home Assistant itself. They use recorded answers and no network:

```sh
cd integrations/homeassistant
uv run --no-project --python 3.14 --with-requirements requirements-test.txt pytest
```

`requirements-test.txt` pins the Home Assistant version they run against.
