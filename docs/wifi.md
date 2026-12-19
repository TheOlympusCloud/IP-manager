# Wi-Fi

IP Manager can list the devices connected to the router's own Wi-Fi: which access point and band each
one uses, how strong its signal is, its link rates and how long it has been connected. Use it to find
the device with a weak signal, to check that a camera stays on 2.4 GHz, or to see an unknown device that
is on the network right now.

It is off by default. Turn on **Read Wi-Fi clients** under Settings › Import sources, or set
`wifi.enabled: true` in the config file.

## Router setup

The router reports its Wi-Fi clients through rpcd-mod-iwinfo, which LuCI already installs. If the
Wi-Fi read fails with *The router lists no Wi-Fi on ubus*, install `rpcd-mod-iwinfo` under System ›
Software. It works over both transports. Over ubus, the login's ACL needs the `iwinfo` entry shown in
[adapters](adapters.md#over-ubus-instead-of-ssh).

## When it is read

At each lease scan (every `leases.interval` minutes, 5 by default, or when you press **Scan now** or
**Read now**), right after the DHCP leases. So router leases must be on too. A failed Wi-Fi read does not
fail the lease scan. The pages keep showing the last good read, with a banner saying why the latest one
failed.

Every device on the router's Wi-Fi counts as heard from just now for **last seen**. An access point
drops a device it has not heard from in a few minutes, so a device on the list is present. This also
covers devices with a static address, which never show up in the leases.

## Where it shows

- **Hosts**: two columns, *Wi-Fi* (network and band) and *Signal*, for hosts whose MAC is on the Wi-Fi.
  They are hidden while the Wi-Fi view is off.
- **A host's page**: a Wi-Fi section with the signal, the link rates down and up, how long it has been
  connected, the network, band and channel, the access point interface and how long the device has
  been idle.
- **Wi-Fi page** (the *Wi-Fi* button on the Hosts page, or *Open Wi-Fi* on the Overview): every access
  point with its device count, and every device, whether it is a host, waiting in the inbox, or unknown.
- **Overview**: the access points and how many devices each has.

## What the fields mean

| Field | From `iwinfo` | Meaning |
|---|---|---|
| Network | `info` `ssid` | The SSID of the access point interface |
| Band, channel | `info` `frequency`, `channel` | 2.4, 5 or 6 GHz, from the frequency |
| Access point | interface name, `info` `phy` | The router (IP Manager knows one router), its radio and interface, e.g. `phy1 · phy1-ap0` |
| Signal | `assoclist` `signal` | How strongly the access point hears the device, in dBm. −60 or more is good, −60 to −70 fair, below −70 weak |
| Link rate down | `assoclist` `tx.rate` | The rate of the last frame the access point sent to the device |
| Link rate up | `assoclist` `rx.rate` | The rate of the last frame it received from the device |
| Connected for | `assoclist` `connected_time` | Since the device last joined |
| Idle | `assoclist` `inactive` | Since the access point last heard from it |

Link rates are what the radio negotiated, not throughput. A phone that is asleep shows low rates until
it wakes.

Interfaces in client or mesh mode (the router joining another network) are skipped, because their list
holds the network they join, not devices.

## Limits

- Only the router's own access points. Devices on a separate access point or mesh node that is not
  the router do not show.
- A device that uses a private (random) MAC per network is matched to a host only while that MAC
  matches the host's. See [devices](devices.md#private-macs).
- The data is a snapshot from the last scan. It is not kept as history.
