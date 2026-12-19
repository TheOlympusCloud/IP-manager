# Wake-on-LAN

IP Manager can wake a sleeping or powered-off machine with a Wake-on-LAN magic packet: a **Wake** button
on a host's page, a **Wake** action for the hosts selected in the hosts table, and an API call.

It is off by default. Turn on **Wake buttons** under Settings › Wake-on-LAN, or set `wol.enabled: true`
in the config file. Only admins see the buttons. A host needs a MAC address to be woken, and the machine
needs Wake-on-LAN turned on in its firmware (BIOS or UEFI) and, on Linux, on its network card
(`ethtool -s eth0 wol g`).

## How the packet is sent

A magic packet does not cross routers: it has to go out on the network the machine is in. The router is
on every one of them, so it sends it:

1. IP Manager asks the router which of its interfaces has the host's address in its network, and so
   which network device the packet must go out on, such as `br-lan` or a VLAN's `br-lan.40`.
2. The router runs `etherwake -i <device> <MAC>`.

When the router cannot send it (no router set, `etherwake` not installed, the router unreachable) and
this server has an address in the host's network, the server broadcasts the packet there itself, to the
network's broadcast address on UDP port 9. The network is the host's subnet, or for a host in a block
(a subnet without a gateway inside another), the subnet around it with a gateway. Turn this off with **Send it from this server when the router
cannot** (`wol.local: false`).

The message after each wake says how the packet went out, and why the router did not send it when this
server did. Every attempt while Wake-on-LAN is on, sent or not, is in the [audit log](audit-log.md) under
Hosts.

## Router setup (LuCI only)

In **System › Software**, press *Update lists…*, search for `etherwake` and install it. Nothing else needs
setting up; IP Manager picks the interface itself.

That is all over SSH. Over ubus, the login's ACL also needs the `/usr/bin/etherwake -i *` entry shown in
[adapters](adapters.md#over-ubus-instead-of-ssh): it lets the login run `etherwake` with any interface and
MAC, and nothing else.

The `luci-app-wol` package is not needed; it adds a Wake-on-LAN page to LuCI itself.

## From the API

`POST /api/v1/hosts/<id>/wake` with a token that has the `sync` scope, as for anything that contacts the
router. It answers `200` with how the packet went out, or `409` with why it was not sent:

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" $IPM/hosts/4/wake
{"sent": "Sent by the router on br-lan"}
```

## When nothing wakes up

- Check that the packet leaves: on the router, `tcpdump -i br-lan ether proto 0x0842` shows etherwake's
  packets (this needs the `tcpdump` package).
- Many machines only wake from sleep, or from off when they were shut down cleanly; some need *Deep
  sleep* or *ErP* turned off in the firmware.
- Most Wi-Fi devices cannot be woken. Wake-on-LAN is for wired network cards.
