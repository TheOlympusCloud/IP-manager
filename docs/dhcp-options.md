# DHCP options

A DHCP reservation can get more than its address from the router: its own lease time, another gateway,
other DNS servers, a network boot (PXE) file, and any other DHCP option. Use it to keep a camera off the
internet (no gateway), to point a lab machine at a test DNS server, or to boot a machine from the
network.

They are set in the **DHCP options** part of a host's form (it shows for reservations only) and of a
subnet's form, where they are the defaults of every reservation in the subnet. A static host gets none:
it does not ask the router for its address.

## The fields

| Field | What the device gets | Written as |
|---|---|---|
| Lease time | How long its lease lasts before it renews it. A number with `s`, `m`, `h`, `d` or `w`, or `infinite`; at least `2m`. Empty: the pool's lease time | `leasetime` on its reservation |
| Gateway | The router address it sends traffic out through (DHCP option 3). Must be in the subnet, or for a block (a subnet without a gateway inside another) in the network around it | `3,<address>` |
| DNS servers | Up to 4 DNS servers, comma separated (DHCP option 6) | `6,<address>,<address>` |
| Boot file | The file a network boot (PXE) loads, such as `pxelinux.0` or `ipxe.efi` | a boot section |
| Boot server | The TFTP server that has the boot file (the "next server"). Empty: the router itself | a boot section |
| Other options | Any other option, one per line, as dnsmasq takes them: the number or `option:`name, a comma and the value | `<option>` |

Other options, for example:

```
42,10.0.10.1
option:domain-search,home.arpa
3
```

- `42,10.0.10.1`: an NTP server.
- `option:domain-search,home.arpa`: a DNS search domain.
- `3` with no value: no gateway at all, for a device that must stay off the internet.

The values may hold letters, digits and `. _ - : , / +`, no spaces or quotes. Options 3 and 6 have their
own fields; write them as other options only to send them empty. The lease time (option 51) has its own
field. Write each option once: `42,…` and `option:ntp-server,…` are the same option.

dnsmasq does not start when it cannot read an option, and then the network has no DHCP and no DNS. So
each option is checked the way dnsmasq reads it before it is saved:

- A name must be one dnsmasq knows (`dnsmasq --help dhcp` lists them). The ones dnsmasq sets itself,
  such as `client-id` or `hostname`, are refused. The newest (91, 92, 108 and 114) are taken by number
  only, since an older dnsmasq on the router does not know their names.
- Options that carry addresses (3, 6, 42, 44, 150 and the others dnsmasq marks so) take IPv4 addresses,
  comma separated.
- `domain-search` (119) takes domain names.
- For any other option, a value made of digits, dots and commas, such as `1.5`, is read as addresses,
  so it must be addresses. A plain number, or text with a letter in it, is fine.

## Subnet defaults

A subnet's DHCP options apply to the reservations in it, and only to those: a host in a block inside a
network gets the block's defaults, not the network's. A host's own value wins field by field: a host
with its own lease time still gets the subnet's DNS servers. Other options merge by option, so a host's
`42,…` replaces the subnet's `42,…` and keeps the rest. A host's `3` with no value removes the subnet's
gateway for that host only.

Devices that take an address from the pool are not affected. The pool's settings stay on the router
(Network › Interfaces › the interface › DHCP Server in LuCI); IP Manager does not change them.

The host's page lists what it gets, marking each value that comes from its subnet.

## What is written to the router

On OpenWrt the options go in the reservation's own section in `/etc/config/dhcp`, so they reach that
device and no other. dnsmasq tags the device with the section's name and sends the options for that tag:

```
config host 'ipm_pxe_box'
	option name 'pxe-box'
	option mac '9c:6b:00:00:00:30'
	option ip '10.0.10.30'
	option dns '1'
	option leasetime '12h'
	option networkid 'ipm_pxe_box'
	list dhcp_option '3,10.0.10.254'
	list dhcp_option '6,10.0.10.53,1.1.1.1'

config boot 'ipm_pxe_box_PXE'
	option networkid 'ipm_pxe_box'
	option filename 'pxelinux.0'
	option servername '10.0.10.5'
	option serveraddress '10.0.10.5'
```

A network boot needs a `config boot` section: the boot file and the next server go in fields of the DHCP
answer that no option can set. It belongs to the reservation: it is written, changed and deleted with
it. dnsmasq skips a boot server without a server name, so the server's address is also its name.

The Sync page shows the options in the changes and in the config diff, like every other change.
Nothing is sent before you apply.

## Checking it on the device

After an apply, renew the device's lease (reconnect it, or `dhclient -r && dhclient` on Linux) and check
what it got: `ip route` for the gateway, `/etc/resolv.conf` or `resolvectl` for DNS. On the router,
`logread -e dnsmasq-dhcp` shows each answer, and `cat /var/etc/dnsmasq.conf.*` shows the `dhcp-host`,
`dhcp-option` and `dhcp-boot` lines made from the sections.
