# Vendors, device types and private MACs

## MAC vendors

Every MAC is looked up in the IEEE registry of MAC address blocks (MA-L, MA-M and MA-S). A copy ships
with the app in `src/ip_manager/data/oui.tsv`, so the lookup needs no network. The vendor shows in the
hosts table (its own column, and the search looks at it), on the host page and in the inbox.

The IEEE hands out new blocks every week, and a device from a block newer than the list shows no
vendor. To refresh the list on the server:

```sh
ip-manager update-oui
```

It downloads `oui.csv`, `mam.csv` and `oui36.csv` from `standards-oui.ieee.org` and writes
`<data_dir>/oui.tsv` (or the file in `oui_file`). From then on the app reads that file instead of the
bundled one, and picks up later refreshes without a restart. If a download fails, or a file is not a
registry CSV, the old list stays as it was. A monthly run from cron or a systemd timer is plenty.

On a server without internet access, download the three files elsewhere and pass them:
`ip-manager update-oui oui.csv mam.csv oui36.csv`. The arguments can also be other URLs, for a mirror.

Blocks registered as *Private*, and the IEEE's own blocks that MA-M and MA-S are carved from, are left
out: they say nothing about the device.

To refresh the copy that ships with the app, from a checkout:
`uv run ip-manager update-oui --output src/ip_manager/data/oui.tsv`.

## Device type

Each device in the inbox gets a guess at what it is. It shows next to the device's name and goes into
the suggestion as a tag, so one-click **Approve** saves it with the host. **Edit** shows it in the
Tags field, where you can change or remove it.

| Tag | Shown as | Typical hints |
|---|---|---|
| `vm`, `lxc` | Virtual machine, LXC container | Proxmox guests; a Proxmox or VMware MAC |
| `container` | Container | Docker containers |
| `vpn` | VPN peer | Tailscale devices and WireGuard peers |
| `phone`, `tablet` | Phone, Tablet | `iPhone-…`, `Galaxy-…`, `Pixel-7`, `iPad` |
| `computer` | Computer | `DESKTOP-…`, `MacBook…`, `laptop`; Raspberry Pi, Intel, Dell, Lenovo MACs |
| `camera` | Camera | `cam`, `doorbell`; Hikvision, Dahua, Reolink MACs |
| `printer` | Printer | `print`, `epson`; Brother, Epson, Canon MACs |
| `media` | TV or speaker | `tv`, `chromecast`, `sonos`, `shield`; Roku, Sonos MACs |
| `console` | Game console | `ps5`, `xbox`, `nintendo` |
| `nas` | NAS | `nas`, `diskstation`, `truenas`; Synology, QNAP MACs |
| `iot` | IoT device | `ESP_…`, `shelly…`, `tasmota`, `plug`; Espressif, Tuya, Shelly MACs |
| `network` | Network gear | `ap`, `switch`, `unifi`, `repeater`; Ubiquiti, MikroTik MACs |

The order is: the source, when it knows (Proxmox, Docker, Tailscale, WireGuard); then the name the
device asked for, with the model it announced over mDNS or SSDP; then the vendor. A name is the
better hint: an Espressif chip can sit in a plug or in a TV. Apple, Samsung, Google or Amazon say
nothing on their own, so a device with only such a vendor gets no guess. The rules are the
`NAME_RULES` and `VENDOR_RULES` lists in `src/ip_manager/devices.py`.

## Private MACs

A MAC with the *locally administered* bit set (the second-lowest bit of the first byte, so the second
hex digit is 2, 6, A or E) was made up by the device. Phones, tablets and laptops do this for each
Wi-Fi network (a "private Wi-Fi address"), and may change it later: when the network is forgotten, when
the device is reset, or on a timer. A reservation or "last seen" tied to the old MAC then stops working.

These MACs get a **Private MAC** badge in the inbox, in the hosts table and on the host page. The
inbox and the host page also explain how to give the network the device's real MAC:

- **iPhone, iPad**: Settings › Wi-Fi › ⓘ next to the network › Private Wi-Fi Address › Off.
- **Android**: Settings › Network & internet › Internet › ⚙ next to the network › Privacy › Use device
  MAC. On Samsung: Settings › Connections › Wi-Fi › ⚙ next to the network › MAC address type › Phone MAC.
  Menu names differ a little between vendors and versions.
- **Windows, macOS**: the network's settings have a similar switch (*Random hardware addresses*,
  *Private Wi-Fi address*).

The device then reconnects with its real MAC and shows up in the inbox again. Add that one and ignore
the old one, or, for a host you already have, **Merge** it into the host so the reservation moves to
the real MAC.

Virtual machines and containers often have such MACs too, and there they are fine: they do not
change. Proxmox guests get no badge for that reason; for other VMs, ignore it. The add form also warns
when a reservation uses a private MAC.
