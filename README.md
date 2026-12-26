# IP Manager

A small self-hosted web app that is the source of truth for a home or lab network's
subnets and hosts, and writes them to the router's DHCP and DNS.

[![Teaser from the tour: the data flow to the router, the address map and a sync](docs/media/ip-manager-tour-teaser.gif)](docs/media/ip-manager-tour.mp4)

**[Watch the tour](docs/media/ip-manager-tour.mp4)** (3:25, [English captions](docs/media/ip-manager-tour.srt))

- **Subnets**: CIDR, VLAN, gateway, DHCP pool, with an address map of every /24. A subnet can sit
  inside another, such as a /24 block for databases inside a /16 server VLAN.
- **IPv6** (optional, per subnet): a static, ULA or tracked /64 prefix. Hosts keep only their interface
  ID (`::10`), so their addresses follow a prefix the ISP changes. Each host with one gets an AAAA
  record, a reservation also its DHCPv6 address, and the inbox reads odhcpd's DHCPv6 leases.
- **Hosts**: hostname, IP, MAC, type, tags, notes and source. A *static* host is set on the device
  and only gets a DNS name. A *reservation* is a DHCP reservation plus a DNS name. **DNS aliases** give
  a host more names (`jellyfin`, `media`), written to the router as CNAMEs.
- **Knows what a device is**: the vendor of every MAC from the IEEE registry, offline, with a command
  to refresh it; a guess at the device type (phone, camera, IoT…) for new devices; and a warning, with
  the fix for iPhone and Android, when a device uses a private (randomised) MAC that would break its
  reservation.
- **DHCP options per host** (reservations): lease time, gateway, DNS servers, network boot (PXE file and
  server) and any other DHCP option, with defaults per subnet. They go in the host's own section on the
  router and show in the diff like every other change.
- **Wake-on-LAN** (optional): a Wake button on each host and for the hosts you select, and an API call.
  The router sends the magic packet on the host's network with `etherwake`; when it cannot, the server
  sends it itself if it is on that network.
- **Checks before anything is saved**: no duplicate IPs, MACs or hostnames; every IP inside its subnet;
  static IPs and reservations outside the DHCP pool; valid hostnames. The add form suggests the next
  free address.
- **Router sync** through a pluggable adapter. OpenWrt with UCI, over SSH or over **ubus** with an
  rpcd login whose ACL allows only IP Manager's calls, so the server needs no root key. **OPNsense**
  (dnsmasq, or Kea with Unbound) and **MikroTik RouterOS 7** over their REST APIs, with a login
  limited to what IP Manager needs. You see a diff before applying, and on OpenWrt a dry run checks the
  change on the router without applying it. The router's DHCP and DNS entries are backed up before
  every apply, and the router reloads only when something changed. Every run is kept in a history.
- **DNS on Pi-hole or AdGuard Home** (optional): when they answer the network's DNS while the router
  hands out the addresses, the DNS names go there too, with the same diff, dry run and history. Only
  the records IP Manager wrote are ever changed. Their query log can drive "last seen" and name devices.
- **Finds devices by itself**: unknown MACs in the router's DHCP leases and the VMs and containers on
  Proxmox land in an inbox, each with a suggested name, address and type. Approve, merge into an
  existing host or ignore them; nothing is added or deleted without you. Hosts show when the router
  last heard from them, and hosts whose Proxmox guest was deleted are flagged.
- **More sources** (each optional): Docker, Podman or Portainer containers with their own address
  (macvlan, ipvlan); Tailscale devices and the router's WireGuard peers, so tunnel addresses get DNS
  names at home; and a passive mDNS/SSDP listener that names devices and their models ("Living Room
  TV", a printer's model) in the inbox and on host pages.
- **Wi-Fi clients** (optional): the access point, band, network, signal, link rates and connection
  time of every device on the router's Wi-Fi, in the hosts table, on each host's page and on a Wi-Fi
  page that also shows unknown devices. Being on Wi-Fi counts for "last seen".
- **Network map**: the router, its subnets and VLANs, the hosts in each, the Proxmox guests on their
  nodes and the Wi-Fi access points with their clients, as a graph you can drag and zoom. Moving
  arrows show the traffic now: the more, the faster and brighter. Hosts are coloured by state (up,
  down, offline) or by their traffic over 24 hours; click one to open it.
- **Labels with QR codes** for the rack: name, DNS name, IP and MAC, for one host or many, on Brother,
  Dymo or 2 × 1 in thermal labels or A4 and Letter sheets. Print from the browser, or download a PDF or
  PNG; the QR code opens the host's page.
- **Traffic per host**, read straight from the router (OpenWrt with nlbwmon) and kept in the app's own
  database: a 24 h column in the hosts table, charts per host over 1 h to 1 y, internet totals, the
  busiest hosts and totals per subnet, and a JSON API. No monitoring stack needed.
- **Uptime checks per host** (optional): a ping, TCP ports, or both, from the server, without root.
  A status dot in the hosts table, uptime over 24 h, 7 d and 30 d and a latency line on the host's
  page, and a *Down now* list on the Overview. A host is down or back up only once several checks in a
  row agree, so a lost ping does not page you.
- **Notifications** (optional) to ntfy, Gotify, a JSON webhook or email: a new device in the inbox, a
  host that went offline or came back, an uptime check finding a host down or back up, a failed sync,
  a traffic spike. Each channel picks its events, with quiet hours, no repeats within a set time, an
  hourly limit, a *Send test* button and a history of everything sent or skipped.
- **Audit log**: who changed what and when, with the values before and after, for hosts, subnets,
  settings, users, syncs and inbox decisions. Filter by area, person, text and dates.
- **Backup and restore**: one file with the database and the config file, plus the keys and secrets
  if you want them, encrypted with a passphrase. Download it, or let the app write one on a schedule
  to a folder, keeping the newest few. A restore from the Settings page or the command line shows
  what it would change first and keeps a copy of the data it replaces.
- **REST API** (`/api/v1`) for scripts, Ansible or Home Assistant: subnets, hosts, DNS
  aliases, inbox decisions and sync (preview, dry run, apply), with the same checks as the pages and an
  OpenAPI description. Each user makes their own **API tokens** with scopes (read, write, sync) and an
  expiry; they are shown once, stored as hashes, revocable, and in the audit log. Wrong tokens are
  throttled per address.
- **Home Assistant integration** (optional), installed through HACS and set up from the UI: a
  presence tracker and 24 h traffic for each host you choose, internet traffic, hosts down, devices in
  the inbox, and whether the router is in sync. It only reads, with a read token.
- **Git export** (optional): every change commits a YAML copy of the inventory to a git repository.
- **NetBox import** from CSV exports, for migrating an existing inventory.
- Local users (admin or read only), secure session cookies, CSRF protection, built to sit behind a
  reverse proxy.

Nothing about your network is built in: the domain, subnets, router and paths all come from the
config file, the environment or the Settings page.

## Install in an LXC (Proxmox)

Tested target: a Debian 12 or 13 (or Ubuntu 22.04+) container with Python 3.11 or newer. 512 MB of RAM
and 2 GB of disk is plenty.

1. Create the container. In Proxmox, keep the default *unprivileged* container with *nesting* on;
   the systemd unit uses sandboxing that needs it (see `deploy/ip-manager.service`).
2. Inside the container, as root:

   ```sh
   apt-get install -y git
   git clone https://github.com/TheOlympusCloud/IP-manager.git /opt/ip-manager/src
   /opt/ip-manager/src/deploy/install.sh
   ```

   The script installs Python packages into `/opt/ip-manager/venv`, creates the `ip-manager` user, the
   config `/etc/ip-manager/config.yaml`, the data folder `/var/lib/ip-manager`, an SSH key for the
   router and the systemd service `ip-manager`, then starts it. It prints the router key and a setup code.
3. Edit `/etc/ip-manager/config.yaml`: at least `listen` and `trusted_proxies` (see
   [Reverse proxy](#reverse-proxy)), then `systemctl restart ip-manager`.
4. Open the app and create the admin account with the setup code. The code is also in
   `/var/lib/ip-manager/setup-code` and in `journalctl -u ip-manager`. You can instead create the
   account on the command line with `ip-manager user add admin`.
5. In **Settings**, set the home domain and the router address, then press **Test**.

To upgrade: `cd /opt/ip-manager/src && git pull && ./deploy/install.sh`. The config and the data are kept.
To move to a new container, or rebuild a lost one, see [backup and restore](docs/backup.md#disaster-recovery-rebuilding-the-container).

### Reverse proxy

The app listens on plain HTTP and expects a reverse proxy in front of it to terminate TLS.

- When the proxy runs in the same container, keep `listen: 127.0.0.1:8080`.
- When it runs elsewhere, use `listen: 0.0.0.0:8080`, add the proxy's address to `trusted_proxies`,
  and firewall port 8080 to the proxy only.
- `X-Forwarded-For`, `-Proto`, `-Host` and `-Prefix` are honoured only from addresses in
  `trusted_proxies`, so the client IP used for login throttling cannot be spoofed.
- The session cookie is `Secure` by default. To try the app over plain HTTP on a trusted LAN first,
  set `cookie_secure: false`, and set it back afterwards.

Caddy example:

```
ipam.example.org {
    reverse_proxy 10.0.10.50:8080
}
```

### Command line

`/usr/local/bin/ip-manager` runs as the service user, so you can call it as root:

| Command | What it does |
|---|---|
| `ip-manager user add NAME [--role admin\|viewer]` | Add a user (asks for the password) |
| `ip-manager user reset NAME` | Set a new password and sign the user out everywhere |
| `ip-manager user list` / `user delete NAME` | List or delete users |
| `ip-manager import-netbox --prefixes p.csv --ranges r.csv --addresses a.csv [--dry-run]` | Import from NetBox |
| `ip-manager sync preview\|dry-run\|apply [--replace-clashing] [--dns]` | Sync from a script or a timer; `--dns` syncs the [DNS server](docs/dns-servers.md) |
| `ip-manager scan [--source proxmox\|lease]` | Look for new devices now (the service also scans on a schedule) |
| `ip-manager export` | Print the YAML export |
| `ip-manager backup [--output FILE]` | Write a backup now, as the schedule does ([details](docs/backup.md)) |
| `ip-manager restore FILE [--dry-run]` | Show what a backup would change, then restore it |
| `ip-manager update-oui [CSV or URL…]` | Refresh the MAC vendor list from the IEEE registry ([details](docs/devices.md#mac-vendors)) |

## Using it

1. **Add subnets.** Name, CIDR, VLAN, gateway and the DHCP pool. Copy the pool from the router's DHCP
   settings, so the app keeps static IPs and reservations out of it. A subnet can sit inside another
   one. A subnet without a gateway inside a network is a block of it: a host of the network can take
   any address in the block except its pool. A subnet with a gateway is a network of its own, so its
   network, broadcast and gateway stay reserved for everyone. A new host goes to its network,
   the smallest subnet with a gateway that holds its address. A host stays in the subnet it is saved
   in; resizing or deleting a subnet moves only the hosts that end up outside it.
2. **Add hosts**, or import them from NetBox. Choosing a subnet fills in the next free address.
3. **Let it find the rest.** With a router connected, devices with a DHCP lease show up in the
   **Inbox**. Add Proxmox under Settings › Import sources to get your VMs and containers there too
   ([how](docs/import-sources.md#proxmox-setup)).
4. **Sync.** Edits wait on the Sync page, and the counter in the top bar shows how many there are. The
   page compares the inventory with the router, shows the change as a list and as the raw router
   config, and offers *Dry run* and *Apply*.

Entries on the router that IP Manager did not create are left alone. The exception is an entry that
clashes with the inventory (same hostname or alias, or a reservation for the same IP or MAC). The Sync page
lists those, and you can choose to delete them in the same apply. This is common the first time, when
an older script or LuCI made the reservations.

## Documentation

- [Configuration reference](docs/configuration.md): every setting, environment variables, secrets,
  users and single sign-on.
- [Router adapters](docs/adapters.md): which routers are supported and what each can do, what the
  OpenWrt, OPNsense and MikroTik adapters change and how to set them up, why pfSense is not supported,
  and how to write an adapter for another router.
- [DNS servers](docs/dns-servers.md): writing the DNS names to Pi-hole or AdGuard Home next to the
  router, which records are IP Manager's, setting each up, and their query logs.
- [Import sources and the inbox](docs/import-sources.md): router leases, Proxmox, Docker, Tailscale,
  WireGuard peers, mDNS/SSDP, the DNS query log and how far they reach, "last seen", and how to write a
  source.
- [Telemetry](docs/telemetry.md): traffic per host, the router setup in LuCI, how the numbers are
  made, and the API.
- [IPv6](docs/ipv6.md): choosing between a ULA, tracked or static prefix, host addresses, what is
  written to the router, and DHCPv6 leases.
- [Wi-Fi](docs/wifi.md): the Wi-Fi client view, what each field means, and the router package it needs.
- [DHCP options](docs/dhcp-options.md): lease time, gateway, DNS, network boot and other options per host
  and per subnet, and what is written to the router.
- [Wake-on-LAN](docs/wake-on-lan.md): waking hosts through the router, the package it needs, and the
  fallback from the server.
- [Network map](docs/topology.md): what the map shows, moving around, the colours, and where its data
  comes from.
- [Labels](docs/labels.md): the label sizes, printing, PDF and PNG, and the address in the QR code.
- [Uptime checks](docs/uptime.md): ping and TCP checks per host, ping without root in an LXC,
  the flap threshold, and what is kept.
- [Notifications](docs/notifications.md): channels and their secrets, the events, the rules against
  spam, and the webhook format.
- [Vendors, device types and private MACs](docs/devices.md): the vendor list and how to refresh it,
  the type guesses, and what to do about private MACs.
- [Backup and restore](docs/backup.md): what a backup holds, the schedule, restoring, and rebuilding
  the container from a backup.
- [Audit log](docs/audit-log.md): what is recorded, the filters, and how long it is kept.
- [REST API](docs/api.md): tokens and scopes, every endpoint, errors, and curl examples.
- [Home Assistant](docs/home-assistant.md): installing the integration with HACS, the entities, and
  what to do when its token expires.
- [Importing from NetBox](docs/netbox-import.md).

## Development

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
IPM_DATA_DIR=./data IPM_COOKIE_SECURE=false uv run ip-manager serve   # http://127.0.0.1:8080
```

The tests use fake routers (`tests/fake_router.py` for OpenWrt, `tests/fake_api.py` for OPNsense and
MikroTik), so they need no network. The Home Assistant integration has its own tests, on Python 3.14:
[how to run them](docs/home-assistant.md#development).

`deploy/requirements.txt` pins the versions the install script uses. After changing dependencies,
regenerate it with `uv export --no-dev --no-hashes --no-emit-project --no-header -o deploy/requirements.txt`;
a test fails while it disagrees with `uv.lock`.

The app is Flask with server-rendered Jinja templates, SQLite, and Waitress as the server. The UI
works without JavaScript; `static/app.js` adds live form checks, the next-free button and bulk
selection. The design tokens and components are plain CSS in `static/tokens.css` and `static/app.css`.

| Path | What it holds |
|---|---|
| `src/ip_manager/validation.py` | Every rule for subnets and hosts, and the next-free search |
| `src/ip_manager/inventory.py` | Database reads and validated writes |
| `src/ip_manager/sync/` | Router-agnostic sync core, the router adapters, and the Pi-hole and AdGuard Home ones (`dns.py`) |
| `src/ip_manager/sources/`, `inbox.py` | Import sources (router leases, Proxmox, Docker, Tailscale, WireGuard, the mDNS/SSDP listener, the DNS query log), and the inbox and scan schedule they feed |
| `src/ip_manager/telemetry.py` | Traffic readings, their storage at three resolutions, and the totals and charts read from them |
| `src/ip_manager/uptime.py` | Uptime checks: ping and TCP probes, the state with its flap threshold, results per minute and hour |
| `src/ip_manager/notify/` | Notification channels (ntfy, Gotify, webhook, email), the rules and the history |
| `src/ip_manager/devices.py`, `data/oui.tsv` | MAC vendor lookup and the bundled IEEE list, device type guesses, private MACs |
| `src/ip_manager/web/` | App factory (login gate, CSRF, proxy handling) and one blueprint per area |
| `src/ip_manager/audit.py` | The audit log: recording a change, and reading it back |
| `src/ip_manager/backup.py` | Backup archives, the schedule, and restore |
| `src/ip_manager/web/api.py`, `tokens.py`, `data/openapi.yaml` | The REST API, API tokens and their scopes, and the API's OpenAPI description |
| `src/ip_manager/export.py`, `netbox.py` | Git export, NetBox import |
| `custom_components/ip_manager/`, `hacs.json` | The Home Assistant integration, where HACS looks for it |
| `integrations/homeassistant/` | The integration's tests and the Home Assistant version they run against |
| `deploy/` | Install script and systemd unit |
