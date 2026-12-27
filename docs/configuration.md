# Configuration reference

IP Manager reads its settings from four places. The first one that has a value wins:

1. **Environment**: `IPM_` plus the key in capitals, with dots as underscores (`router.host` is
   `IPM_ROUTER_HOST`). Lists such as `trusted_proxies` are comma separated.
2. **Config file**: YAML, `/etc/ip-manager/config.yaml` by default; another path can be given with
   `IPM_CONFIG` or `ip-manager --config`. Nested keys are written nested (`router:` then `host:`).
   An unknown key is an error, so typos do not pass silently. `config.example.yaml` lists every key.
3. **Settings page**: only for keys marked *UI* below. A value set in the file or the environment is
   shown locked there.
4. **Built-in default**.

| Key | Environment | Default | UI | Meaning |
|---|---|---|---|---|
| `listen` | `IPM_LISTEN` | `127.0.0.1:8080` | no | Address and port to listen on |
| `data_dir` | `IPM_DATA_DIR` | `/var/lib/ip-manager` | no | Database, router config backups, SSH key and known_hosts, session key |
| `database` | `IPM_DATABASE` | `<data_dir>/ip-manager.db` | no | SQLite file |
| `secret_key_file` | `IPM_SECRET_KEY_FILE` | `<data_dir>/secret_key` | no | File with the session signing key; created with a random key on first start |
| `trusted_proxies` | `IPM_TRUSTED_PROXIES` | none | no | IPs or CIDRs of reverse proxies whose `X-Forwarded-*` headers are trusted |
| `cookie_secure` | `IPM_COOKIE_SECURE` | `true` | no | Send the session cookie over HTTPS only |
| `session_hours` | `IPM_SESSION_HOURS` | `12` | no | Sign users out after this many hours without use. An open [map](topology.md#traffic-arrows) counts as use while telemetry is on |
| `domain` | `IPM_DOMAIN` | none | yes | Home domain appended to hostnames, e.g. `home.arpa`. Syncing needs it |
| `instance_name` | `IPM_INSTANCE_NAME` | `Home network` | yes | Name shown on the sign-in page |
| `router.adapter` | `IPM_ROUTER_ADAPTER` | `openwrt` | yes | Router adapter: `openwrt`, `opnsense` or `mikrotik`, see [adapters](adapters.md#which-routers) |
| `router.name` | `IPM_ROUTER_NAME` | `router` | yes | Label for the router in the UI and the history |
| `router.host` | `IPM_ROUTER_HOST` | none | yes | Router address. Empty means no router: the app is an inventory only |
| `router.transport` | `IPM_ROUTER_TRANSPORT` | `ssh` | yes | How the OpenWrt adapter reaches the router: `ssh` (as root, with a key) or `ubus` (rpcd's JSON-RPC with a limited login), see [adapters](adapters.md#over-ubus-instead-of-ssh) |
| `router.port` | `IPM_ROUTER_PORT` | `22` | yes | SSH port |
| `router.user` | `IPM_ROUTER_USER` | `root` | yes | SSH user |
| `router.key_file` | `IPM_ROUTER_KEY_FILE` | `<data_dir>/ssh/id_ed25519` | no | SSH private key |
| `router.known_hosts` | `IPM_ROUTER_KNOWN_HOSTS` | `<data_dir>/ssh/known_hosts` | no | SSH known_hosts file |
| `router.ubus_url` | `IPM_ROUTER_UBUS_URL` | `https://<router.host>/ubus` | yes | ubus address, `https://` or, on a LAN you trust, `http://` |
| `router.ubus_user` | `IPM_ROUTER_UBUS_USER` | `ip-manager` | yes | The rpcd login IP Manager signs in with |
| `router.ubus_password_file` | `IPM_ROUTER_UBUS_PASSWORD_FILE` | `<data_dir>/ubus-password` | no | File with that login's password, mode 0600; or the password itself in `IPM_ROUTER_UBUS_PASSWORD` |
| `router.ubus_verify_tls` | `IPM_ROUTER_UBUS_VERIFY_TLS` | `true` | yes | Check the router's TLS certificate. OpenWrt's own self-signed one does not pass |
| `router.ubus_ca_file` | `IPM_ROUTER_UBUS_CA_FILE` | system CAs | no | CA certificate to check the router's certificate with |
| `router.api_url` | `IPM_ROUTER_API_URL` | `https://<router.host>` | yes | OPNsense or MikroTik: the API address, `https://` or, on a LAN you trust, `http://`. `/api` or `/rest` is added to it |
| `router.api_user` | `IPM_ROUTER_API_USER` | none | yes | MikroTik: the RouterOS user. OPNsense: the API key |
| `router.api_secret_file` | `IPM_ROUTER_API_SECRET_FILE` | `<data_dir>/router-api-secret` | no | File with that user's password or the API key's secret, mode 0600; or the secret itself in `IPM_ROUTER_API_SECRET` |
| `router.api_verify_tls` | `IPM_ROUTER_API_VERIFY_TLS` | `true` | yes | Check the router API's TLS certificate |
| `router.api_ca_file` | `IPM_ROUTER_API_CA_FILE` | system CAs | no | CA certificate to check the router API's certificate with |
| `router.opnsense_dhcp` | `IPM_ROUTER_OPNSENSE_DHCP` | `dnsmasq` | yes | OPNsense's DHCP server: `dnsmasq`, or `kea` with the DNS names in Unbound, see [adapters](adapters.md#opnsense-opnsense) |
| `router.timeout` | `IPM_ROUTER_TIMEOUT` | `10` | no | SSH connect timeout, or ubus or router API request timeout, seconds |
| `dns.url` | `IPM_DNS_URL` | none | yes | Pi-hole or AdGuard Home web address, for the DNS names next to the router. Empty means none, see [DNS servers](dns-servers.md) |
| `dns.adapter` | `IPM_DNS_ADAPTER` | `pihole` | yes | `pihole` (v6) or `adguard` |
| `dns.name` | `IPM_DNS_NAME` | its type | yes | Label for the DNS server in the UI and the history |
| `dns.user` | `IPM_DNS_USER` | none | yes | AdGuard Home: the user IP Manager signs in as. Pi-hole has none |
| `dns.secret_file` | `IPM_DNS_SECRET_FILE` | `<data_dir>/dns-secret` | no | File with the Pi-hole password or app password, or the AdGuard Home user's password, mode 0600; or the password itself in `IPM_DNS_SECRET` |
| `dns.verify_tls` | `IPM_DNS_VERIFY_TLS` | `true` | yes | Check the DNS server's TLS certificate (`https://` addresses) |
| `dns.ca_file` | `IPM_DNS_CA_FILE` | system CAs | no | CA certificate to check the DNS server's certificate with |
| `dns.timeout` | `IPM_DNS_TIMEOUT` | `10` | no | DNS server API request timeout, seconds |
| `dns.querylog` | `IPM_DNS_QUERYLOG` | `false` | yes | Read the DNS server's query log for "last seen" and client names, see [DNS servers](dns-servers.md#query-log) |
| `dns.interval` | `IPM_DNS_INTERVAL` | `5` | yes | Minutes between query log scans; 0 scans only on demand |
| `offline_after` | `IPM_OFFLINE_AFTER` | `15` | yes | Minutes without contact before a host shows as offline |
| `leases.enabled` | `IPM_LEASES_ENABLED` | `true` | yes | Read the router's DHCP leases and neighbour table (needs a router) |
| `leases.interval` | `IPM_LEASES_INTERVAL` | `5` | yes | Minutes between router lease scans; `0` scans only on demand |
| `leases.ipv6` | `IPM_LEASES_IPV6` | `false` | yes | Also read odhcpd's DHCPv6 leases, the IPv6 neighbour table and the router's IPv6 prefixes at each lease scan, see [IPv6](ipv6.md) |
| `wifi.enabled` | `IPM_WIFI_ENABLED` | `false` | yes | Also read the devices on the router's Wi-Fi at each lease scan, for the [Wi-Fi view](wifi.md) and "last seen". Needs `leases.enabled` |
| `wol.enabled` | `IPM_WOL_ENABLED` | `false` | yes | [Wake-on-LAN](wake-on-lan.md) buttons for hosts and the wake API call; the router sends the packet with `etherwake` |
| `wol.local` | `IPM_WOL_LOCAL` | `true` | yes | When the router cannot send a magic packet, send it from this server if it has an address in the host's subnet |
| `labels.url` | `IPM_LABELS_URL` | none | yes | Address the QR codes on [labels](labels.md) open, `http://` or `https://`, e.g. `https://ipam.home.arpa`; the host's page is added to it. Empty means the address the labels page is opened at |
| `labels.size` | `IPM_LABELS_SIZE` | `62x29` | yes | Label size the labels page starts with: `62x29`, `54x17`, `89x36`, `51x25`, `a4-l7160` or `letter-5160`, see [labels](labels.md#sizes) |
| `docker.url` | `IPM_DOCKER_URL` | none | yes | Docker, Podman or Portainer API: `unix:///var/run/docker.sock`, `http://<socket proxy>:2375` or `https://<portainer>:9443/api/endpoints/<id>/docker`. Empty means no Docker import, see [import sources](import-sources.md#docker-docker) |
| `docker.token_file` | `IPM_DOCKER_TOKEN_FILE` | `<data_dir>/docker-token` | no | File with a Portainer access token, mode 0600; or the token itself in `IPM_DOCKER_TOKEN`. Optional; sent over `https://` only |
| `docker.verify_tls` | `IPM_DOCKER_VERIFY_TLS` | `true` | yes | Check the API's TLS certificate (`https://` addresses) |
| `docker.ca_file` | `IPM_DOCKER_CA_FILE` | system CAs | no | CA certificate to check the API with |
| `docker.interval` | `IPM_DOCKER_INTERVAL` | `15` | yes | Minutes between Docker scans; `0` scans only on demand |
| `docker.timeout` | `IPM_DOCKER_TIMEOUT` | `10` | no | API request timeout, seconds |
| `tailscale.enabled` | `IPM_TAILSCALE_ENABLED` | `false` | yes | List the devices of a Tailscale tailnet in the inbox, see [import sources](import-sources.md#tailscale-tailscale) |
| `tailscale.tailnet` | `IPM_TAILSCALE_TAILNET` | `-` | yes | Tailnet name as the admin console shows it; `-` is the API token's own tailnet |
| `tailscale.api_key_file` | `IPM_TAILSCALE_API_KEY_FILE` | `<data_dir>/tailscale-api-key` | no | File with the API access token, mode 0600; or the token itself in `IPM_TAILSCALE_API_KEY` |
| `tailscale.interval` | `IPM_TAILSCALE_INTERVAL` | `15` | yes | Minutes between Tailscale scans; `0` scans only on demand |
| `tailscale.timeout` | `IPM_TAILSCALE_TIMEOUT` | `10` | no | API request timeout, seconds |
| `wireguard.enabled` | `IPM_WIREGUARD_ENABLED` | `false` | yes | List the router's WireGuard peers in the inbox (needs a router with `wireguard-tools`), see [import sources](import-sources.md#wireguard-peers-wireguard) |
| `wireguard.interval` | `IPM_WIREGUARD_INTERVAL` | `60` | yes | Minutes between WireGuard peer scans; `0` scans only on demand |
| `discovery.enabled` | `IPM_DISCOVERY_ENABLED` | `false` | yes | Listen for mDNS and SSDP announcements (UDP 5353 and 1900) for device names and models, see [import sources](import-sources.md#mdns-and-ssdp-discovery) |
| `discovery.interval` | `IPM_DISCOVERY_INTERVAL` | `15` | yes | Minutes between scans that put devices only mDNS or SSDP knows in the inbox; `0` scans only on demand |
| `proxmox.url` | `IPM_PROXMOX_URL` | none | yes | Proxmox API address, `https://<node>:8006`. Empty means no Proxmox import |
| `proxmox.token_id` | `IPM_PROXMOX_TOKEN_ID` | none | yes | API token ID, `user@realm!name` |
| `proxmox.token_secret_file` | `IPM_PROXMOX_TOKEN_SECRET_FILE` | `<data_dir>/proxmox-token` | no | File with the API token secret, mode 0600 |
| `proxmox.verify_tls` | `IPM_PROXMOX_VERIFY_TLS` | `true` | yes | Check the API's TLS certificate |
| `proxmox.ca_file` | `IPM_PROXMOX_CA_FILE` | system CAs | no | CA certificate to check the API with, e.g. a copy of `/etc/pve/pve-root-ca.pem` |
| `proxmox.interval` | `IPM_PROXMOX_INTERVAL` | `15` | yes | Minutes between Proxmox scans; `0` scans only on demand |
| `proxmox.timeout` | `IPM_PROXMOX_TIMEOUT` | `10` | no | API request timeout, seconds |
| `telemetry.enabled` | `IPM_TELEMETRY_ENABLED` | `false` | yes | Read per-host traffic from the router; needs nlbwmon there, see [telemetry](telemetry.md) |
| `telemetry.interval` | `IPM_TELEMETRY_INTERVAL` | `60` | yes | Seconds between traffic readings, at least 10 |
| `telemetry.wan_interface` | `IPM_TELEMETRY_WAN_INTERFACE` | `wan` | yes | The router's name for its internet interface (OpenWrt: Network › Interfaces) |
| `telemetry.minute_days` | `IPM_TELEMETRY_MINUTE_DAYS` | `2` | yes | Days to keep per-minute traffic (1 h and 24 h charts) |
| `telemetry.hourly_days` | `IPM_TELEMETRY_HOURLY_DAYS` | `30` | yes | Days to keep hourly traffic (7 d and 30 d charts, 24 h totals) |
| `telemetry.daily_days` | `IPM_TELEMETRY_DAILY_DAYS` | `365` | yes | Days to keep daily traffic (1 y chart and totals) |
| `uptime.interval` | `IPM_UPTIME_INTERVAL` | `60` | yes | Seconds between [uptime check](uptime.md) rounds, at least 10; `0` turns checks off |
| `uptime.timeout` | `IPM_UPTIME_TIMEOUT` | `2` | yes | Seconds to wait for a ping or a TCP port to answer |
| `uptime.flap_threshold` | `IPM_UPTIME_FLAP_THRESHOLD` | `3` | yes | Checks in a row that must agree before a host counts as down or back up |
| `uptime.concurrency` | `IPM_UPTIME_CONCURRENCY` | `16` | yes | Hosts checked at the same time, at most |
| `uptime.minute_days` | `IPM_UPTIME_MINUTE_DAYS` | `2` | yes | Days to keep per-minute check results (24 h uptime, latency line) |
| `uptime.hourly_days` | `IPM_UPTIME_HOURLY_DAYS` | `31` | yes | Days to keep hourly check results (7 d and 30 d uptime) |
| `api_token_file` | `IPM_API_TOKEN_FILE` | none | no | **Deprecated**: file with one shared bearer token for the read-only traffic API; or the token itself in `IPM_API_TOKEN`. Personal [API tokens](api.md#tokens) replace it |
| `notify.cooldown` | `IPM_NOTIFY_COOLDOWN` | `60` | yes | Minutes before the same event about the same thing goes out again on a channel, see [notifications](notifications.md) |
| `notify.max_per_hour` | `IPM_NOTIFY_MAX_PER_HOUR` | `20` | yes | Most messages one channel sends in an hour |
| `notify.quiet_start` | `IPM_NOTIFY_QUIET_START` | none | yes | Start of quiet hours, `HH:MM` in the server's local time |
| `notify.quiet_end` | `IPM_NOTIFY_QUIET_END` | none | yes | End of quiet hours, `HH:MM`. Set both or neither |
| `notify.watch_tag` | `IPM_NOTIFY_WATCH_TAG` | none | yes | Offline and back-online messages only for hosts with this tag; empty means every host |
| `notify.spike_mbps` | `IPM_NOTIFY_SPIKE_MBPS` | `100` | yes | A host moving more than this many Mbit/s (down plus up) between two traffic readings is a spike; `0` turns spikes off |
| `notify.spike_factor` | `IPM_NOTIFY_SPIKE_FACTOR` | `0` | yes | A spike must also be this many times the host's usual rate; `0` uses the limit alone |
| `notify.history_days` | `IPM_NOTIFY_HISTORY_DAYS` | `30` | yes | Days to keep the notification history |
| `notify.timeout` | `IPM_NOTIFY_TIMEOUT` | `10` | no | Seconds to wait for a channel to answer |
| `notify.secret_dir` | `IPM_NOTIFY_SECRET_DIR` | `<data_dir>/notify` | no | Folder with one secret file per notification channel, named after the channel |
| `oui_file` | `IPM_OUI_FILE` | `<data_dir>/oui.tsv` | no | MAC vendor list that `ip-manager update-oui` writes. While it does not exist, the list bundled with the app is used. See [devices](devices.md#mac-vendors) |
| `backup.interval` | `IPM_BACKUP_INTERVAL` | `0` | yes | Hours between scheduled backups; `0` turns them off. See [backup](backup.md) |
| `backup.keep` | `IPM_BACKUP_KEEP` | `7` | yes | Scheduled backups to keep in the folder; older ones are deleted. `0` keeps them all |
| `backup.dir` | `IPM_BACKUP_DIR` | `<data_dir>/app-backups` | yes | Folder for scheduled backups. Put it outside the container; under the systemd unit, add it with `systemctl edit ip-manager` (`[Service]` then `ReadWritePaths=/that/folder`) |
| `backup.secrets` | `IPM_BACKUP_SECRETS` | `false` | yes | Put the keys and secret files in scheduled backups, encrypted with the backup passphrase |
| `backup.passphrase_file` | `IPM_BACKUP_PASSPHRASE_FILE` | `<data_dir>/backup-passphrase` | no | File with the backup passphrase; or the passphrase itself in `IPM_BACKUP_PASSPHRASE` |
| `audit.days` | `IPM_AUDIT_DAYS` | `365` | yes | Days to keep the [audit log](audit-log.md) |
| `git_export.enabled` | `IPM_GIT_EXPORT_ENABLED` | `false` | yes | Commit a YAML export after every change |
| `git_export.path` | `IPM_GIT_EXPORT_PATH` | `<data_dir>/export` | yes | Local git repository; created if missing. Under the systemd unit only `data_dir` is writable: for a folder elsewhere, add it with `systemctl edit ip-manager` (`[Service]` then `ReadWritePaths=/that/folder`) |
| `git_export.branch` | `IPM_GIT_EXPORT_BRANCH` | `main` | yes | Branch to commit to |
| `git_export.remote` | `IPM_GIT_EXPORT_REMOTE` | none | yes | Remote name or URL to push to after each commit; empty means no push |
| `git_export.author` | `IPM_GIT_EXPORT_AUTHOR` | `IP Manager <ip-manager@localhost>` | yes | Commit author, `Name <email>` |

## Secrets

No secret is ever stored in the config file, the database or the Settings page.

- **Session key**: `IPM_SECRET_KEY`, or the file in `secret_key_file` (mode 0600, created on first start).
  Changing it signs everyone out.
- **Router SSH key**: the file in `router.key_file`. The install script creates it; add its `.pub` to
  the router.
- **Router ubus password** (only with `router.transport: ubus`): `IPM_ROUTER_UBUS_PASSWORD`, or the
  file in `router.ubus_password_file` (default `<data_dir>/ubus-password`, mode 0600, owned by the
  service user). See [adapters](adapters.md#over-ubus-instead-of-ssh).
- **Router API secret** (only for OPNsense and MikroTik): `IPM_ROUTER_API_SECRET`, or the file in
  `router.api_secret_file` (default `<data_dir>/router-api-secret`, mode 0600, owned by the service
  user): the MikroTik user's password or the OPNsense API key's secret. See [adapters](adapters.md#which-routers).
- **DNS server password** (only for Pi-hole or AdGuard Home): `IPM_DNS_SECRET`, or the file in
  `dns.secret_file` (default `<data_dir>/dns-secret`, mode 0600, owned by the service user): the
  Pi-hole password or app password, or the AdGuard Home user's password. See [DNS servers](dns-servers.md).
- **Proxmox API token secret**: `IPM_PROXMOX_TOKEN_SECRET`, or the file in `proxmox.token_secret_file`
  (default `<data_dir>/proxmox-token`, mode 0600, owned by the service user). See
  [import sources](import-sources.md#proxmox-setup).
- **Portainer access token** (optional, only for Docker through Portainer): `IPM_DOCKER_TOKEN`, or the
  file in `docker.token_file` (default `<data_dir>/docker-token`, mode 0600). See
  [import sources](import-sources.md#docker-docker).
- **Tailscale API access token**: `IPM_TAILSCALE_API_KEY`, or the file in `tailscale.api_key_file`
  (default `<data_dir>/tailscale-api-key`, mode 0600). See [import sources](import-sources.md#tailscale-tailscale).
- **API tokens** are made by each user on their Account page and kept in the database as SHA-256
  hashes only: the token is shown once. See [API](api.md#tokens).
- **Shared traffic API token** (deprecated, optional): `IPM_API_TOKEN`, or the file in `api_token_file`.
  At least 16 characters. It still opens the [traffic API](telemetry.md#api) for reading, and the app
  logs a warning at start while it is set. Move scripts to a personal token with the read scope, then
  remove it.
- **Notification channel secrets** (ntfy or webhook token, Gotify application token, SMTP password):
  `IPM_NOTIFY_<NAME>_SECRET`, or the file `<notify.secret_dir>/<name>` (mode 0600), for the channel
  called `<name>`. See [notifications](notifications.md#secrets). The channels themselves are added on
  the Settings page and stored in the database.
- **Backup passphrase** (optional): `IPM_BACKUP_PASSPHRASE`, or the file in `backup.passphrase_file`
  (default `<data_dir>/backup-passphrase`, mode 0600). At least 12 characters. Only needed for
  scheduled backups that include the keys and secrets; see [backup](backup.md#keys-and-secrets).
- **Git push credentials**: whatever git uses for the service user: its SSH key in
  `/var/lib/ip-manager/.ssh/`, or `GIT_SSH_COMMAND` in `/etc/ip-manager/env`.
- `/etc/ip-manager/env` (optional, `KEY=value` per line, mode 0640) is loaded by the systemd unit and the
  `ip-manager` command.

## Users and sign-in

- Two roles: **Admin** can change everything, **Read only** can look at everything and change only
  their own password.
- Passwords need at least 12 characters and are stored as scrypt hashes.
- Changing a password, or an admin changing someone's role, signs that user out on every device.
- After 10 failed sign-ins from one address in 15 minutes, further attempts from that address are
  refused until the window passes. The address is the proxy's `X-Forwarded-For` only when the proxy is
  in `trusted_proxies`.
- **First run**: while there are no users, the app writes a one-time setup code to
  `<data_dir>/setup-code` and logs where it is. Creating the first admin on the web page needs it, so
  whoever reaches the page first cannot take over a fresh install. `ip-manager user add` works too.
- **Lost password**: `ip-manager user reset NAME` on the server.
- **API tokens**: each user makes their own on the Account page, for the [REST API](api.md). A token
  acts as its user, limited to its scopes, so a read-only user's tokens can only read. Changing a
  password does not revoke tokens; revoke them on the Account page, or as an admin under
  Settings › API tokens. Deleting a user deletes their tokens. After 10 requests with a wrong token
  from one address within 15 minutes, further wrong tokens from that address get `429` for up to
  15 minutes, while valid personal tokens keep working. This is counted apart from sign-ins, so a
  broken script does not lock anyone out of the pages.

### Single sign-on (OIDC)

Not built in yet. The sign-in page shows one button per entry in `ip_manager.auth.LOGIN_PROVIDERS`, a
list of `(label, endpoint)` pairs. An OIDC provider is a Flask blueprint that:

1. runs the authorization-code flow with the identity provider;
2. maps the verified identity to a local user (`auth.Users(...).by_name(...)`, creating it if you want
   automatic sign-up) and calls `auth.login_user(user)`.

It plugs in without editing IP Manager's code, before the app is created:

```python
from ip_manager import auth, web

auth.LOGIN_PROVIDERS.append(("Continue with single sign-on", "oidc.start"))
web.PUBLIC |= {"oidc.start", "oidc.callback"}  # reachable before sign-in
app = web.create_app(blueprints=[oidc_bp])  # or append oidc_bp to web.BLUEPRINTS
```

Roles and sign-out then work as for local users. Keep the client secret in a file or the environment,
like the other secrets.

## Security headers

Every response carries a Content-Security-Policy that allows scripts only from the app itself, plus
`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`. Every
form and every JSON POST carries a per-session CSRF token. Set HSTS on the reverse proxy.
