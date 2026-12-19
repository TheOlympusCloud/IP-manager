# DNS servers: Pi-hole and AdGuard Home

Many home networks keep DHCP on the router but answer DNS with Pi-hole or AdGuard Home. IP Manager
can write every host's DNS name to that server too, next to what it writes to the router. It is off
until you set an address under **Settings › DNS server** (`dns.url`).

| | Pi-hole (`pihole`) | AdGuard Home (`adguard`) |
|---|---|---|
| Versions | Pi-hole v6 (FTL v6 and its REST API). v5 is not supported | v0.107 |
| Signs in with | the web password or an app password, in a session that is closed after each job | a user from its config file, with basic auth |
| Writes | Local DNS records (`dns.hosts`) and CNAME records (`dns.cnameRecords`) | DNS rewrites |
| Query log for "last seen" and names | yes | yes |

## What it writes

Names only: DHCP reservations stay on the router. Every host gets its full name, `<hostname>.<home domain>`.

| Inventory | Pi-hole item | AdGuard Home rewrite |
|---|---|---|
| A reservation or a static host | `10.0.40.11 cam-garage.home.arpa` | `cam-garage.home.arpa` → `10.0.40.11` |
| A host's IPv6 address | `fd12:3456:789a:10::10 nas.home.arpa` | `nas.home.arpa` → `fd12:3456:789a:10::10` |
| A DNS alias | `media.home.arpa,nas.home.arpa` (a CNAME) | `media.home.arpa` → `nas.home.arpa` (a CNAME) |

A CNAME is answered only when the server knows its target, and it does: the target's own record is
written there too. IPv6 addresses follow the subnet prefixes IP Manager knows. A prefix tracked from
the router is the one last read from it, by the router's own sync or a lease scan with IPv6 on.

## Which records are IP Manager's

Neither server has a comment or tag to mark a record with. So IP Manager keeps a list of the records
it wrote, per server, in its database (it goes into [backups](backup.md)), and changes or deletes only
those. Every other record is yours and is left as it is, with one exception, as on the router: a
record with a name the inventory needs **clashes**. The apply stops and lists it, unless you tick
*Replace them* (or pass `--replace-clashing`, or `replace_clashing` in the API). Then it is deleted in
the same apply, and the record IP Manager writes in its place is IP Manager's from then on.

- A record you made by hand stays yours even when it reads exactly like the one IP Manager would
  write: it shows as a clash until you replace it.
- A Pi-hole item with several names (`10.0.10.98 web.home.arpa web`), other spacing, or a CNAME with a
  TTL (`www.lan,web.lan,300`) is always yours. Replacing it deletes the whole item.
- In AdGuard Home, a rewrite you turn off is yours from then on: IP Manager reports a clash instead of
  turning it back on. Rewrites whose answer is `A` or `AAAA` (keep the upstream answer) are left alone.
  AdGuard Home deletes every rewrite with the same name and answer at once, so when IP Manager deletes
  one of its own, a turned-off copy you kept with the same content goes too.
- A record of IP Manager's that you delete on the server is written again at the next apply.
- Point IP Manager at another server, or change the type, and it starts a new list: what it wrote to
  the old one stays there.

## Syncing

The **Sync** page has a tab for the router and one for the DNS server, each with its own changes,
dry run, apply and history. The top bar counts the changes waiting for both. From the command line,
`ip-manager sync preview|dry-run|apply --dns`; over the [API](api.md#sync), `?target=dns`.

An apply:

1. Reads the server's records.
2. Stops if nothing differs.
3. Saves the server's records as JSON to `<data_dir>/backups/dns-<time>.conf` on the app side.
4. Deletes the records of IP Manager's that changed or went away, and the clashing ones when asked,
   then adds the new ones: one API call per record. AdGuard Home uses each record as soon as it is
   added, and so does Pi-hole for its local DNS records.
5. Pi-hole only: if a CNAME record changed, restarts Pi-hole's DNS server once and waits until it
   answers again. Pi-hole reads CNAME records only when it restarts, so they are written without one.
   DNS stops for a moment on the whole network while it restarts. An apply that stops after writing a
   CNAME record still restarts it once, so the record works. If Pi-hole does not stop within 10
   seconds, the apply fails and says the CNAME records take effect at its next restart.
6. Reads again and checks the records now equal the inventory.

Neither server can stage a change, so a **dry run** works out the calls and sends none of them. It is
not all or nothing: if a call fails, the apply stops there, and the history says whether the server
may have changed. Apply again to finish; it compares with what is there. To go back, add the items in
the backup again: in Pi-hole under Settings › Local DNS Records, in AdGuard Home under Filters › DNS
rewrites.

## Pi-hole v6

1. **A password.** Pi-hole's API signs in with the web password or an **app password** (Settings ›
   Web interface / API, *Configure app password*). An app password also works with two-factor
   authentication on, which the web password does not, but by default it may only read. To let it
   change the local DNS records, turn on **webserver.api.app_sudo** under Settings › All settings ›
   Webserver and API. Without it, an apply fails with "not allowed" and changes nothing. A change to
   the CNAME records also needs **webserver.api.allow_destructive**, which is on by default: it lets the
   API restart the DNS server. Without it, they are written and take effect at Pi-hole's next restart.
2. **The app side.** Put the password in `/var/lib/ip-manager/dns-secret` (mode 0600, owned by
   `ip-manager`) or in `IPM_DNS_SECRET` in `/etc/ip-manager/env`.
3. In **Settings › DNS server**: Type *Pi-hole v6*, and the address of its web interface without
   `/admin`, such as `http://10.0.10.53` or `https://pi.home.arpa`. Press **Test**: it shows the Pi-hole
   and FTL versions.
4. **TLS.** Pi-hole makes a self-signed certificate for itself. Point `dns.ca_file` at the CA of one
   you give it, or turn **Check the TLS certificate** off on a LAN you trust, or use `http://`. Without
   TLS the password crosses the network in the clear.
5. **Clients.** They must ask Pi-hole: hand its address out over DHCP, with the subnet's DNS servers
   field in IP Manager ([DHCP options](dhcp-options.md)) or the router's own setting.

Each job (a test, a read, an apply, a query log scan) opens one session with `POST /api/auth` and
closes it with `DELETE /api/auth`: Pi-hole keeps only a few at a time (`webserver.api.max_sessions`,
16 by default).

| Job | Calls under `/api` |
|---|---|
| Test | `GET /info/version`, `GET /config/dns` |
| Read | `GET /config/dns` |
| Apply | `PUT` and `DELETE` on `/config/dns/hosts/<item>` and `/config/dns/cnameRecords/<item>?restart=false`, the item URL-encoded; after a CNAME change, `POST /action/restartdns`, then `GET /config/dns` each second until it answers again (and `POST /auth` if the restart lost the session) |
| Query log | `GET /queries?from=<time>&length=5000` |

## AdGuard Home

1. **A user.** AdGuard Home's users are in its config file, `AdGuardHome.yaml`, under `users`, and
   every user may do everything. Use yours, or add one for IP Manager with a long random password,
   hashed with `htpasswd -B -C 10 -n -b ip-manager '<the password>'`, and restart AdGuard Home.
2. **The app side.** Put the password in `/var/lib/ip-manager/dns-secret` (mode 0600, owned by
   `ip-manager`) or in `IPM_DNS_SECRET` in `/etc/ip-manager/env`.
3. In **Settings › DNS server**: Type *AdGuard Home*, the address of its web interface (such as
   `http://10.0.10.53` or `http://10.0.10.53:3000`), and the user. Press **Test**: it shows the version.
   AdGuard Home blocks an address for a while after a few wrong passwords, so fix a failed test before
   pressing it again.
4. **TLS and clients:** as for Pi-hole above.

| Job | Calls under `/control` |
|---|---|
| Test | `GET /status`, `GET /rewrite/list` |
| Read | `GET /rewrite/list` |
| Apply | `POST /rewrite/delete` (with the rewrite as listed) and `POST /rewrite/add` |
| Query log | `GET /querylog?limit=500`, then `&older_than=<the oldest time>` for each older page |

## Query log

With **Read the query log** on (`dns.querylog`), the *DNS query log* import source reads the server's
query log every `dns.interval` minutes (5 by default; 0 for on demand only). Each scan reads back
as far as the interval, or `offline_after` when it scans on demand, plus a minute, and at most the
newest 5,000 queries. See [import sources](import-sources.md).

- **Last seen.** A host whose IPv4 address asked for a name gets the time of its last query as "last
  seen", which drives online and offline, and their notifications. It never moves "last seen" back, so
  a router that heard the host later wins.
- **Devices.** A client address in one of your subnets that no host and no other source has becomes
  an inbox item, with the name the server knows it by (Pi-hole: its reverse DNS name; AdGuard Home:
  its client name), shortened to the first label.
- Only clients that ask the server themselves count. When they ask the router and the router asks the
  server, the server sees only the router.
- IPv6 clients are skipped: a host is matched by its IPv4 address.
- Pi-hole: a privacy level above 0 (`misc.privacylevel`) hides the clients. AdGuard Home: the query
  log must be on, and *Anonymize client IP* off.

## Limits

- One DNS server per installation, next to the router.
- Not all or nothing: see [Syncing](#syncing).
- Other DNS servers (Unbound, BIND, Technitium, …) have no adapter. One could be written on `DnsAdapter`
  in `sync/dns.py`: `records` and `entries` as for [router adapters](adapters.md#writing-an-adapter),
  `_items` (the server's records, each with an id, the record if IP Manager could have written it, and
  its entries), `_write`, `_erase` and `queries`. Register it in `DNS_ADAPTERS`.
