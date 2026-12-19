# REST API

Everything the pages do with subnets, hosts, DNS aliases, the inbox and the router sync can be done
by a script, Ansible or Home Assistant (see [its integration](home-assistant.md)), as JSON under `/api/v1`. Changes go through the
same checks as the pages, land in the [audit log](audit-log.md) under the token's user, and wait on
the Sync page like any other change.

The full description is served by the app at `/api/v1/openapi.json` (OpenAPI 3.1, no sign-in
needed), so tools such as Swagger UI, Postman or an API client generator can read it.

## Tokens

Each user makes their own tokens: open the user menu (top right), **Password & API tokens**.

1. Give the token a name that says what uses it, such as `home-assistant`.
2. Choose its scopes and when it expires (30 days, 90 days, 1 year or never).
3. **Create token** shows it once, as `ipm_` and 43 more characters. Copy it into the tool's secret
   store. IP Manager keeps only a SHA-256 hash of it and its first 12 characters, so it cannot show it
   again; if it is lost, revoke it and make a new one.

| Scope | Allows |
|---|---|
| `read` | Every `GET`: subnets, hosts, the inbox, pending changes, traffic |
| `write` | Adding, changing and deleting subnets, hosts and aliases; approving, merging, ignoring and restoring inbox devices |
| `sync` | Everything that contacts the router: preview, dry run, apply |

Scopes add up: a script that reads hosts and then adds one needs `read` and `write`. Give each tool
only what it needs; a cron job that applies pending changes needs `sync` alone.

- A token acts as its user. `write` and `sync` work only while the user is an admin, so a read-only
  user can make read tokens only, and an admin's tokens stop writing if they are made read only.
- The Account page lists your tokens with their scopes, expiry and when each was last used. **Revoke**
  stops a token at once. Admins see every user's tokens under **Settings › API tokens** and can
  revoke any of them.
- Deleting a user deletes their tokens. Changing a password does not.
- Making and revoking tokens is in the audit log. Changes made with a token are logged as
  `alice (token home-assistant)`.
- **Wrong tokens are throttled**: after 10 requests with a wrong, expired or revoked token from one
  address within 15 minutes, further wrong tokens from that address get `429 Too Many Requests` with
  `Retry-After` for up to 15 minutes. Valid personal tokens keep working, so one broken script does
  not stop the others; the deprecated shared token is blocked too. This is counted apart from
  sign-ins on the pages. Behind a reverse proxy, the address is the client's only when the proxy is
  in `trusted_proxies`.
- A [restore](backup.md#restore) revokes every token: the backup cannot know which of its tokens
  were revoked after it was made.

## Requests and answers

Send the token in the `Authorization` header, and JSON with `Content-Type: application/json`:

```sh
export IPM=https://ipam.example.org/api/v1 TOKEN=ipm_...
curl -H "Authorization: Bearer $TOKEN" $IPM/hosts
```

| Status | Means |
|---|---|
| `200`, `201`, `204` | Done. `201` answers an add, with the new object and its address in `Location` |
| `400` | Not a JSON object, a field that does not exist (typos are refused, not ignored), or a value of the wrong kind, such as `true` for a hostname |
| `401` | No token, or a wrong, expired or revoked one |
| `403` | The token lacks the scope, or its user is read only |
| `404` | No such subnet, host, alias or inbox device |
| `409` | A subnet whose hosts have nowhere to go, or a sync that did not go through (see [Sync](#sync)) |
| `422` | Not saved: `problems` says why, one entry per field, the same messages as the pages |
| `429` | Too many wrong tokens from this address |

Errors are JSON: `{"error": "…"}`, plus `problems` for a `422`:

```json
{
  "error": "Not saved: fix the problems and try again.",
  "problems": [{"field": "ip", "message": "10.0.10.10 already belongs to nas.",
                "fix_label": "Use 10.0.10.11", "fix_value": "10.0.10.11", "warning": false}]
}
```

A change that is saved but deserves a look, such as a reservation for a private (randomised) MAC,
comes back with it in `warnings`.

Lists (`tags`, `aliases`) are JSON arrays; a comma-separated string works too. Times are UTC, ISO 8601.

## Endpoints

| Method and path | Scope | Does |
|---|---|---|
| `GET /subnets` | read | Every subnet |
| `POST /subnets` | write | Add one: `name`, `cidr`, `vlan`, `gateway`, `dhcp_start`, `dhcp_end`, `notes`, its [IPv6](ipv6.md): `ipv6_mode` (`""`, `static`, `ula` or `tracked`), `ipv6_prefix` (the /64, for static and ULA) or `ipv6_iface` (the router interface, for tracked), and the [DHCP option](dhcp-options.md) defaults of its reservations, with the same `dhcp_` fields as a host |
| `GET /subnets/<id>` | read | One subnet |
| `PATCH /subnets/<id>` | write | Change the fields sent |
| `DELETE /subnets/<id>` | write | Delete a subnet. Its hosts move to the subnet around it; `409` when one has nowhere to go |
| `GET /subnets/<id>/next-free` | read | The first free address outside the DHCP pools, also those of the subnets around and inside it: `{"ip": "10.0.10.12"}`, or `null` |
| `GET /hosts` | read | Every host; filter with `?hostname=`, `?ip=`, `?mac=`, `?subnet_id=` (the hosts saved in that subnet, not those of the subnets inside it), `?tag=` |
| `POST /hosts` | write | Add one: `hostname`, `subnet_id`, `ip`, `ipv6` (an [IPv6](ipv6.md) interface ID such as `::10`, or a full address in the subnet's prefix), `mac`, `type` (`static` or `reservation`), `tags`, `aliases`, `notes`, its [uptime check](uptime.md): `check_ping` (true or false), `check_ports` (a list of TCP ports), and for a reservation its [DHCP options](dhcp-options.md): `dhcp_lease`, `dhcp_gateway`, `dhcp_dns` (a list), `dhcp_boot`, `dhcp_server`, `dhcp_options` (a list such as `["42,10.0.10.1"]`) |
| `GET /hosts/<id>` | read | One host, with `ipv6_address` (its full IPv6 address, or `null` while unknown), `online`, `last_seen` and `up`: its [uptime check](uptime.md) answers (`true`) or not (`false`); `null` without a check, before its first result or while checks are off. `GET /hosts` has them too |
| `PATCH /hosts/<id>` | write | Change the fields sent; `tags` and `aliases` replace the whole list |
| `DELETE /hosts/<id>` | write | Delete it; the router keeps it until the next apply |
| `POST /hosts/<id>/aliases` | write | Add one DNS alias: `{"name": "jellyfin"}`. One it already has changes nothing |
| `DELETE /hosts/<id>/aliases/<name>` | write | Remove one alias |
| `POST /hosts/<id>/wake` | sync | Send it a [Wake-on-LAN](wake-on-lan.md) magic packet: `{"sent": "Sent by the router on br-lan"}`, or `409` with why not |
| `GET /inbox` | read | Pending devices, each with its vendor, a type guess, what it `announced` over mDNS or SSDP (`name`, `host`, `model`, `via`, or `null`) and a `suggestion`; `?status=ignored` for the ignored ones |
| `POST /inbox/<id>/approve` | write | Save it as a host. Fields left out come from the suggestion, so no body approves it as suggested |
| `POST /inbox/<id>/merge` | write | It is an existing host (say, with a new network card): `{"host_id": 4}` |
| `POST /inbox/<id>/ignore` | write | Ignore it; it stays out of the inbox if it shows up again |
| `POST /inbox/<id>/restore` | write | Put an ignored device back |
| `GET /status` | read | What the Overview shows at a glance: `down` (hosts whose uptime check does not answer), `inbox` (devices waiting), and `sync`: `router` (one is set), `pending` (changes since the last apply) and `last`, the last run that applied, found nothing to apply or failed (`kind`, `result`, `started_at`, `error`), or `null` |
| `GET /sync/pending` | read | Changes since the last apply, without contacting the router. Every `/sync` call takes `?target=dns` for the [DNS server](dns-servers.md) instead of the router |
| `GET /sync/preview` | sync | Compare with the router: `changes`, `clashing` router entries, the config `diff` and a `fingerprint` |
| `POST /sync/dry-run` | sync | Check the change on the router without applying it |
| `POST /sync/apply` | sync | Apply. Optional: `fingerprint` from the preview, `replace_clashing` |
| `GET /traffic`, `/traffic/hosts/<id>`, `/traffic/wan` | read | Traffic totals and series, see [telemetry](telemetry.md#api) |
| `GET /openapi.json` | none | The OpenAPI description |

## Examples

Add a host at the next free address of a subnet, with two aliases:

```sh
IP=$(curl -s -H "Authorization: Bearer $TOKEN" $IPM/subnets/1/next-free | jq -r .ip)
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" $IPM/hosts \
  -d "{\"hostname\": \"jellyfin\", \"subnet_id\": 1, \"ip\": \"$IP\", \"type\": \"reservation\",
       \"mac\": \"aa:bb:cc:00:00:42\", \"tags\": [\"media\"], \"aliases\": [\"tv\", \"media\"]}"
```

Find a host by name and move it to another address:

```sh
ID=$(curl -s -H "Authorization: Bearer $TOKEN" "$IPM/hosts?hostname=jellyfin" | jq '.hosts[0].id')
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  $IPM/hosts/$ID -d '{"ip": "10.0.10.42"}'
```

Add and remove one alias:

```sh
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  $IPM/hosts/$ID/aliases -d '{"name": "music"}'
curl -s -X DELETE -H "Authorization: Bearer $TOKEN" $IPM/hosts/$ID/aliases/music
```

Approve every inbox device whose suggestion has no problems, as suggested:

```sh
for id in $(curl -s -H "Authorization: Bearer $TOKEN" $IPM/inbox | jq '.devices[] | select(.suggestion.ok) | .id'); do
  curl -s -X POST -H "Authorization: Bearer $TOKEN" $IPM/inbox/$id/approve
done
```

Ignore one, giving a different name to another:

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" $IPM/inbox/17/ignore
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  $IPM/inbox/18/approve -d '{"hostname": "doorbell", "tags": ["camera"]}'
```

### Sync

Review, then apply exactly what was reviewed:

```sh
curl -s -H "Authorization: Bearer $TOKEN" $IPM/sync/preview > preview.json
jq '.changes' preview.json
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" $IPM/sync/apply \
  -d "{\"fingerprint\": \"$(jq -r .fingerprint preview.json)\"}"
```

With the `fingerprint`, the apply is refused if the inventory or the router changed since the
preview. Without it, the apply writes whatever is pending at that moment, as `ip-manager sync apply`
does. Entries on the router that IP Manager did not make and that clash with the inventory stop the
apply until they are removed on the router, or `"replace_clashing": true` is sent.

Both `dry-run` and `apply` answer with the run, as kept in the Sync page's history:

```json
{"run": {"id": 12, "target": "router", "router": "router", "kind": "apply", "result": "applied", "actor": "alice (token cron)",
         "started_at": "2026-12-18T09:00:01+00:00", "duration": 1.4, "error": "",
         "changes": [{"op": "add", "old": null, "new": {"kind": "reservation", "name": "jellyfin",
                      "ip": "10.0.10.42", "mac": "aa:bb:cc:00:00:42", "target": ""}}],
         "steps": ["Backed up the router config to /var/lib/ip-manager/backups/dhcp-20261218-100001-812.conf", "…"]}}
```

`target` is `router`, or `dns` for a run on the [DNS server](dns-servers.md) (Pi-hole, AdGuard Home):
add `?target=dns` to each `/sync` call above. `result` is `applied`, `no_changes`, `dry_run` or `failed`. A failed run answers `409`, with the
reason in `error`: the router could not be reached, a clash, or a stale fingerprint. `409` also
answers when another sync is running.

## From the browser

The API also answers to the signed-in session, so it can be tried in the browser. Changes then need
the page's CSRF token in an `X-CSRF-Token` header, as the pages' own scripts send it; a token needs
none, since a browser never sends it on its own.

## Moving off the shared traffic token

Before personal tokens, one shared token from `IPM_API_TOKEN` or `api_token_file` opened the
[traffic API](telemetry.md#api). It still does, for `GET` on the traffic endpoints only, but it is
deprecated: the app logs a warning at start and Settings › API tokens shows a notice while it is set.

1. Make a personal token with the `read` scope.
2. Put it in your scripts in place of the shared one. The traffic endpoints answer at `/api/traffic`
   as before, and at `/api/v1/traffic`.
3. Remove `IPM_API_TOKEN` from `/etc/ip-manager/env`, or `api_token_file` from the config, and run
   `systemctl restart ip-manager`.
