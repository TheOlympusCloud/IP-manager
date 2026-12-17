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
| `session_hours` | `IPM_SESSION_HOURS` | `12` | no | Sign users out after this many hours |
| `domain` | `IPM_DOMAIN` | none | yes | Home domain appended to hostnames, e.g. `home.arpa`. Syncing needs it |
| `instance_name` | `IPM_INSTANCE_NAME` | `Home network` | yes | Name shown on the sign-in page |
| `router.adapter` | `IPM_ROUTER_ADAPTER` | `openwrt` | yes | Router adapter, see [adapters](adapters.md) |
| `router.name` | `IPM_ROUTER_NAME` | `router` | yes | Label for the router in the UI and the history |
| `router.host` | `IPM_ROUTER_HOST` | none | yes | Router address. Empty means no router: the app is an inventory only |
| `router.port` | `IPM_ROUTER_PORT` | `22` | yes | SSH port |
| `router.user` | `IPM_ROUTER_USER` | `root` | yes | SSH user |
| `router.key_file` | `IPM_ROUTER_KEY_FILE` | `<data_dir>/ssh/id_ed25519` | no | SSH private key |
| `router.known_hosts` | `IPM_ROUTER_KNOWN_HOSTS` | `<data_dir>/ssh/known_hosts` | no | SSH known_hosts file |
| `router.timeout` | `IPM_ROUTER_TIMEOUT` | `10` | no | SSH connect timeout, seconds |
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
