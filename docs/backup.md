# Backup and restore

The [git export](configuration.md) keeps a copy of the inventory, but not the users, the settings, the
sync and notification history, the traffic or the audit log. A **backup** keeps all of it in one file,
so a lost or broken container can be rebuilt in a few minutes, and a bad change can be rolled back.

## What a backup holds

A backup is a plain `.tar.gz` file, `ip-manager-YYYYMMDD-HHMMSS.tar.gz`:

| File in the archive | What it is |
|---|---|
| `manifest.json` | Format, IP Manager version, database version, when it was made, and the path of every key and secret file (included or not) |
| `ip-manager.db` | A consistent copy of the SQLite database: subnets and hosts, users (with their password hashes), the settings made on the Settings page, notification channels, the inbox, sync and notification history, traffic, uptime check results and the audit log |
| `config.yaml` | A copy of the config file, if there is one. It never holds secrets |
| `secrets.enc` | Only when you ask for it: the key and secret files, encrypted with your passphrase (see below) |

The archive is readable by its owner only (mode 0600): even without `secrets.enc` it holds the
password hashes.

Not in a backup, because they live outside the app or are rebuilt anyway:

- secrets set in the environment (`IPM_SECRET_KEY`, `IPM_API_TOKEN`, `IPM_PROXMOX_TOKEN_SECRET`,
  `IPM_NOTIFY_<NAME>_SECRET`, `IPM_BACKUP_PASSPHRASE`). Keep `/etc/ip-manager/env` safe yourself;
- the backup passphrase itself;
- the router config copies taken before each apply (`<data_dir>/backups/`), the git export
  repository, and a vendor list refreshed with `ip-manager update-oui`.

### Keys and secrets

When you ask for them, these files go into `secrets.enc`, those that exist:

| Name | Default path | What it is |
|---|---|---|
| `secret_key` | `<data_dir>/secret_key` | Session signing key. Without it everyone signs in again |
| `router.key`, `router.key.pub` | `<data_dir>/ssh/id_ed25519` and `.pub` | The SSH key the router trusts. Without it you add a new key on the router |
| `router.known_hosts` | `<data_dir>/ssh/known_hosts` | The router's host key |
| `proxmox.token` | `<data_dir>/proxmox-token` | Proxmox API token secret |
| `router.ubus_password` | `<data_dir>/ubus-password` | Password of the router's ubus login, when the router is reached over ubus |
| `router.api_secret` | `<data_dir>/router-api-secret` | The MikroTik user's password or the OPNsense API key's secret |
| `docker.token` | `<data_dir>/docker-token` | Portainer access token, for Docker through Portainer |
| `tailscale.api_key` | `<data_dir>/tailscale-api-key` | Tailscale API access token |
| `dns.secret` | `<data_dir>/dns-secret` | The Pi-hole or AdGuard Home password |
| `api_token` | `api_token_file`, if set | Shared traffic API token (deprecated) |
| `notify/<name>` | `<data_dir>/notify/<name>` | Each notification channel's secret |

The paths follow the [configuration](configuration.md) (`secret_key_file`, `router.key_file`, …).
The file is encrypted with AES-256-GCM, with a key derived from the passphrase by scrypt. The
passphrase needs at least 12 characters, and nobody can recover the keys without it: keep it in your
password manager. A wrong passphrase is reported as such, and a changed file is refused.

A restore writes each file to where the *current* config keeps it, readable by the service only, so a
new container with another `data_dir` works.

## Download a backup

**Settings › Backup › Download a backup now** (admins). Tick *Include the keys and secrets* and give a
passphrase twice to add them. Each download shows in the [audit log](audit-log.md).

## Scheduled backups

Off by default. Under **Settings › Backup › Scheduled backups**:

- **Back up every** N hours (`backup.interval`; 24 is daily, 0 is off);
- **Keep** the newest N backups (`backup.keep`). Only files named like a scheduled backup
  (`ip-manager-YYYYMMDD-HHMMSS.tar.gz`) are ever deleted; the `-pre-restore` copies below stay until
  you delete them;
- **Folder** (`backup.dir`, default `<data_dir>/app-backups`). A backup inside the container is lost
  with it: use a folder on other storage (see below);
- **Include the keys and secrets**: needs the passphrase in `<data_dir>/backup-passphrase` (or
  `backup.passphrase_file`) or in `IPM_BACKUP_PASSPHRASE`:

  ```sh
  install -m 600 -o ip-manager -g ip-manager /dev/null /var/lib/ip-manager/backup-passphrase
  nano /var/lib/ip-manager/backup-passphrase     # type the passphrase, save
  ```

The section shows the last backup, or why it failed. A failed backup is tried again within the hour,
and sends the *Scheduled backup failed* [notification](notifications.md) to the channels that take it.
`ip-manager backup` makes the same backup from the command line or a cron job (and `--output FILE`
writes one file anywhere, without touching the folder).

### A folder outside the container

With Proxmox, mount a host folder into the container and let the service write there:

```sh
# On the Proxmox host. In an unprivileged container, host user 100000 is the container's root.
mkdir -p /tank/backup/ip-manager && chown 100000:100000 /tank/backup/ip-manager
pct set <vmid> -mp0 /tank/backup/ip-manager,mp=/mnt/backup     # then restart the container

# In the container:
chown ip-manager:ip-manager /mnt/backup && chmod 700 /mnt/backup
systemctl edit ip-manager        # add:  [Service]  then  ReadWritePaths=/mnt/backup
systemctl restart ip-manager
```

Then set the folder to `/mnt/backup`. An NFS or SMB mount works the same way.

## Restore

A restore replaces **all** the app's data with the backup's. It always shows what it would change
first, and before it changes anything it writes a copy of the current data to the backup folder as
`ip-manager-…-pre-restore.tar.gz`. Restoring that copy undoes the restore. It holds the current keys
and secrets only when scheduled backups include them (`backup.secrets`); otherwise keys restored with
the passphrase replace the current ones for good. If no copy can be written, nothing is restored.

**From Settings** (admins): *Restore*, choose the file, and give the passphrase if you also want the
keys and secrets back. *Check the backup* opens a page with the counts before and after (hosts,
users, history…), the hosts that would go away or come back, the settings that would change, the users
you can sign in with afterwards, and where the keys would be written. Nothing has changed at that
point: *Cancel* deletes the uploaded file. *Restore this backup* replaces the data, signs everyone
out on every device, and revokes every API token. Uploads can be up to 256 MB.

**From the command line**, on the server:

```sh
ip-manager restore /var/lib/ip-manager/app-backups/ip-manager-20261218-030000.tar.gz --dry-run  # only show
ip-manager restore /var/lib/ip-manager/app-backups/ip-manager-20261218-030000.tar.gz   # show, ask, restore
```

It asks for the passphrase when the backup holds keys (press Enter to keep the current ones); in a
script, pass it on standard input with `--passphrase-stdin` and confirm with `--yes`. The command runs
as the service user, so the file must be readable by `ip-manager`.

Everyone signs in again afterwards, with an account from the backup, and makes new
[API tokens](api.md#tokens): the backup cannot know which of its tokens were revoked after it was
made, so a restore revokes them all. After keys and secrets were restored, run
`systemctl restart ip-manager` so the service uses the restored session key and API token.

### Versions

- A backup from the **same or an older** version of IP Manager is restored and upgraded to this
  version's database on the way in.
- A backup from a **newer** version is refused: upgrade this installation first.
- A file that is not an IP Manager backup, or whose database is damaged, is refused before anything
  changes.

### The config file

A restore never writes the config file: it belongs to root, and the service cannot write it. The
check says whether the backup has a copy and whether it differs from the current one. To use it:

```sh
tar -xzf backup.tar.gz -O config.yaml > /tmp/config.yaml &&
  install -m 0640 -g ip-manager /tmp/config.yaml /etc/ip-manager/config.yaml
systemctl restart ip-manager
```

Going through `/tmp` keeps the current config when the backup has none.

## Disaster recovery: rebuilding the container

You need a backup file, its passphrase if it has the keys, and `/etc/ip-manager/env` if you used one.

1. **Create a new container** as in the [README](../README.md#install-in-an-lxc-proxmox): Debian 12 or
   13, unprivileged, *nesting* on. Give it the old address if the reverse proxy points at it.
2. **Install IP Manager**:

   ```sh
   apt-get install -y git
   git clone https://github.com/TheOlympusCloud/IP-manager.git /opt/ip-manager/src
   /opt/ip-manager/src/deploy/install.sh
   ```

   It creates a new SSH key and prints a setup code. Ignore both: the restore brings your users back,
   and the old key if the backup has it.
3. **Copy the backup in**, from the Proxmox host:

   ```sh
   pct push <vmid> ip-manager-20261218-030000.tar.gz /var/lib/ip-manager/restore.tar.gz --user ip-manager --perms 600
   ```

4. **Put the config back**, inside the container, and `/etc/ip-manager/env` if you had one:

   ```sh
   tar -xzf /var/lib/ip-manager/restore.tar.gz -O config.yaml > /tmp/config.yaml &&
     install -m 0640 -g ip-manager /tmp/config.yaml /etc/ip-manager/config.yaml
   ```

5. **Restore**, and type the passphrase when asked:

   ```sh
   ip-manager restore /var/lib/ip-manager/restore.tar.gz
   systemctl restart ip-manager
   ```

6. **Check**:
   - sign in with your old account;
   - **Settings › Router › Test**. If the backup had no keys, add the new
     `/var/lib/ip-manager/ssh/id_ed25519.pub` on the router first;
   - the **Sync** page should show no changes: the router still has everything;
   - mount the backup folder again and add it with `systemctl edit ip-manager` (see above), so the
     schedule keeps running.
7. Delete `/var/lib/ip-manager/restore.tar.gz`.
