"""App backups: one archive with the database, the config file and, if asked for, the keys and
secrets encrypted with a passphrase. Downloaded from Settings or written on a schedule to
``backup.dir`` (keeping the newest ``backup.keep``), and restored from Settings or the command line.

The archive is a plain .tar.gz:

- ``manifest.json``: format, app version, database version, when, and where every key and
  secret file lives, whether it is included or not;
- ``ip-manager.db``: a consistent copy of the SQLite database: inventory, users, the settings
  made on the Settings page, sync and notification history, traffic, the audit log;
- ``config.yaml``: the config file, if there is one (it never holds secrets);
- ``secrets.enc``: only with a passphrase: the key and secret files, AES-256-GCM with a key
  derived from the passphrase by scrypt.

A restore checks the archive and shows what it would change first. It then writes a copy of the
current data next to the scheduled backups, and replaces the database through SQLite, so the
running service and its background jobs carry on. It writes the key and secret files only with
the passphrase, to where the current config puts them, and never touches the config file.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import re
import sqlite3
import tarfile
import threading
import time
import zlib
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__, audit, auth, db, notify
from .config import Config, write_private

log = logging.getLogger(__name__)
FORMAT = 1
MAGIC = b"IPM-SECRETS-1\n"
MEMBERS = ("manifest.json", "ip-manager.db", "config.yaml", "secrets.enc")
NAME_RE = re.compile(r"ip-manager-\d{8}-\d{6}\.tar\.gz")  # the only files retention deletes: not the undo copies
MAX_UPLOAD = 256 * 1024 * 1024  # a restore upload; the app's other forms stay at 5 MB
MAX_MEMBER = 512 * 1024 * 1024  # unpacked, per file: a real database is tens of MB, a gzip bomb is not
MIN_PASSPHRASE = 12
PASSPHRASE_ENV = "IPM_BACKUP_PASSPHRASE"  # noqa: S105
COUNTS = {
    "subnets": "Subnets",
    "hosts": "Hosts",
    "users": "Users",
    "notify_channels": "Notification channels",
    "discoveries": "Devices in the inbox",
    "sync_runs": "Sync runs",
    "audit": "Audit log entries",
    "traffic": "Traffic records",
}


class BackupError(Exception):
    pass


@dataclass
class Archive:
    manifest: dict
    db: bytes
    config: bytes | None
    secrets: bytes | None


def backup_dir(settings: db.Settings) -> Path:
    return Path(settings.get("backup.dir") or Path(settings.get("data_dir")) / "app-backups")


def passphrase(config: Config, env: dict[str, str] | None = None) -> tuple[str, str]:
    """The passphrase for scheduled backups and where it came from: IPM_BACKUP_PASSPHRASE, else
    ``backup.passphrase_file``. ("", "") when there is none."""
    env = os.environ if env is None else env
    if env.get(PASSPHRASE_ENV, "").strip():
        return env[PASSPHRASE_ENV].strip(), PASSPHRASE_ENV
    path = passphrase_path(config)
    try:
        return path.read_text().strip(), str(path)
    except OSError:  # missing or unreadable: the messages that need it name the file
        return "", ""


def passphrase_path(config: Config) -> Path:
    return config.data_path("backup.passphrase_file", "backup-passphrase")


def check_passphrase(value: str) -> None:
    if len(value) < MIN_PASSPHRASE:
        raise BackupError(f"Use a passphrase of at least {MIN_PASSPHRASE} characters.")


def secret_files(config: Config) -> dict[str, Path]:
    """Where the current config keeps each key and secret file, by name. Some may not exist."""
    files = {
        "secret_key": config.data_path("secret_key_file", "secret_key"),
        "router.key": config.data_path("router.key_file", "ssh/id_ed25519"),
        "router.known_hosts": config.data_path("router.known_hosts", "ssh/known_hosts"),
        "proxmox.token": config.data_path("proxmox.token_secret_file", "proxmox-token"),
        "router.ubus_password": config.data_path("router.ubus_password_file", "ubus-password"),
        "router.api_secret": config.data_path("router.api_secret_file", "router-api-secret"),
        "docker.token": config.data_path("docker.token_file", "docker-token"),
        "tailscale.api_key": config.data_path("tailscale.api_key_file", "tailscale-api-key"),
        "dns.secret": config.data_path("dns.secret_file", "dns-secret"),
    }
    files["router.key.pub"] = files["router.key"].with_name(files["router.key"].name + ".pub")
    if config.get("api_token_file"):
        files["api_token"] = Path(config.get("api_token_file"))
    folder = config.data_path("notify.secret_dir", "notify")
    for p in sorted(folder.iterdir()) if folder.is_dir() else ():
        if notify.NAME_RE.fullmatch(p.name):
            files[f"notify/{p.name}"] = p
    return files


def _target(config: Config, name: str) -> Path | None:
    """Where a restored secret goes; None when the current config has no place for it."""
    channel = name.removeprefix("notify/")
    if channel != name:
        ok = notify.NAME_RE.fullmatch(channel)  # the name becomes a file name: no "../"
        return config.data_path("notify.secret_dir", "notify") / channel if ok else None
    return secret_files(config).get(name)


def _key(phrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(phrase.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26, dklen=32)


def encrypt(data: bytes, phrase: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(_key(phrase, salt)).encrypt(nonce, data, MAGIC)


def decrypt(blob: bytes, phrase: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise BackupError("The keys and secrets in this backup are in an unknown format.")
    body = blob[len(MAGIC) :]
    salt, nonce, sealed = body[:16], body[16:28], body[28:]
    try:
        return AESGCM(_key(phrase, salt)).decrypt(nonce, sealed, MAGIC)
    except InvalidTag:
        raise BackupError("Wrong passphrase for the keys and secrets in this backup.") from None


def create(con: sqlite3.Connection, config: Config, phrase: str = "") -> bytes:
    """The archive. With a passphrase it includes the key and secret files that exist, encrypted."""
    if phrase:
        check_passphrase(phrase)
    with closing(sqlite3.connect(":memory:")) as mem:
        con.backup(mem)
        data, schema = bytearray(mem.serialize()), mem.execute("PRAGMA user_version").fetchone()[0]
    data[18:20] = b"\x01\x01"  # a plain database file: the copy took the live one's WAL flag, which memory cannot open
    files = {name: p for name, p in secret_files(config).items() if p.is_file()}
    manifest = {
        "format": FORMAT,
        "app": "ip-manager",
        "version": __version__,
        "schema": schema,
        "created_at": db.now(),
        "config_file": config.source,
        "secrets_included": bool(phrase),
        "secret_files": {name: str(p) for name, p in files.items()},
    }
    members = {"manifest.json": json.dumps(manifest, indent=2).encode(), "ip-manager.db": bytes(data)}
    if config.source:
        members["config.yaml"] = Path(config.source).read_bytes()
    if phrase:
        plain = {name: base64.b64encode(p.read_bytes()).decode() for name, p in files.items()}
        members["secrets.enc"] = encrypt(json.dumps(plain).encode(), phrase)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, body in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(body), int(time.time()), 0o600
            tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def read(data: bytes) -> Archive:
    """Unpack and check an archive in memory (nothing is extracted to disk). Raises BackupError."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            wanted = [m for m in tf.getmembers() if m.isfile() and m.name in MEMBERS]
            if any(m.size > MAX_MEMBER for m in wanted):
                raise BackupError(f"This backup has a file over {MAX_MEMBER // 2**20} MB unpacked. Restore it by hand.")
            members = {m.name: tf.extractfile(m).read() for m in wanted}
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        raise BackupError("This is not an IP Manager backup: it is not a .tar.gz file.") from e
    try:
        manifest = json.loads(members["manifest.json"])
    except (KeyError, ValueError):
        manifest = None
    if not isinstance(manifest, dict) or manifest.get("app") != "ip-manager" or "ip-manager.db" not in members:
        raise BackupError("This is not an IP Manager backup: its manifest or database is missing.")
    if manifest.get("format") != FORMAT:
        raise BackupError(f"This backup has format {manifest.get('format')!r}; this IP Manager reads format {FORMAT}.")
    _check_schema(manifest.get("schema"), manifest.get("version"))
    try:
        datetime.fromisoformat(manifest.get("created_at"))
    except (TypeError, ValueError):
        raise BackupError("This backup's manifest is damaged: it has no valid date.") from None
    return Archive(manifest, members["ip-manager.db"], members.get("config.yaml"), members.get("secrets.enc"))


def _check_schema(schema, version) -> None:
    if not isinstance(schema, int) or schema > len(db.MIGRATIONS):
        raise BackupError(
            f"This backup comes from a newer IP Manager ({version}, database version {schema}; this one knows up to "
            f"{len(db.MIGRATIONS)}). Upgrade this one first, then restore."
        )


def _open(archive: Archive) -> sqlite3.Connection:
    """The archive's database in memory, checked and upgraded to this version's schema."""
    mem = sqlite3.connect(":memory:")
    mem.row_factory = sqlite3.Row
    try:
        mem.deserialize(archive.db)
        _check_schema(mem.execute("PRAGMA user_version").fetchone()[0], archive.manifest.get("version"))
        if mem.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BackupError("The database in this backup is damaged.")
        db.migrate(mem)
    except sqlite3.DatabaseError as e:
        mem.close()
        raise BackupError(f"The database in this backup cannot be read: {e}") from e
    except BackupError:
        mem.close()
        raise
    return mem


def _secrets(archive: Archive, phrase: str) -> dict[str, bytes]:
    plain = json.loads(decrypt(archive.secrets, phrase))
    return {name: base64.b64decode(value) for name, value in plain.items()}


def check(archive: Archive, con: sqlite3.Connection, config: Config, phrase: str = "") -> dict:
    """What a restore of ``archive`` would change, changing nothing. Raises BackupError, also for a
    wrong passphrase."""
    with closing(_open(archive)) as old:

        def count(c, table):
            return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608

        def pairs(c, sql):
            return {r[0]: r[-1] for r in c.execute(sql)}

        counts = [(label, count(con, t), count(old, t)) for t, label in COUNTS.items()]
        hosts_now, hosts_then = (set(pairs(c, "SELECT hostname FROM hosts")) for c in (con, old))
        ui = r"SELECT key, value FROM settings WHERE key NOT LIKE '\_%' ESCAPE '\'"  # '_' keys are app state
        settings_now, settings_then = pairs(con, ui), pairs(old, ui)
        users = [(r["username"], auth.ROLES.get(r["role"], r["role"])) for r in old.execute("SELECT * FROM users")]
    secrets = _secrets(archive, phrase) if archive.secrets and phrase else {}
    current_config = Path(config.source).read_bytes() if config.source else None
    m = archive.manifest
    return {
        "created_at": m["created_at"],
        "version": m.get("version"),
        "schema": m["schema"],
        "upgrade": m["schema"] < len(db.MIGRATIONS),
        "counts": counts,
        "hosts_removed": sorted(hosts_now - hosts_then),
        "hosts_back": sorted(hosts_then - hosts_now),
        "settings_changed": sorted(
            k for k in {*settings_now, *settings_then} if settings_now.get(k) != settings_then.get(k)
        ),
        "users": sorted(users),
        "config": None if archive.config is None else "same" if archive.config == current_config else "different",
        "config_file": m.get("config_file") or "",
        "secrets_included": archive.secrets is not None,
        "secret_files": {name: str(_target(config, name) or "") for name in secrets},
    }


def restore(archive: Archive, con: sqlite3.Connection, settings: db.Settings, phrase: str = "") -> dict:
    """Replace the data with the archive's, after writing a copy of the current data to the backup
    folder. With the passphrase, also write the key and secret files. Returns the backup's
    ``created_at``, ``safety`` (the copy), ``written`` and ``failed`` (secret files; a file that cannot
    be written does not stop the restore). Raises BackupError or OSError before the data is replaced."""
    made = archive.manifest["created_at"]
    with closing(_open(archive)) as old:
        secrets = _secrets(archive, phrase) if archive.secrets and phrase else {}
        try:
            safety = write(con, settings, suffix="-pre-restore")
        except (BackupError, OSError) as e:
            raise BackupError(f"No copy of the current data could be written, so nothing was restored. {e}") from e
        try:
            old.backup(con)
        except sqlite3.Error as e:
            raise BackupError(f"Restoring the database failed: {e}. The data before is in {safety}.") from e
    with con:  # sign everyone out: a session's user ID may be someone else in the backup
        ids = [r[0] for r in con.execute("SELECT id FROM users")]
        con.executemany(
            "UPDATE users SET session_version = ? WHERE id = ?", [(auth.new_session_version(), i) for i in ids]
        )
        con.execute("DELETE FROM api_tokens")  # the backup has no record of tokens revoked since it was made
    written, failed = [], []
    for name, body in secrets.items():
        target = _target(settings.config, name)
        try:
            if target:
                write_private(target, body)
                written.append(str(target))
        except OSError as e:  # the data is restored already: report the file and go on
            failed.append(f"{target}: {e.strerror}")
    after = {
        "version": archive.manifest.get("version"),
        "copy_before": str(safety),
        "secret_files": written,
        "failed": failed,
    }
    audit.record(con, "backup", "restore", made, f"Restored the backup from {made}", after=after)
    return {"created_at": made, "safety": safety, "written": written, "failed": failed}


def scheduled_passphrase(settings: db.Settings) -> str:
    """The passphrase when ``backup.secrets`` is on, else "". Raises BackupError when it is on without one."""
    if not settings.get("backup.secrets"):
        return ""
    phrase, _ = passphrase(settings.config)
    if not phrase:
        raise BackupError(
            f"Backups include the keys and secrets, but there is no passphrase: put it in "
            f"{passphrase_path(settings.config)} or set {PASSPHRASE_ENV}."
        )
    return phrase


def write(con: sqlite3.Connection, settings: db.Settings, suffix: str = "") -> Path:
    """Write an archive to the backup folder, then delete the oldest ones beyond ``backup.keep``.
    The keys and secrets go in when ``backup.secrets`` is on. Raises BackupError or OSError."""
    data = create(con, settings.config, scheduled_passphrase(settings))
    folder = backup_dir(settings)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / f"ip-manager-{time.strftime('%Y%m%d-%H%M%S')}{suffix}.tar.gz"
    tmp = folder / f".{path.name}.tmp"
    write_private(tmp, data)
    os.replace(tmp, path)  # a half-written file never looks like a backup
    keep = settings.get("backup.keep")
    if keep > 0:
        for old in sorted(p for p in folder.iterdir() if NAME_RE.fullmatch(p.name))[:-keep]:
            old.unlink(missing_ok=True)
    return path


def run(con: sqlite3.Connection, settings: db.Settings) -> dict:
    """A scheduled backup (or ``ip-manager backup``): write it, keep the outcome in the settings state
    ``backup.last``, and send the backup_failed notification when it fails."""
    try:
        path = write(con, settings)
        result = {"ok": True, "file": str(path), "size": path.stat().st_size}
    except (BackupError, OSError, sqlite3.Error) as e:
        result = {"ok": False, "error": str(e)}
    except Exception as e:  # a bug must still show in Settings and go out, not leave the last success up
        log.exception("Backup failed")
        result = {"ok": False, "error": f"Unexpected error: {e}"}
    if not result["ok"]:
        error = result["error"]
        msg = notify.Message("backup_failed", "Backup failed", error, "backup", high=True, data={"error": error})
        notify.emit(con, settings, msg)
    result["at"] = db.now()
    settings.set_state("backup.last", result)
    return result


def due(settings: db.Settings, at: datetime) -> bool:
    hours = settings.get("backup.interval")
    last = settings.state("backup.last")
    if hours <= 0:
        return False
    if not last:
        return True
    wait = timedelta(hours=hours if last["ok"] else min(hours, 1))  # retry a failed backup within the hour
    return at - datetime.fromisoformat(last["at"]) >= wait


def run_scheduler(config: Config, stop: threading.Event, tick: float = 60) -> None:
    """Every ``tick`` seconds, until ``stop`` is set: prune the audit log past ``audit.days``, and
    take the scheduled backup when it is due."""
    while not stop.wait(tick):
        con = db.connect(config.database)
        try:
            settings = db.Settings(con, config)
            audit.prune(con, settings.get("audit.days"))
            if due(settings, datetime.now(UTC)):
                run(con, settings)
        except Exception:  # keep the schedule alive whatever one run does
            log.exception("Scheduled backup failed")
        finally:
            con.close()


def start_scheduler(config: Config) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=run_scheduler, args=(config, stop), name="ipm-backup", daemon=True).start()
    return stop
