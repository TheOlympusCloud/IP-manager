import base64
import hashlib
import io
import json
import re
import sqlite3
import tarfile
from datetime import UTC, datetime, timedelta

import pytest
from conftest import PASSWORD, Client, make_config

from ip_manager import audit, auth, backup, cli, db, notify
from ip_manager.backup import BackupError
from ip_manager.config import Config
from ip_manager.inventory import Inventory

PHRASE = "a long backup passphrase"
TV = {"hostname": "tv", "ip": "10.0.10.30", "type": "static", "mac": ""}


def members(data: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        return {m.name: tf.extractfile(m).read() for m in tf.getmembers()}


def tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def manifest(**kw) -> bytes:
    base = {"format": 1, "app": "ip-manager", "schema": len(db.MIGRATIONS), "created_at": "2026-12-18T03:00:00+00:00"}
    return json.dumps({**base, **kw}).encode()


@pytest.fixture
def keys(tmp_path):
    (tmp_path / "ssh").mkdir()
    (tmp_path / "ssh/id_ed25519").write_text("PRIVATE KEY\n")
    (tmp_path / "ssh/id_ed25519.pub").write_text("ssh-ed25519 AAAA\n")
    (tmp_path / "secret_key").write_text("session-key\n")
    (tmp_path / "notify").mkdir()
    (tmp_path / "notify/phone").write_text("ntfy-token\n")


def test_archive_has_the_manifest_database_and_config_file(tmp_path, con, servers, keys):
    (tmp_path / "config.yaml").write_text("listen: 127.0.0.1:9000\n")
    config = Config.load(str(tmp_path / "config.yaml"), env={"IPM_DATA_DIR": str(tmp_path)})
    m = members(backup.create(con, config))
    assert set(m) == {"manifest.json", "ip-manager.db", "config.yaml"}
    info = json.loads(m["manifest.json"])
    assert info["schema"] == len(db.MIGRATIONS) and info["format"] == 1 and info["secrets_included"] is False
    assert info["config_file"] == str(tmp_path / "config.yaml")
    assert info["secret_files"]["router.key"] == str(tmp_path / "ssh/id_ed25519")
    assert info["secret_files"]["notify/phone"] == str(tmp_path / "notify/phone")
    assert "proxmox.token" not in info["secret_files"], "only files that exist are listed"
    copy = sqlite3.connect(":memory:")
    copy.deserialize(m["ip-manager.db"])
    assert copy.execute("SELECT name FROM subnets").fetchall() == [("Servers",)]
    assert m["config.yaml"] == b"listen: 127.0.0.1:9000\n"


def test_secrets_are_encrypted_with_the_passphrase(con, config, keys):
    with pytest.raises(BackupError, match="at least 12"):
        backup.create(con, config, "short")
    data = backup.create(con, config, PHRASE)
    sealed = members(data)["secrets.enc"]
    assert b"PRIVATE KEY" not in sealed and b"ntfy-token" not in sealed
    archive = backup.read(data)
    s = backup.check(archive, con, config, PHRASE)
    assert set(s["secret_files"]) == {"secret_key", "router.key", "router.key.pub", "notify/phone"}
    with pytest.raises(BackupError, match="Wrong passphrase"):
        backup.check(archive, con, config, "another long passphrase")
    with pytest.raises(BackupError, match="Wrong passphrase"):
        backup.decrypt(sealed[:-1] + bytes([sealed[-1] ^ 1]), PHRASE)  # tampered


@pytest.mark.parametrize(
    "data, error",
    [
        (b"hello", "not a .tar.gz"),
        (tar({"notes.txt": b"x"}), "manifest or database is missing"),
        (tar({"manifest.json": b"[]", "ip-manager.db": b""}), "manifest or database is missing"),
        (tar({"manifest.json": manifest(format=2), "ip-manager.db": b""}), "format 2"),
        (tar({"manifest.json": manifest(schema=99, version="9.0"), "ip-manager.db": b""}), "newer IP Manager"),
        (tar({"manifest.json": manifest(created_at="soon"), "ip-manager.db": b""}), "no valid date"),
    ],
)
def test_read_refuses_what_it_cannot_restore(data, error):
    with pytest.raises(BackupError, match=error):
        backup.read(data)


def test_a_file_too_large_to_unpack_is_refused(monkeypatch, con, config):
    data = backup.create(con, config)
    monkeypatch.setattr(backup, "MAX_MEMBER", 1024)
    with pytest.raises(BackupError, match="over 0 MB unpacked"):
        backup.read(data)


def test_a_damaged_database_is_refused(con, config):
    archive = backup.read(tar({"manifest.json": manifest(), "ip-manager.db": b"not a database" * 100}))
    with pytest.raises(BackupError, match="cannot be read"):
        backup.check(archive, con, config)


def test_a_database_newer_than_its_manifest_says_is_refused(con, config):
    newer = sqlite3.connect(":memory:")
    newer.execute(f"PRAGMA user_version = {len(db.MIGRATIONS) + 1}")
    archive = backup.read(tar({"manifest.json": manifest(), "ip-manager.db": newer.serialize()}))
    with pytest.raises(BackupError, match="newer IP Manager"):
        backup.check(archive, con, config)


def test_check_says_what_would_change(con, inv, servers, config, settings):
    nas, _ = inv.save_host({**TV, "hostname": "nas", "subnet_id": servers["id"]})
    auth.Users(con).add("admin", PASSWORD)
    archive = backup.read(backup.create(con, config))
    inv.delete_hosts([nas["id"]])
    inv.save_host({**TV, "subnet_id": servers["id"]})
    settings.set("offline_after", 30)
    s = backup.check(archive, con, config)
    assert s["hosts_removed"] == ["tv"] and s["hosts_back"] == ["nas"]
    assert s["settings_changed"] == ["offline_after"]
    assert ("Hosts", 1, 1) in s["counts"] and s["users"] == [("admin", "Admin")]
    assert s["config"] is None and s["upgrade"] is False and s["secrets_included"] is False


def test_restore_replaces_the_data_after_keeping_a_copy(tmp_path, con, inv, servers, config, settings):
    archive = backup.read(backup.create(con, config))
    inv.save_host({**TV, "subnet_id": servers["id"]})
    other = db.connect(config.database)  # the service's own connection, open throughout
    assert [h["hostname"] for h in Inventory(other).hosts()] == ["tv"]
    done = backup.restore(archive, con, settings)
    assert Inventory(other).hosts() == [] and Inventory(con).hosts() == []
    assert done["safety"].parent == tmp_path / "app-backups" and done["safety"].name.endswith("-pre-restore.tar.gz")
    assert audit.entries(con, area="backup")[0]["summary"] == f"Restored the backup from {done['created_at']}"
    backup.restore(backup.read(done["safety"].read_bytes()), con, settings)  # the copy undoes the restore
    assert [h["hostname"] for h in Inventory(other).hosts()] == ["tv"]
    other.close()


def test_restore_stops_when_no_copy_of_the_data_can_be_written(con, inv, servers, config, settings):
    archive = backup.read(backup.create(con, config))
    inv.save_host({**TV, "subnet_id": servers["id"]})
    settings.set("backup.secrets", True)  # with no passphrase anywhere
    with pytest.raises(BackupError, match="so nothing was restored. Backups include the keys"):
        backup.restore(archive, con, settings)
    assert [h["hostname"] for h in inv.hosts()] == ["tv"]


def test_restore_upgrades_a_backup_from_an_older_version(tmp_path, monkeypatch, con, config, settings):
    old = sqlite3.connect(tmp_path / "old.db")
    with monkeypatch.context() as m:
        m.setattr(db, "MIGRATIONS", db.MIGRATIONS[:-1])  # the version before this one
        db.migrate(old)
        old.execute("INSERT INTO subnets (name, cidr, created_at, updated_at) VALUES ('Lab', '10.9.0.0/24', '', '')")
        old.commit()
        data = backup.create(old, config)
    archive = backup.read(data)
    assert backup.check(archive, con, config)["upgrade"] is True
    backup.restore(archive, con, settings)
    assert con.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS)
    assert [s["name"] for s in Inventory(con).subnets()] == ["Lab"]
    assert audit.entries(con, area="backup")[0]["action"] == "restore"


def test_restore_writes_secrets_where_this_config_keeps_them(tmp_path, con, config, keys):
    archive = backup.read(backup.create(con, config, PHRASE))
    (tmp_path / "notify/phone").unlink()
    moved = make_config(tmp_path, **{"router.key_file": str(tmp_path / "keys/router")})
    settings = db.Settings(con, moved)
    with pytest.raises(BackupError, match="Wrong passphrase"):
        backup.restore(archive, con, settings, "another long passphrase")
    assert not (tmp_path / "app-backups").exists(), "a wrong passphrase stops the restore before anything"
    backup.restore(archive, con, settings)  # no passphrase: the keys stay as they are
    assert not (tmp_path / "keys/router").exists() and not (tmp_path / "notify/phone").exists()
    done = backup.restore(archive, con, settings, PHRASE)
    assert (tmp_path / "keys/router").read_text() == "PRIVATE KEY\n"
    assert (tmp_path / "keys/router.pub").read_text() == "ssh-ed25519 AAAA\n"
    assert (tmp_path / "notify/phone").read_text() == "ntfy-token\n"
    assert (tmp_path / "keys/router").stat().st_mode & 0o777 == 0o600
    assert str(tmp_path / "keys/router") in done["written"]


def test_a_key_that_cannot_be_written_does_not_stop_the_restore(tmp_path, con, inv, servers, keys):
    (tmp_path / "ro").mkdir()
    (tmp_path / "ro/token").write_text("api-token-0123456789")
    config = make_config(tmp_path, api_token_file=str(tmp_path / "ro/token"))
    archive = backup.read(backup.create(con, config, PHRASE))
    inv.save_host({**TV, "subnet_id": servers["id"]})
    (tmp_path / "ro/token").chmod(0o400)
    try:
        done = backup.restore(archive, con, db.Settings(con, config), PHRASE)
    finally:
        (tmp_path / "ro/token").chmod(0o600)
    assert inv.hosts() == [], "the data is restored"
    assert done["failed"] == [f"{tmp_path / 'ro/token'}: Permission denied"]
    assert str(tmp_path / "ssh/id_ed25519") in done["written"]


def test_a_secret_cannot_be_written_outside_its_folder(tmp_path, con, config, settings):
    plain = {"notify/../../evil": base64.b64encode(b"x").decode(), "notify/ok": base64.b64encode(b"y").decode()}
    parts = members(backup.create(con, config))
    parts["secrets.enc"] = backup.encrypt(json.dumps(plain).encode(), PHRASE)
    archive = backup.read(tar(parts))
    assert backup.check(archive, con, config, PHRASE)["secret_files"]["notify/../../evil"] == ""
    backup.restore(archive, con, settings, PHRASE)
    assert (tmp_path / "notify/ok").read_text() == "y"
    assert not (tmp_path.parent / "evil").exists() and not (tmp_path / "evil").exists()


def test_write_keeps_the_newest_and_leaves_other_files_alone(tmp_path, con, settings):
    settings.set("backup.keep", 2)
    folder = tmp_path / "app-backups"
    folder.mkdir()
    undo = "ip-manager-20191231-000000-pre-restore.tar.gz"
    for name in ("ip-manager-20200101-000000.tar.gz", "ip-manager-20200102-000000.tar.gz", "notes.txt", undo):
        (folder / name).write_text("old")
    path = backup.write(con, settings)
    assert sorted(p.name for p in folder.iterdir()) == [
        undo,
        "ip-manager-20200102-000000.tar.gz",
        path.name,
        "notes.txt",
    ]
    assert path.stat().st_mode & 0o777 == 0o600
    assert backup.read(path.read_bytes()).manifest["app"] == "ip-manager"


def test_a_failed_scheduled_backup_is_kept_and_notified(monkeypatch, con, settings):
    sent = []
    monkeypatch.setattr(notify, "emit", lambda con, s, msg, at=None: sent.append(msg) or True)
    settings.set("backup.secrets", True)
    result = backup.run(con, settings)
    assert not result["ok"] and "no passphrase" in result["error"] and settings.state("backup.last") == result
    assert sent[0].event == "backup_failed" and sent[0].high
    monkeypatch.setenv("IPM_BACKUP_PASSPHRASE", PHRASE)
    result = backup.run(con, settings)
    assert result["ok"] and result["size"] > 0
    assert "secrets.enc" in members(open(result["file"], "rb").read())


def test_an_unexpected_error_is_kept_and_notified(monkeypatch, con, settings):
    sent = []
    monkeypatch.setattr(notify, "emit", lambda con, s, msg, at=None: sent.append(msg) or True)
    settings.set_state("backup.last", {"ok": True, "at": "2026-12-01T03:00:00+00:00", "file": "x", "size": 1})

    def broken(*args):
        raise ValueError("bug")

    monkeypatch.setattr(backup, "create", broken)
    result = backup.run(con, settings)
    assert result["error"] == "Unexpected error: bug" and settings.state("backup.last") == result
    assert sent[0].event == "backup_failed"


def test_due(settings):
    now = datetime.now(UTC)

    def last(ok, hours_ago):
        settings.set_state("backup.last", {"ok": ok, "at": (now - timedelta(hours=hours_ago)).isoformat()})

    assert not backup.due(settings, now)  # off by default
    settings.set("backup.interval", 24)
    assert backup.due(settings, now)
    last(True, 23)
    assert not backup.due(settings, now)
    last(True, 24)
    assert backup.due(settings, now)
    last(False, 0.5)
    assert not backup.due(settings, now)
    last(False, 1)
    assert backup.due(settings, now), "a failed backup is tried again within the hour"


def test_the_scheduler_prunes_the_audit_log_and_backs_up(tmp_path, con, config, settings):
    class Once:
        n = 0

        def wait(self, _tick):
            self.n += 1
            return self.n > 1

    settings.set("backup.interval", 24)
    with con:
        con.execute(
            "INSERT INTO audit (at, actor, area, action, summary) VALUES ('2000-01-01', 'x', 'host', 'add', 'x')"
        )
    backup.run_scheduler(config, Once())
    assert audit.entries(con, actor="x") == []
    assert settings.state("backup.last")["ok"] and len(list((tmp_path / "app-backups").iterdir())) == 1


def test_download(client, con, keys):
    r = client.post("/settings/backup/download")
    assert r.status_code == 200 and r.mimetype == "application/gzip"
    assert "secrets.enc" not in members(r.data)
    assert audit.entries(con, area="backup")[0]["summary"] == "Downloaded a backup"
    r = client.post("/settings/backup/download", {"secrets": "1", "passphrase": PHRASE, "passphrase2": "x" * 12})
    assert r.status_code == 302
    r = client.post("/settings/backup/download", {"secrets": "1", "passphrase": PHRASE, "passphrase2": PHRASE})
    assert "secrets.enc" in members(r.data)
    assert audit.entries(con, area="backup")[0]["summary"] == "Downloaded a backup with the keys and secrets"


def test_viewer_cannot_download_or_restore(app, con):
    auth.Users(con).add("anna", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "anna", "password": PASSWORD})
    assert "Scheduled backups" in c.get("/settings").get_data(as_text=True)
    assert c.post("/settings/backup/download").status_code == 403
    assert c.post("/settings/backup/restore/apply", {"sha256": "x"}).status_code == 403


def test_restore_from_the_page(tmp_path, app, client, con, inv, servers, config):
    data = backup.create(con, config)
    other = Client(app.test_client())  # someone else, signed in elsewhere
    other.get("/login")
    other.post("/login", {"username": "admin", "password": PASSWORD})
    assert other.get("/hosts").status_code == 200
    inv.save_host({**TV, "subnet_id": servers["id"]})
    r = client.post("/settings/backup/restore", {"archive": (io.BytesIO(data), "b.tar.gz")})
    page = r.get_data(as_text=True)
    assert r.status_code == 200 and "Hosts that go away" in page and "tv" in page
    sha = re.search(r'name="sha256" value="([0-9a-f]+)"', page).group(1)
    assert client.post("/settings/backup/restore/apply", {"sha256": "0" * 64}).status_code == 302
    assert [h["hostname"] for h in inv.hosts()] == ["tv"], "a different file is not restored"
    r = client.post("/settings/backup/restore/apply", {"sha256": sha})
    assert r.status_code == 302 and r.location.endswith("/login")
    assert inv.hosts() == [] and not (tmp_path / "restore-upload.tar.gz").exists()
    assert other.get("/hosts").status_code == 302, "every session is signed out"
    assert hashlib.sha256(data).hexdigest() == sha


def versions(con, **by_name):
    """Pin users' session versions to small numbers, as a database from before random versions has."""
    with con:
        for name, v in by_name.items():
            con.execute("UPDATE users SET session_version = ? WHERE username = ?", (v, name))


def signed_in(app, username):
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": username, "password": PASSWORD})
    return c


@pytest.mark.parametrize("delete_carol", [False, True])
def test_no_session_from_before_a_restore_becomes_the_backups_user(app, con, config, delete_carol):
    users = auth.Users(con)
    users.add("admin", PASSWORD)
    bob = users.add("bob", PASSWORD, "admin")
    versions(con, admin=3, bob=1)
    data = backup.create(con, config)
    users.delete(bob["id"])
    carol = users.add("carol", PASSWORD, "viewer")
    assert carol["id"] == bob["id"]  # SQLite gives the newest ID again
    versions(con, carol=2)  # one above bob's in the backup, below the admin's
    c = signed_in(app, "carol")
    if delete_carol:
        users.delete(carol["id"])  # then nothing in the table remembers her session's version
    backup.restore(backup.read(data), con, db.Settings(con, config))
    assert c.get("/settings").status_code == 302, "carol is signed out, not signed in as bob"


def test_a_restore_gives_unpredictable_session_versions(con, config, settings):
    bob = auth.Users(con).add("bob", PASSWORD, "admin")
    archive = backup.read(backup.create(con, config))
    seen = set()
    for _ in range(2):
        backup.restore(archive, con, settings)
        seen.add(auth.Users(con).get(bob["id"])["session_version"])
    assert len(seen) == 2 and bob["session_version"] not in seen


def test_cancel_drops_the_uploaded_backup(tmp_path, client, con, config):
    client.post("/settings/backup/restore", {"archive": (io.BytesIO(backup.create(con, config)), "b.tar.gz")})
    assert (tmp_path / "restore-upload.tar.gz").exists()
    assert client.post("/settings/backup/restore/cancel", {"sha256": "x"}).status_code == 302
    assert not (tmp_path / "restore-upload.tar.gz").exists()


def test_restore_refuses_a_bad_file_with_a_message(client):
    r = client.post("/settings/backup/restore", {"archive": (io.BytesIO(b"nope"), "b.tar.gz")})
    assert r.status_code == 302
    assert "not a .tar.gz" in client.get("/settings").get_data(as_text=True)


def test_only_the_restore_form_takes_large_uploads(client):
    big = b"\0" * (6 * 1024 * 1024)
    assert client.post("/settings/backup/restore", {"archive": (io.BytesIO(big), "b.tar.gz")}).status_code == 302
    assert client.post("/hosts/import", {"addresses": (io.BytesIO(big), "a.csv")}).status_code == 413


def test_schedule_settings(client, settings, monkeypatch, tmp_path):
    form = {"backup.interval": "24", "backup.keep": "5", "backup.dir": "backups", "backup.secrets": ""}
    client.post("/settings/backup", form)
    assert settings.get("backup.interval") == 0, "a relative folder is refused"
    client.post("/settings/backup", {**form, "backup.dir": "/mnt/b", "backup.secrets": "1"})
    assert settings.get("backup.interval") == 0, "keys and secrets need a passphrase"
    (tmp_path / "backup-passphrase").write_text(PHRASE)
    client.post("/settings/backup", {**form, "backup.dir": "/mnt/b", "backup.secrets": "1"})
    assert (settings.get("backup.interval"), settings.get("backup.keep"), settings.get("backup.dir")) == (
        24,
        5,
        "/mnt/b",
    )
    assert settings.get("backup.secrets") is True
    assert str(tmp_path / "backup-passphrase") in client.get("/settings").get_data(as_text=True)


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("IPM_CONFIG", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("IPM_DATA_DIR", str(tmp_path))
    (tmp_path / "none.yaml").write_text("{}\n")


def test_cli_backup_and_restore(env, tmp_path, con, inv, servers, capsys, monkeypatch):
    assert cli.main(["backup", "--output", str(tmp_path / "b.tar.gz")]) == 0
    assert cli.main(["backup"]) == 0
    assert len(list((tmp_path / "app-backups").iterdir())) == 1
    inv.save_host({**TV, "subnet_id": servers["id"]})
    capsys.readouterr()
    assert cli.main(["restore", str(tmp_path / "b.tar.gz"), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "Hosts that go away: tv" in out and re.search(r"Hosts\s+1\s+0", out)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    with pytest.raises(SystemExit, match="--yes"):
        cli.main(["restore", str(tmp_path / "b.tar.gz")])
    assert [h["hostname"] for h in inv.hosts()] == ["tv"]
    assert cli.main(["restore", str(tmp_path / "b.tar.gz"), "--yes"]) == 0
    assert inv.hosts() == [] and audit.entries(con, area="backup")[0]["actor"] == "cli"
    with pytest.raises(SystemExit, match="not a .tar.gz"):
        cli.main(["restore", str(tmp_path / "none.yaml"), "--dry-run"])


def test_cli_restores_secrets_with_the_passphrase_from_stdin(env, tmp_path, con, keys, monkeypatch):
    (tmp_path / "backup-passphrase").write_text(PHRASE)
    db.Settings(con, make_config(tmp_path)).set("backup.secrets", True)
    assert cli.main(["backup", "--output", str(tmp_path / "b.tar.gz")]) == 0
    (tmp_path / "ssh/id_ed25519").unlink()
    monkeypatch.setattr("sys.stdin", io.StringIO(PHRASE + "\n"))
    assert cli.main(["restore", str(tmp_path / "b.tar.gz"), "--yes", "--passphrase-stdin"]) == 0
    assert (tmp_path / "ssh/id_ed25519").read_text() == "PRIVATE KEY\n"


def test_the_docker_and_tailscale_keys_are_backed_up(tmp_path, con, config):
    (tmp_path / "docker-token").write_text("ptr_0123456789abcdef\n")
    (tmp_path / "tailscale-api-key").write_text("tskey-api-k123-abcdefgh\n")
    s = backup.check(backup.read(backup.create(con, config, PHRASE)), con, config, PHRASE)
    assert {"docker.token", "tailscale.api_key"} <= set(s["secret_files"])
