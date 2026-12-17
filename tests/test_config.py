import pytest

from ip_manager import db
from ip_manager.config import Config, env_name


def test_defaults_file_and_env(tmp_path):
    f = tmp_path / "config.yaml"
    f.write_text("data_dir: /srv/ipm\nrouter:\n  host: 192.168.1.1\n  port: 2222\ntrusted_proxies: [127.0.0.1]\n")
    c = Config.load(str(f), env={"IPM_ROUTER_PORT": "22", "IPM_COOKIE_SECURE": "false"})
    assert c.get("router.host") == "192.168.1.1"
    assert c.get("router.port") == 22  # env wins over file
    assert c.get("cookie_secure") is False
    assert c.get("trusted_proxies") == ["127.0.0.1"]
    assert c.get("listen") == "127.0.0.1:8080"
    assert str(c.database) == "/srv/ipm/ip-manager.db"
    assert c.locked >= {"router.host", "router.port"} and "domain" not in c.locked
    assert env_name("git_export.enabled") == "IPM_GIT_EXPORT_ENABLED"


def test_unknown_keys_and_missing_file_are_errors(tmp_path):
    f = tmp_path / "config.yaml"
    f.write_text("domian: typo.example\n")
    with pytest.raises(ValueError, match="unknown keys: domian"):
        Config.load(str(f), env={})
    with pytest.raises(FileNotFoundError):
        Config.load(str(tmp_path / "nope.yaml"), env={})


def test_secret_key_from_env_or_generated_file(tmp_path):
    c = Config({"data_dir": str(tmp_path)}, set(), "")
    assert c.secret_key(env={"IPM_SECRET_KEY": "s3cret"}) == "s3cret"
    key = c.secret_key(env={})
    assert len(key) > 40 and c.secret_key(env={}) == key
    assert (tmp_path / "secret_key").stat().st_mode & 0o777 == 0o600


def test_settings_db_vs_locked(tmp_path):
    c = Config({"data_dir": str(tmp_path), "domain": "locked.example"}, {"domain"}, "x")
    s = db.Settings(db.connect(c.database), c)
    assert s.get("domain") == "locked.example"
    with pytest.raises(PermissionError):
        s.set("domain", "other")
    s.set("instance_name", "Lab")
    assert s.get("instance_name") == "Lab"
    with pytest.raises(PermissionError):
        s.set("data_dir", "/tmp")  # not editable from the UI at all
