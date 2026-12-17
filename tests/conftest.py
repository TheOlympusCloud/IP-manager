import re

import pytest
from fake_router import FakeRouter

from ip_manager import auth, db
from ip_manager.config import Config
from ip_manager.inventory import Inventory
from ip_manager.sync.openwrt import OpenWrtAdapter
from ip_manager.web import create_app

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def isolated_git(monkeypatch, tmp_path):
    """Git in tests must not pick up the developer's global config or hooks."""
    for var in ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_PARAMETERS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def make_config(tmp_path, **values):
    values = {"data_dir": str(tmp_path), "cookie_secure": False, **values}
    return Config(values, {k for k in values if k not in ("data_dir", "cookie_secure")}, "")


@pytest.fixture
def config(tmp_path):
    return make_config(tmp_path)


@pytest.fixture
def con(config):
    c = db.connect(config.database)
    yield c
    c.close()


@pytest.fixture
def settings(con, config):
    s = db.Settings(con, config)
    s.set("domain", "home.arpa")
    s.set("router.host", "192.0.2.1")
    return s


@pytest.fixture
def inv(con):
    return Inventory(con)


@pytest.fixture
def servers(inv):
    subnet, problems = inv.save_subnet(
        {
            "name": "Servers",
            "cidr": "10.0.10.0/24",
            "vlan": "10",
            "gateway": "10.0.10.1",
            "dhcp_start": "10.0.10.200",
            "dhcp_end": "10.0.10.249",
        }
    )
    assert subnet, problems
    return subnet


@pytest.fixture
def router():
    return FakeRouter()


@pytest.fixture
def app(config, router, settings):
    app = create_app(config, adapter=OpenWrtAdapter(router), background=False)
    app.config["TESTING"] = True
    return app


def csrf_of(resp) -> str:
    m = re.search(r'name="csrf-token" content="([^"]+)"', resp.get_data(as_text=True)) or re.search(
        r'name="_csrf" value="([^"]+)"', resp.get_data(as_text=True)
    )
    assert m, "no CSRF token on the page"
    return m.group(1)


class Client:
    """Test client that carries the CSRF token like a browser form would."""

    def __init__(self, flask_client):
        self.c = flask_client
        self.token = None

    def get(self, url, **kw):
        r = self.c.get(url, **kw)
        if r.status_code == 200 and b"csrf-token" in r.data:
            self.token = csrf_of(r)
        return r

    def post(self, url, data=None, **kw):
        if self.token is None:
            self.get("/login")
        data = dict(data or {})
        data.setdefault("_csrf", self.token)
        return self.c.post(url, data=data, **kw)


@pytest.fixture
def client(app, con):
    auth.Users(con).add("admin", PASSWORD, "admin")
    c = Client(app.test_client())
    c.get("/login")
    r = c.post("/login", {"username": "admin", "password": PASSWORD})
    assert r.status_code == 302, r.data
    c.get("/")
    return c
