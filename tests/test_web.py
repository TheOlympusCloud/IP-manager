import re

import pytest
from conftest import PASSWORD, Client

from ip_manager import auth
from ip_manager import validation as val
from ip_manager.web import TrustedProxies


def text(r):
    return r.get_data(as_text=True)


def test_pages_need_login(app):
    c = app.test_client()
    # No users yet: everything goes to the first-run page
    assert c.get("/hosts").headers["Location"].startswith("/setup")


def test_login_logout_and_wrong_password(app, con):
    auth.Users(con).add("admin", PASSWORD)
    c = Client(app.test_client())
    assert c.get("/hosts").headers["Location"].startswith("/login")
    c.get("/login")
    r = c.post("/login", {"username": "admin", "password": "nope nope nope"})
    assert r.status_code == 401 and "Wrong username or password." in text(r)
    r = c.post("/login?next=/hosts", {"username": "admin", "password": PASSWORD})
    assert r.headers["Location"] == "/hosts"
    assert c.get("/hosts").status_code == 200
    c.post("/logout")
    assert c.get("/hosts").status_code == 302


def test_open_redirect_is_ignored(app, con):
    auth.Users(con).add("admin", PASSWORD)
    c = Client(app.test_client())
    c.get("/login")
    for nxt in (
        "//evil.example/x",
        "/\\evil.example/x",
        "https://evil.example/",
        "/%09/evil.example/x",
        "/%0a/evil.example",
        "/%0d/evil.example",
        "/%5Cevil.example",
        "/%00/evil.example",
    ):
        c.get("/login")
        r = c.post(f"/login?next={nxt}", {"username": "admin", "password": PASSWORD})
        assert r.headers["Location"] == "/", nxt
        c.get("/")  # the login rotated the CSRF token
        assert c.post("/logout").status_code == 302


def test_login_is_throttled(app, con):
    auth.Users(con).add("admin", PASSWORD)
    c = Client(app.test_client())
    c.get("/login")
    for _ in range(10):
        c.post("/login", {"username": "admin", "password": "wrong password!"})
    r = c.post("/login", {"username": "admin", "password": PASSWORD})
    assert "Too many failed attempts" in text(r)


def test_session_cookie_flags(tmp_path):
    from ip_manager.config import Config
    from ip_manager.web import create_app

    app = create_app(Config({"data_dir": str(tmp_path)}, set(), ""), background=False)
    assert app.config["SESSION_COOKIE_SECURE"] and app.config["SESSION_COOKIE_HTTPONLY"]
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert (tmp_path / "secret_key").stat().st_mode & 0o777 == 0o600


def test_csrf_is_required(client):
    r = client.c.post("/subnets/new", data={"name": "x", "cidr": "10.9.0.0/24"})
    assert r.status_code == 400
    r = client.c.post("/subnets/new", data={"name": "x", "cidr": "10.9.0.0/24", "_csrf": "forged"})
    assert r.status_code == 400


def test_first_run_needs_the_setup_code(app, tmp_path):
    c = Client(app.test_client())
    r = c.get("/setup")
    assert "Create the admin account" in text(r)
    code = (tmp_path / "setup-code").read_text().strip()
    form = {"username": "admin", "password": PASSWORD, "password2": PASSWORD}
    r = c.post("/setup", {**form, "code": "wrong"})
    assert "setup code is wrong" in text(r)
    r = c.post("/setup", {**form, "code": code})
    assert r.status_code == 302 and not (tmp_path / "setup-code").exists()
    assert c.get("/").status_code == 200
    assert c.get("/setup").headers["Location"] == "/login"


def test_viewer_is_read_only(app, con, servers):
    auth.Users(con).add("admin", PASSWORD)
    auth.Users(con).add("anna", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "anna", "password": PASSWORD})
    assert c.get("/hosts").status_code == 200
    assert "Add host" not in text(c.get(f"/subnets/{servers['id']}"))
    assert c.post("/subnets/new", {"name": "x", "cidr": "10.9.0.0/24"}).status_code == 403
    assert c.post("/sync", {"action": "apply"}).status_code == 403
    # but can change their own password
    r = c.post("/account", {"current": PASSWORD, "password": "another long one", "password2": "another long one"})
    assert r.status_code == 302


def test_password_change_signs_out_other_sessions(app, con):
    users = auth.Users(con)
    users.add("admin", PASSWORD)
    a, b = Client(app.test_client()), Client(app.test_client())
    for c in (a, b):
        c.get("/login")
        c.post("/login", {"username": "admin", "password": PASSWORD})
    a.get("/account")
    a.post(
        "/account",
        {"current": PASSWORD, "password": "a brand new password", "password2": "a brand new password"},
    )
    assert a.get("/").status_code == 200
    assert b.get("/").status_code == 302


def test_a_deleted_users_session_does_not_pass_as_the_next_user_with_its_id(app, con):
    users = auth.Users(con)
    users.add("admin", PASSWORD)
    carol = users.add("carol", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "carol", "password": PASSWORD})
    users.delete(carol["id"])
    assert users.add("dave", PASSWORD, "admin")["id"] == carol["id"], "SQLite gives the newest ID again"
    assert c.get("/").status_code == 302


def test_subnet_and_host_flow(client, router):
    r = client.post(
        "/subnets/new",
        {
            "name": "Servers",
            "cidr": "10.0.10.0/24",
            "vlan": "10",
            "gateway": "10.0.10.1",
            "dhcp_start": "10.0.10.200",
            "dhcp_end": "10.0.10.249",
        },
    )
    assert r.status_code == 302
    sid = int(r.headers["Location"].rsplit("/", 1)[1])
    page = text(client.get(f"/subnets/{sid}"))
    assert page.count('class="ipcell') == 256 and "is-system" in page and "in-pool" in page

    # the add form suggests the next free address
    form = text(client.get(f"/hosts/new?subnet={sid}"))
    assert 'value="10.0.10.2"' in form

    r = client.post(
        "/hosts/new",
        {"hostname": "Media Server", "subnet_id": sid, "ip": "10.0.10.214", "type": "reservation", "mac": ""},
    )
    body = text(r)
    assert r.status_code == 422
    assert "Use lowercase letters" in body and "Inside the DHCP pool" in body and "needs a MAC" in body
    assert 'data-value="media-server"' in body

    r = client.post(
        "/hosts/new",
        {"hostname": "nas", "subnet_id": sid, "ip": "10.0.10.10", "type": "static", "tags": "storage"},
    )
    assert r.status_code == 302
    hosts = text(client.get("/hosts?q=stor"))
    assert "nas.home.arpa" in hosts and "1 change" in hosts
    assert "nas" not in text(client.get("/hosts?type=reservation")).split("<tbody>")[-1]

    hid = int(re.search(r'href="/hosts/(\d+)"', hosts).group(1))  # the hostname opens the host page
    assert (
        client.post(
            f"/hosts/{hid}/edit", {"hostname": "nas", "subnet_id": sid, "ip": "10.0.10.11", "type": "static"}
        ).status_code
        == 302
    )
    csv = text(client.get("/hosts/export.csv"))
    assert "nas,nas.home.arpa,10.0.10.11,,Servers,static,manual" in csv

    # subnet with hosts cannot be deleted
    client.get(f"/subnets/{sid}")
    assert client.post(f"/subnets/{sid}/delete").headers["Location"].endswith(f"/subnets/{sid}")
    client.get("/hosts")
    assert client.post("/hosts/delete", {"ids": [str(hid)]}).status_code == 302
    assert "No hosts yet" in text(client.get("/hosts"))


def test_check_api_and_next_free(client, servers):
    client.get("/hosts/new")
    r = client.c.post(
        "/api/hosts/check",
        data={"hostname": "ok", "subnet_id": servers["id"], "ip": "10.0.10.1", "type": "static"},
        headers={"X-CSRF-Token": client.token},
    )
    assert [p["field"] for p in r.get_json()["problems"]] == ["ip"]
    r = client.get(f"/api/subnets/{servers['id']}/next-free?after=10.0.10.2")
    assert r.get_json()["ip"] == "10.0.10.3"


def test_sync_page_preview_and_apply(client, inv, servers, router):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"})
    page = text(client.get("/sync"))
    assert "Waiting to be applied" in page and "option name &#39;nas.home.arpa&#39;" in page
    fp = re.search(r'name="fingerprint" value="([^"]+)"', page).group(1)
    r = client.post("/sync", {"action": "apply", "fingerprint": fp})
    assert r.status_code == 302 and router.reloads == 1
    page = text(client.get(r.headers["Location"]))
    assert "Applied 1 change" in page and "The router is in sync" in page
    run_id = re.search(r"/sync/runs/(\d+)", page).group(1)
    assert "Backed up the router config" in text(client.get(f"/sync/runs/{run_id}"))


def test_settings_validation_and_locks(app, client, config):
    client.get("/settings")
    r = client.post("/settings/general", {"domain": "Bad Domain!", "instance_name": "x"})
    assert "#general" in r.headers["Location"]
    assert "home.arpa" in text(client.get("/settings"))
    client.post(
        "/settings/router",
        {
            "router.adapter": "openwrt",
            "router.name": "main",
            "router.host": "-oProxyCommand=x",
            "router.port": "22",
            "router.user": "root",
        },
    )
    assert "-oProxyCommand" not in text(client.get("/settings"))
    client.post("/settings/git", {"git_export.remote": "--upload-pack=x", "git_export.branch": "main"})
    assert "--upload-pack" not in text(client.get("/settings"))


def test_locked_setting_cannot_be_changed(tmp_path, router):
    from conftest import make_config

    from ip_manager import db
    from ip_manager.web import create_app

    config = make_config(tmp_path, domain="lab.example")
    app = create_app(config, background=False)
    con = db.connect(config.database)
    auth.Users(con).add("admin", PASSWORD)
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "admin", "password": PASSWORD})
    page = text(c.get("/settings"))
    assert "set in config file" in page and 'value="lab.example" placeholder="home.arpa" readonly' in page
    c.post("/settings/general", {"domain": "other.example", "instance_name": "x"})
    assert db.Settings(con, config).get("domain") == "lab.example"


@pytest.mark.parametrize("peer, expected", [("10.0.0.5", "203.0.113.9"), ("10.0.0.6", "10.0.0.6")])
def test_forwarded_headers_only_from_trusted_proxies(peer, expected):
    seen = {}

    def inner(environ, start_response):
        seen["addr"] = environ["REMOTE_ADDR"]
        start_response("200 OK", [])
        return [b""]

    app = TrustedProxies(inner, ["10.0.0.5/32"])
    app(
        {
            "REMOTE_ADDR": peer,
            "HTTP_X_FORWARDED_FOR": "203.0.113.9",
            "wsgi.url_scheme": "http",
            "HTTP_HOST": "x",
            "SERVER_NAME": "x",
            "SERVER_PORT": "80",
        },
        lambda *a: None,
    )
    assert seen["addr"] == expected


def test_security_headers(client):
    r = client.get("/")
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_every_page_renders_empty_and_populated(client, inv, router):
    pages = ["/", "/subnets", "/subnets/new", "/hosts", "/hosts/new", "/hosts/import", "/sync", "/settings", "/account"]
    for url in pages:
        assert client.get(url).status_code == 200, url
    subnet, _ = inv.save_subnet(
        {"name": "Big", "cidr": "10.8.0.0/22", "dhcp_start": "10.8.1.0", "dhcp_end": "10.8.1.255"}
    )
    host, _ = inv.save_host({"hostname": "nas", "subnet_id": subnet["id"], "ip": "10.8.2.5", "type": "static"})
    client.get("/sync")
    run = client.post("/sync", {"action": "dry_run"}).headers["Location"]
    pages += [
        f"/subnets/{subnet['id']}",
        f"/subnets/{subnet['id']}?block=2&ip=10.8.2.5",
        f"/subnets/{subnet['id']}?ip=10.8.1.7",
        f"/subnets/{subnet['id']}/edit",
        f"/hosts/{host['id']}/edit",
        "/sync/runs/1",
        run,
    ]
    for url in pages:
        r = client.get(url, follow_redirects=True)
        assert r.status_code == 200, url
    assert 'aria-selected="true"' in text(client.get(f"/subnets/{subnet['id']}?ip=10.8.2.5", follow_redirects=True))
    assert "Dry run passed" in text(client.get(run))
    assert client.get("/hosts/999/edit").status_code == 404


def test_nested_subnets_in_lists_maps_and_totals(client, inv, servers):
    low, _ = inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/26"})
    inv.save_host({"hostname": "nas", "subnet_id": low["id"], "ip": "10.0.10.10", "type": "static"})
    # Servers has 253 usable addresses and nas is one of them; Low's own 61 free ones are not counted again
    assert "2 subnets · 252 addresses free" in text(client.get("/subnets"))
    assert "1 of 253 addresses in use" in text(client.get("/"))
    page = text(client.get(f"/subnets/{servers['id']}"))
    assert 'title="10.0.10.10 · nas, static"' in page
    assert f'href="/subnets/{low["id"]}"' in page  # breadcrumb or list of subnets inside
    page = text(client.get(f"/subnets/{servers['id']}?ip=10.0.10.11"))
    assert f"/hosts/new?subnet={servers['id']}&amp;ip=10.0.10.11" in page  # the network, not the block
    assert "A new host here goes to Servers, its network." in text(client.get(f"/subnets/{low['id']}?ip=10.0.10.11"))
    assert "nas" in text(client.get(f"/hosts?subnet={servers['id']}")).split("<tbody>")[-1]


def test_csv_export_neutralises_formulas(client, inv, servers):
    inv.save_host({"hostname": "x", "subnet_id": servers["id"], "ip": "10.0.10.9", "type": "static", "notes": "=1+1"})
    assert ",'=1+1" in text(client.get("/hosts/export.csv"))


def test_concurrent_duplicate_is_a_problem_not_a_crash(inv, servers, monkeypatch):
    form = {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"}
    assert inv.save_host(form)[0]
    # Pretend validation ran before the other save landed.
    values = dict(form, mac=None, tags="", aliases="", notes="", check_ping=False, check_ports="", ipv6="")
    values |= dict.fromkeys(val.DHCP_FIELDS, "")
    monkeypatch.setattr(inv, "check_host", lambda f, i=None: (values, []))
    host, problems = inv.save_host(form)
    assert host is None and "just saved" in problems[0].message


def test_plain_http_with_secure_cookie_explains_itself(tmp_path, con):
    from ip_manager.config import Config
    from ip_manager.web import create_app

    app = create_app(Config({"data_dir": str(tmp_path)}, set(), ""), background=False)
    auth.Users(con).add("admin", PASSWORD)
    r = app.test_client().post("/login", data={"username": "admin", "password": PASSWORD})
    assert r.status_code == 400 and "cookie_secure" in text(r)


def test_extra_blueprints_plug_in_without_editing_core(config, con, monkeypatch):
    from flask import Blueprint

    from ip_manager import web

    auth.Users(con).add("admin", PASSWORD)
    bp = Blueprint("plugin", __name__)
    bp.add_url_rule("/plugin/open", "open", lambda: "open")
    bp.add_url_rule("/plugin/private", "private", lambda: "private")
    monkeypatch.setattr(web, "PUBLIC", web.PUBLIC | {"plugin.open"})
    c = web.create_app(config, background=False, blueprints=[bp]).test_client()
    assert c.get("/plugin/open").get_data(as_text=True) == "open"
    assert c.get("/plugin/private").headers["Location"].startswith("/login")


def test_setup_code_is_private_from_the_start(app, tmp_path):
    assert (tmp_path / "setup-code").stat().st_mode & 0o777 == 0o600


def test_untrusted_forwarded_header_is_logged_once(caplog):
    app = TrustedProxies(lambda environ, start: [b""], [])
    env = {"REMOTE_ADDR": "10.0.0.9", "HTTP_X_FORWARDED_FOR": "203.0.113.9"}
    for _ in range(3):
        app(dict(env), lambda *a: None)
    warnings = [r for r in caplog.records if "trusted_proxies" in r.getMessage()]
    assert len(warnings) == 1 and "10.0.0.9" in warnings[0].getMessage()


def test_throttle_forgets_old_addresses(monkeypatch):
    t = auth.Throttle(limit=2, window=60)
    now = [1000.0]
    monkeypatch.setattr(auth.time, "monotonic", lambda: now[0])
    t.fail("a")
    t.fail("a")
    assert t.blocked("a")
    now[0] += 61
    assert not t.blocked("a") and "a" not in t.fails


def test_locked_ssh_user_does_not_block_saving_the_router(tmp_path, router):
    from conftest import make_config

    from ip_manager import db
    from ip_manager.web import create_app

    config = make_config(tmp_path, **{"router.user": "admin"})
    app = create_app(config, background=False)
    con = db.connect(config.database)
    auth.Users(con).add("admin", PASSWORD)
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "admin", "password": PASSWORD})
    c.get("/settings")
    form = {"router.adapter": "openwrt", "router.name": "main", "router.host": "192.0.2.1", "router.port": "22"}
    c.post("/settings/router", form)
    assert db.Settings(con, config).get("router.host") == "192.0.2.1"


def test_aliases_from_the_form_to_the_sync_page(client, inv, servers, router):
    client.get("/hosts/new")
    r = client.post(
        "/hosts/new",
        {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static", "aliases": "Media, tv"},
    )
    assert r.status_code == 302
    hid = inv.hosts()[0]["id"]
    assert "media.home.arpa, tv.home.arpa" in text(client.get(f"/hosts/{hid}"))
    assert "+2 aliases" in text(client.get("/hosts?q=tv"))
    assert text(client.get("/hosts/export.csv")).splitlines()[1].endswith(',"media,tv",')
    page = text(client.get("/sync"))
    assert "Alias" in page and "option cname &#39;media.home.arpa&#39;" in page
    r = client.post("/hosts/new", {"hostname": "media", "subnet_id": servers["id"], "ip": "10.0.10.11"})
    assert r.status_code == 422 and "media is already an alias of nas" in text(r)
    r = client.c.post(
        "/api/hosts/check",
        data={"hostname": "x", "subnet_id": servers["id"], "ip": "10.0.10.12", "aliases": "tv"},
        headers={"X-CSRF-Token": client.token},
    )
    assert [p["message"] for p in r.get_json()["problems"]] == ["tv is already an alias of nas."]


def test_vendor_and_private_mac_on_hosts(client, inv, servers):
    for name, ip, mac in (("plug", "10.0.10.20", "24:0a:c4:00:00:05"), ("phone", "10.0.10.21", "16:1f:0c:cf:5f:79")):
        inv.save_host({"hostname": name, "subnet_id": servers["id"], "ip": ip, "type": "reservation", "mac": mac})
    inv.save_host(
        {
            "hostname": "vm",
            "subnet_id": servers["id"],
            "ip": "10.0.10.22",
            "type": "reservation",
            "mac": "16:00:00:00:00:01",
        },
        source="proxmox",
    )
    table = text(client.get("/hosts"))
    assert "Espressif Inc." in table and table.count("Private MAC</span>") == 1  # not the Proxmox guest
    found = text(client.get("/hosts?q=espressif"))
    assert ">plug<" in found and ">phone<" not in found
    hosts = {h["hostname"]: h["id"] for h in inv.hosts()}
    assert "Espressif Inc." in text(client.get(f"/hosts/{hosts['plug']}"))
    phone = text(client.get(f"/hosts/{hosts['phone']}"))
    assert "Private MAC address" in phone and "Private Wi-Fi Address › Off" in phone and "Merge it into phone" in phone
    assert "Private MAC address" not in text(client.get(f"/hosts/{hosts['vm']}"))
