import re
from datetime import datetime

import pytest
from conftest import PASSWORD, Client, make_config

from ip_manager import audit, auth, backup, tokens, uptime
from ip_manager.sync import openwrt as ow
from ip_manager.sync.openwrt import OpenWrtAdapter
from ip_manager.web import api, create_app

NAS_MAC = "aa:bb:cc:00:00:10"


def text(r):
    return r.get_data(as_text=True)


@pytest.fixture
def admin(con):
    return auth.Users(con).add("admin", PASSWORD, "admin")


@pytest.fixture
def web(app):
    return app.test_client()


def token(con, user, scopes=("read", "write", "sync"), name="script", days=90) -> dict:
    """Bearer headers for a new token of ``user``."""
    _, secret = tokens.Tokens(con).create(user, name, list(scopes), days)
    return {"Authorization": f"Bearer {secret}"}


def host_json(servers, **extra):
    return {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static", **extra}


def test_a_token_is_shown_once_and_only_its_hash_is_kept(client, con, tmp_path):
    r = client.post("/account/tokens", {"name": "home-assistant", "scopes": ["read", "sync"], "days": "90"})
    secret = re.search(r'value="(ipm_[A-Za-z0-9_-]{43})"', text(r)).group(1)
    assert "It is not shown again" in text(r)
    row = dict(con.execute("SELECT * FROM api_tokens").fetchone())
    assert row["hash"] == tokens.digest(secret) and row["scopes"] == "read,sync" and row["prefix"] == secret[:12]
    assert secret not in str(row) and secret.encode() not in (tmp_path / "ip-manager.db").read_bytes()
    page = text(client.get("/account"))
    assert secret not in page and f"{secret[:12]}…" in page and "home-assistant" in page
    expires = datetime.fromisoformat(row["expires_at"]).astimezone().strftime("%d %b %Y")
    assert f'<span class="muted">until</span> {expires}' in page  # with the year: 90 days on may be next year
    entry = audit.entries(con, area="token")[0]
    assert entry["summary"] == "Created API token admin/home-assistant" and entry["actor"] == "admin"
    assert "hash" not in entry["after"] and entry["after"]["scopes"] == ["read", "sync"]


def test_the_token_form_checks_what_it_gets(client, con):
    assert "Choose at least one scope" in text(client.post("/account/tokens", {"name": "x", "days": "30"}))
    assert client.post("/account/tokens", {"name": "x", "scopes": "read", "days": "7"}).status_code == 422
    client.post("/account/tokens", {"name": "x", "scopes": "read", "days": "0"})
    r = client.post("/account/tokens", {"name": "x", "scopes": "read", "days": "0"})
    assert r.status_code == 422 and "already have a token called x" in text(r)
    assert con.execute("SELECT expires_at FROM api_tokens").fetchone()[0] is None  # "Never"


def test_read_only_users_make_read_tokens_only(app, con, admin):
    viewer = auth.Users(con).add("viewer", PASSWORD, "viewer")
    with pytest.raises(tokens.TokenError, match="read tokens only"):
        tokens.Tokens(con).create(viewer, "x", ["read", "write"], 30)
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "viewer", "password": PASSWORD})
    page = text(c.get("/account"))
    assert 'value="write" disabled' in page and 'value="sync" disabled' in page
    r = c.post("/account/tokens", {"name": "dash", "scopes": "read", "days": "30"})
    assert r.status_code == 200 and "ipm_" in text(r)
    theirs = tokens.Tokens(con).of(viewer["id"])[0]
    other = tokens.Tokens(con).create(admin, "admins", ["read"], 30)[0]
    assert c.post(f"/account/tokens/{other['id']}/revoke").status_code == 404  # not theirs
    assert c.post(f"/account/tokens/{theirs['id']}/revoke").status_code == 302
    assert tokens.Tokens(con).of(viewer["id"]) == []


def test_admins_see_and_revoke_every_token_in_settings(client, con, web):
    viewer = auth.Users(con).add("viewer", PASSWORD, "viewer")
    headers = token(con, viewer, ["read"], "grafana")
    page = text(client.get("/settings"))
    assert 'id="api"' in page and "viewer /</span> <b>grafana</b>" in page
    t = tokens.Tokens(con).all()[0]
    r = client.post(f"/account/tokens/{t['id']}/revoke", {"back": "settings"})
    assert r.headers["Location"].endswith("/settings#api")
    assert web.get("/api/v1/hosts", headers=headers).status_code == 401
    assert audit.entries(con, area="token")[0]["summary"] == "Revoked API token viewer/grafana"


def test_deleting_a_user_deletes_their_tokens(con, admin):
    viewer = auth.Users(con).add("viewer", PASSWORD, "viewer")
    token(con, viewer, ["read"])
    auth.Users(con).delete(viewer["id"])
    assert tokens.Tokens(con).all() == []


def test_a_restore_revokes_every_token(con, config, settings, admin, web):
    archive = backup.read(backup.create(con, config))
    headers = token(con, admin)
    assert web.get("/api/v1/hosts", headers=headers).status_code == 200
    backup.restore(archive, con, settings)
    assert web.get("/api/v1/hosts", headers=headers).status_code == 401
    token(con, admin)
    backup.restore(backup.read(backup.create(con, config)), con, settings)  # a backup made with a token in it
    assert tokens.Tokens(con).all() == []


def test_no_token_or_a_wrong_one_gets_401_in_json(web, admin):
    r = web.get("/api/v1/hosts")
    assert r.status_code == 401 and "Bearer" in r.get_json()["error"]
    r = web.get("/api/v1/hosts", headers={"Authorization": "Bearer ipm_nope"})
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'
    assert r.get_json() == {"error": "Unknown, expired or revoked API token."}


def test_each_operation_needs_its_scope(web, con, admin, servers):
    read, write, sync = (token(con, admin, [s], s) for s in ("read", "write", "sync"))
    assert web.get("/api/v1/hosts", headers=read).status_code == 200
    assert web.get("/api/v1/hosts", headers=write).status_code == 403
    r = web.post("/api/v1/hosts", json=host_json(servers), headers=read)
    assert r.status_code == 403 and r.get_json()["error"] == "This token does not have the write scope."
    assert web.post("/api/v1/hosts", json=host_json(servers), headers=write).status_code == 201
    assert web.get("/api/v1/sync/preview", headers=read).status_code == 403
    assert web.get("/api/v1/sync/preview", headers=sync).status_code == 200
    assert web.get("/api/v1/sync/pending", headers=read).status_code == 200
    assert web.post("/api/v1/sync/dry-run", headers=write).status_code == 403
    assert web.get("/api/v1/nothing", headers=read).status_code == 404
    assert web.put("/api/v1/hosts", headers=read).status_code == 405
    assert web.get("/api/subnets/1/next-free", headers=read).status_code == 403  # a page helper, not the API


def test_a_token_follows_its_users_role(web, con, admin, servers):
    headers = token(con, admin)
    auth.Users(con).add("other", PASSWORD, "admin")  # the last admin cannot be made read only
    auth.Users(con).set_role(admin["id"], "viewer")
    r = web.post("/api/v1/hosts", json=host_json(servers), headers=headers)
    assert r.status_code == 403 and r.get_json()["error"] == "admin is read only, so the token can only read."
    assert web.get("/api/v1/hosts", headers=headers).status_code == 200


def test_an_expired_token_stops_working(web, con, admin):
    headers = token(con, admin, days=30)
    with con:
        con.execute("UPDATE api_tokens SET expires_at = '2020-01-01T00:00:00+00:00'")
    assert web.get("/api/v1/hosts", headers=headers).status_code == 401
    assert tokens.Tokens(con).all()[0]["expired"]


def test_use_is_recorded(web, con, admin):
    headers = token(con, admin)
    web.get("/api/v1/hosts", headers=headers)
    assert tokens.Tokens(con).all()[0]["last_used"]


def test_bad_tokens_are_throttled_per_address(web, con, admin):
    good, bad = token(con, admin), {"Authorization": "Bearer ipm_guess"}
    for _ in range(10):
        assert web.get("/api/v1/hosts", headers=bad).status_code == 401
    r = web.get("/api/v1/hosts", headers=bad)
    assert r.status_code == 429 and r.headers["Retry-After"] == "900" and r.is_json
    assert web.get("/api/v1/hosts", headers=good).status_code == 200, "one broken script does not lock out the rest"
    assert web.get("/api/v1/hosts", headers=bad, environ_base={"REMOTE_ADDR": "10.9.9.9"}).status_code == 401
    page = web.post("/login", data={"username": "admin", "password": "wrong"})
    assert "Too many" not in text(page), "bad tokens do not use up the sign-in attempts"


def test_a_token_needs_no_csrf_but_a_session_does(client, web, con, servers):
    admin = auth.Users(con).by_name("admin")  # made by the client fixture
    assert web.post("/api/v1/hosts", json=host_json(servers), headers=token(con, admin)).status_code == 201
    assert client.get("/api/v1/hosts").get_json()["hosts"][0]["hostname"] == "nas"
    r = client.c.post("/api/v1/hosts", json=host_json(servers, hostname="tv", ip="10.0.10.11"))
    assert r.status_code == 400 and "form expired" in r.get_json()["error"]
    headers = {"X-CSRF-Token": client.token}
    r = client.c.post("/api/v1/hosts", json=host_json(servers, hostname="tv", ip="10.0.10.11"), headers=headers)
    assert r.status_code == 201


def test_the_shared_traffic_token_still_reads_traffic_only(tmp_path, router, settings, con, admin):
    secret = "s3cret-token-for-scripts"
    (tmp_path / "api-token").write_text(secret)
    app = create_app(make_config(tmp_path, api_token_file=str(tmp_path / "api-token")), adapter=OpenWrtAdapter(router))
    c = app.test_client()
    old = {"Authorization": f"Bearer {secret}"}
    assert c.get("/api/traffic", headers=old).status_code == 200
    assert c.get("/api/v1/traffic/wan", headers=old).status_code == 200
    r = c.get("/api/v1/hosts", headers=old)
    assert r.status_code == 403 and "Account page" in r.get_json()["error"]
    assert c.get("/api/v1/traffic", headers=token(con, admin, ["read"])).status_code == 200
    assert c.get("/api/v1/traffic", headers=token(con, admin, ["write"], "w")).status_code == 403
    for _ in range(10):
        c.get("/api/traffic", headers={"Authorization": "Bearer s3cret-token-for-script"})
    assert c.get("/api/traffic", headers=old).status_code == 429, "the shared token can be guessed: it stays blocked"
    s = Client(c)
    s.get("/login")
    s.post("/login", {"username": "admin", "password": PASSWORD})
    assert "The shared traffic API token is deprecated" in text(s.get("/settings"))
    assert "The shared traffic API token is deprecated" in text(s.get("/account"))


def test_subnets(web, con, admin):
    h = token(con, admin)
    body = {"name": "Servers", "cidr": "10.0.10.0/24", "vlan": 10, "gateway": "10.0.10.1"}
    r = web.post("/api/v1/subnets", json={**body, "dhcp_start": "10.0.10.200", "dhcp_end": "10.0.10.249"}, headers=h)
    assert r.status_code == 201
    subnet = r.get_json()["subnet"]
    assert r.headers["Location"].endswith(f"/api/v1/subnets/{subnet['id']}") and subnet["vlan"] == 10
    r = web.post("/api/v1/subnets", json={"name": "Lab", "cidr": "10.0.10.0/24"}, headers=h)
    assert r.status_code == 422
    assert r.get_json()["problems"][0]["message"] == "There is already a subnet with this CIDR: Servers."
    r = web.patch(f"/api/v1/subnets/{subnet['id']}", json={"vlan": None, "notes": "rack"}, headers=h)
    assert r.get_json()["subnet"]["vlan"] is None and r.get_json()["subnet"]["cidr"] == "10.0.10.0/24"
    assert web.get(f"/api/v1/subnets/{subnet['id']}/next-free", headers=h).get_json() == {"ip": "10.0.10.2"}
    assert [s["name"] for s in web.get("/api/v1/subnets", headers=h).get_json()["subnets"]] == ["Servers"]
    web.post("/api/v1/hosts", json=host_json(subnet), headers=h)
    r = web.delete(f"/api/v1/subnets/{subnet['id']}", headers=h)
    assert r.status_code == 409 and "Move or delete its 1 host(s) first." in r.get_json()["error"]
    lab = web.post("/api/v1/subnets", json={"name": "Lab", "cidr": "10.0.20.0/24"}, headers=h).get_json()["subnet"]
    assert web.delete(f"/api/v1/subnets/{lab['id']}", headers=h).status_code == 204
    assert web.get(f"/api/v1/subnets/{lab['id']}", headers=h).status_code == 404


def test_subnet_endpoints_with_a_block_inside_a_network(web, con, admin, servers):
    h = token(con, admin)
    r = web.post("/api/v1/subnets", json={"name": "Low", "cidr": "10.0.10.0/26"}, headers=h)
    assert r.status_code == 201
    low = r.get_json()["subnet"]
    # Low's own network address is taken, and so is the gateway of Servers around it
    assert web.get(f"/api/v1/subnets/{low['id']}/next-free", headers=h).get_json() == {"ip": "10.0.10.2"}
    assert web.post("/api/v1/hosts", json=host_json(low, ip="10.0.10.63"), headers=h).status_code == 422  # its edge
    assert web.post("/api/v1/hosts", json=host_json(servers, ip="10.0.10.63"), headers=h).status_code == 201
    r = web.post("/api/v1/hosts", json=host_json(low, hostname="pc", ip="10.0.10.20"), headers=h)
    pc = r.get_json()["host"]
    assert [x["hostname"] for x in web.get(f"/api/v1/hosts?subnet_id={low['id']}", headers=h).get_json()["hosts"]] == [
        "pc"
    ]
    assert web.delete(f"/api/v1/subnets/{low['id']}", headers=h).status_code == 204  # pc moves to Servers
    assert web.get(f"/api/v1/hosts/{pc['id']}", headers=h).get_json()["host"]["subnet"] == "Servers"


def test_hosts_are_checked_like_the_form(web, con, admin, servers):
    h = token(con, admin, name="ansible")
    r = web.post("/api/v1/hosts", json=host_json(servers, tags=["nas", "Storage"], aliases=["media"]), headers=h)
    assert r.status_code == 201
    host = r.get_json()["host"]
    assert host["tags"] == ["nas", "storage"] and host["aliases"] == ["media"] and host["subnet"] == "Servers"
    r = web.post("/api/v1/hosts", json=host_json(servers, hostname="tv"), headers=h)
    assert r.status_code == 422
    assert r.get_json()["problems"] == [
        {
            "field": "ip",
            "message": "10.0.10.10 already belongs to nas.",
            "fix_label": "Use 10.0.10.2",
            "fix_value": "10.0.10.2",
            "warning": False,
        }
    ]
    phone = host_json(servers, hostname="phone", ip="10.0.10.20", type="reservation", mac="16:1F:0C:CF:5F:79")
    r = web.post("/api/v1/hosts", json=phone, headers=h)
    assert r.status_code == 201 and "randomised" in r.get_json()["warnings"][0]["message"]
    assert r.get_json()["host"]["mac"] == "16:1f:0c:cf:5f:79"
    entry = audit.entries(con, area="host")[0]
    assert entry["actor"] == "admin (token ansible)" and entry["summary"] == "Added host phone"


def test_bad_bodies_get_400(web, con, admin, servers):
    h = token(con, admin)
    r = web.post("/api/v1/hosts", json={**host_json(servers), "hostnme": "x"}, headers=h)
    assert r.status_code == 400 and r.get_json()["error"].startswith("Unknown field hostnme.")
    assert web.post("/api/v1/hosts", json=["nas"], headers=h).status_code == 400
    assert web.post("/api/v1/hosts", data="hostname=nas", headers=h).status_code == 400
    assert web.post("/api/v1/hosts", json={**host_json(servers), "notes": {"a": 1}}, headers=h).status_code == 400
    r = web.post("/api/v1/hosts", json={**host_json(servers), "notes": True}, headers=h)
    assert r.status_code == 400 and r.get_json() == {"error": "notes: expected text or a number."}


def test_patch_changes_only_what_is_sent(web, con, admin, servers, inv):
    h = token(con, admin)
    host = web.post("/api/v1/hosts", json=host_json(servers, notes="old"), headers=h).get_json()["host"]
    r = web.patch(f"/api/v1/hosts/{host['id']}", json={"ip": "10.0.10.11", "aliases": ["media", "tv"]}, headers=h)
    assert r.status_code == 200
    saved = inv.host(host["id"])
    assert (saved["ip"], saved["aliases"], saved["notes"]) == ("10.0.10.11", "media,tv", "old")
    r = web.patch(f"/api/v1/hosts/{host['id']}", json={"ip": "10.0.10.220"}, headers=h)
    assert r.status_code == 422 and "DHCP pool" in r.get_json()["problems"][0]["message"]
    assert web.patch("/api/v1/hosts/999", json={}, headers=h).status_code == 404


def test_aliases_one_at_a_time(web, con, admin, servers):
    h = token(con, admin)
    nas = web.post("/api/v1/hosts", json=host_json(servers), headers=h).get_json()["host"]
    web.post("/api/v1/hosts", json=host_json(servers, hostname="tv", ip="10.0.10.11"), headers=h)
    url = f"/api/v1/hosts/{nas['id']}/aliases"
    assert web.post(url, json={"name": "Jellyfin"}, headers=h).get_json()["host"]["aliases"] == ["jellyfin"]
    assert web.post(url, json={"name": "jellyfin"}, headers=h).get_json()["host"]["aliases"] == ["jellyfin"]
    r = web.post(url, json={"name": "tv"}, headers=h)
    assert r.status_code == 422 and r.get_json()["problems"][0]["message"] == "tv is already a host."
    assert web.post(url, json={"name": "a b"}, headers=h).status_code == 400
    assert web.delete(f"{url}/media", headers=h).status_code == 404
    assert web.delete(f"{url}/jellyfin", headers=h).get_json()["host"]["aliases"] == []


def test_list_filters_and_delete(web, con, admin, servers):
    h = token(con, admin)
    web.post("/api/v1/hosts", json=host_json(servers, type="reservation", mac=NAS_MAC, tags=["nas"]), headers=h)
    web.post("/api/v1/hosts", json=host_json(servers, hostname="tv", ip="10.0.10.11"), headers=h)

    def names(query):
        return [x["hostname"] for x in web.get(f"/api/v1/hosts?{query}", headers=h).get_json()["hosts"]]

    assert names("") == ["nas", "tv"]
    assert names("mac=AA:BB:CC:00:00:10") == names("mac=aa-bb-cc-00-00-10") == names("tag=nas") == ["nas"]
    assert names("hostname=nas") == ["nas"]
    assert names(f"ip=10.0.10.11&subnet_id={servers['id']}") == ["tv"]
    tv = web.get("/api/v1/hosts?hostname=tv", headers=h).get_json()["hosts"][0]
    assert web.delete(f"/api/v1/hosts/{tv['id']}", headers=h).status_code == 204
    assert web.delete(f"/api/v1/hosts/{tv['id']}", headers=h).status_code == 404
    assert names("") == ["nas"]


@pytest.fixture
def found(con, servers):
    """Two devices from the router's leases: a phone and a camera."""
    with con:
        for mac, ip, name in (("16:1f:0c:cf:5f:79", "10.0.10.230", "pixel"), (NAS_MAC, "10.0.10.231", "cam")):
            con.execute(
                "INSERT INTO discoveries (source, ref, mac, ip, name, dhcp, first_seen, last_seen)"
                " VALUES ('lease', ?, ?, ?, ?, 1, 'x', 'x')",
                (mac, mac, ip, name),
            )
    return {r["name"]: r["id"] for r in con.execute("SELECT id, name FROM discoveries")}


def test_inbox_list_and_approve_as_suggested(web, con, admin, found):
    h = token(con, admin)
    devices = {d["name"]: d for d in web.get("/api/v1/inbox", headers=h).get_json()["devices"]}
    pixel = devices["pixel"]
    assert pixel["suggestion"]["hostname"] == "pixel" and pixel["suggestion"]["ip"] == "10.0.10.2" and pixel["dhcp"]
    r = web.post(f"/api/v1/inbox/{found['pixel']}/approve", headers=h)
    assert r.status_code == 201
    host = r.get_json()["host"]
    assert (host["hostname"], host["ip"], host["type"]) == ("pixel", "10.0.10.2", "reservation")
    assert host["source"] == "lease"
    r = web.post(f"/api/v1/inbox/{found['cam']}/approve", json={"hostname": "pixel"}, headers=h)
    assert r.status_code == 422 and r.get_json()["problems"][0]["field"] == "hostname"
    assert web.post(f"/api/v1/inbox/{found['pixel']}/approve", headers=h).status_code == 404


def test_inbox_ignore_restore_and_merge(web, con, admin, found, servers):
    h = token(con, admin)
    assert web.post(f"/api/v1/inbox/{found['cam']}/ignore", headers=h).status_code == 204
    ignored = web.get("/api/v1/inbox?status=ignored", headers=h).get_json()["devices"]
    assert [d["name"] for d in ignored] == ["cam"] and ignored[0]["ignored_at"]
    assert web.post(f"/api/v1/inbox/{found['cam']}/ignore", headers=h).status_code == 404
    assert web.post(f"/api/v1/inbox/{found['cam']}/restore", headers=h).status_code == 204
    nas = web.post("/api/v1/hosts", json=host_json(servers), headers=h).get_json()["host"]
    for host_id in (999, "abc"):
        r = web.post(f"/api/v1/inbox/{found['cam']}/merge", json={"host_id": host_id}, headers=h)
        assert r.status_code == 422 and r.get_json()["error"].startswith("Give the host_id of an existing host")
    r = web.post(f"/api/v1/inbox/{found['cam']}/merge", json={"host_id": nas["id"]}, headers=h)
    assert r.status_code == 200 and r.get_json()["host"]["mac"] == NAS_MAC
    assert [d["name"] for d in web.get("/api/v1/inbox", headers=h).get_json()["devices"]] == ["pixel"]


def test_sync_preview_dry_run_and_apply(web, con, admin, servers, router):
    h = token(con, admin, name="cron")
    web.post("/api/v1/hosts", json=host_json(servers, aliases=["media"]), headers=h)
    pending = web.get("/api/v1/sync/pending", headers=h).get_json()["changes"]
    assert sorted((c["op"], c["new"]["kind"]) for c in pending) == [("add", "cname"), ("add", "dns")]
    preview = web.get("/api/v1/sync/preview", headers=h).get_json()
    assert len(preview["changes"]) == 2 and preview["clashing"] == [] and preview["fingerprint"]
    assert any(d["kind"] == "add" for d in preview["diff"])
    r = web.post("/api/v1/sync/dry-run", headers=h)
    assert r.status_code == 200 and r.get_json()["run"]["result"] == "dry_run" and router.reloads == 0
    r = web.post("/api/v1/sync/apply", json={"fingerprint": "stale"}, headers=h)
    run = r.get_json()["run"]
    assert r.status_code == 409 and run["result"] == "failed" and "changed since" in run["error"]
    r = web.post("/api/v1/sync/apply", json={"fingerprint": preview["fingerprint"]}, headers=h)
    run = r.get_json()["run"]
    assert r.status_code == 200 and run["result"] == "applied" and run["actor"] == "admin (token cron)"
    assert router.reloads == 1 and len(run["changes"]) == 2 and run["steps"]
    assert web.get("/api/v1/sync/pending", headers=h).get_json()["changes"] == []
    r = web.post("/api/v1/sync/apply", json={"replace_clashing": "yes"}, headers=h)
    assert r.status_code == 400 and r.get_json() == {"error": "replace_clashing: expected true or false."}
    assert web.post("/api/v1/sync/apply", json={"replace_clashing": True}, headers=h).get_json()["run"]["result"] == (
        "no_changes"
    )


def test_sync_without_a_router(con, admin, settings):
    settings.set("router.host", "")
    h = token(con, admin)
    app = create_app(settings.config, background=False)
    c = app.test_client()
    r = c.get("/api/v1/sync/preview", headers=h)
    assert r.status_code == 409 and r.get_json()["error"] == "No router is connected. Add one in Settings."
    assert c.post("/api/v1/sync/apply", headers=h).status_code == 409


def test_the_openapi_description_matches_the_routes(app, web, con, admin):
    spec = web.get("/api/v1/openapi.json").get_json()  # public: tools fetch it before they have a token
    assert spec["openapi"].startswith("3.1") and spec["servers"] == [{"url": "/api/v1"}]
    routes = set()
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/v1/"):
            continue
        path = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", rule.rule.removeprefix("/api/v1"))
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            routes.add((path, method.lower()))
            op = spec["paths"].get(path, {}).get(method.lower())
            assert op, f"{method} {path} is not described"
            if rule.endpoint != "api_v1.openapi":
                view = app.view_functions[rule.endpoint]
                scope = getattr(view, "scope", "read" if method == "GET" else "write")
                assert op["x-scope"] == scope, f"{method} {path}"
    described = {(p, m) for p, ops in spec["paths"].items() for m in ops if m != "parameters"}
    assert described == routes
    assert set(spec["components"]["schemas"]["HostInput"]["properties"]) == set(api.HOST_FIELDS)


def test_hosts_take_uptime_checks_and_a_patch_keeps_them(web, con, admin, servers):
    h = token(con, admin)
    r = web.post("/api/v1/hosts", json=host_json(servers, check_ping=True, check_ports=[443, 22]), headers=h)
    host = r.get_json()["host"]
    assert r.status_code == 201 and host["check_ping"] is True and host["check_ports"] == [443, 22]
    url = f"/api/v1/hosts/{host['id']}"
    host = web.patch(url, json={"notes": "rack 2"}, headers=h).get_json()["host"]
    assert host["check_ping"] is True and host["check_ports"] == [443, 22]
    assert web.patch(url, json={"check_ping": "yes"}, headers=h).status_code == 400
    r = web.patch(url, json={"check_ports": [70000]}, headers=h)
    assert r.status_code == 422 and r.get_json()["problems"][0]["field"] == "check_ports"
    host = web.patch(url, json={"check_ping": False, "check_ports": []}, headers=h).get_json()["host"]
    assert host["check_ping"] is False and host["check_ports"] == []


def test_api_errors_are_json_and_pages_stay_html(app, web, client, monkeypatch):
    assert web.get("/api/v1/hosts/1").is_json
    assert client.get("/api/v1/hosts/1").get_json() == {"error": "No such host."}
    monkeypatch.setattr(api, "syncer", lambda: 1 / 0)
    app.config["PROPAGATE_EXCEPTIONS"] = False  # answer a crash the way the server does
    r = client.get("/api/v1/sync/pending")
    assert r.status_code == 500 and r.is_json and "internal" in r.get_json()["error"]
    assert "<html" in text(client.get("/hosts/999")).lower()


def _state(con, host_id: int, up: int | None):
    s = uptime.advance(None, uptime.Result(None if up is None else bool(up)), "2026-12-18T09:00:00+00:00", 3)
    with con:
        con.execute(uptime.SAVE_STATE, {**s, "host_id": host_id})


def test_hosts_say_whether_their_uptime_check_answers(web, con, admin, servers, settings):
    h = token(con, admin)
    ids = {}
    for name, ip, check in (("nas", "10.0.10.10", True), ("tv", "10.0.10.11", True), ("pi", "10.0.10.12", True)):
        r = web.post("/api/v1/hosts", json=host_json(servers, hostname=name, ip=ip, check_ping=check), headers=h)
        ids[name] = r.get_json()["host"]["id"]
    web.post("/api/v1/hosts", json=host_json(servers, hostname="lamp", ip="10.0.10.13"), headers=h)
    _state(con, ids["nas"], 1)
    _state(con, ids["tv"], 0)
    _state(con, ids["pi"], None)  # checked, no result yet

    def up():
        return {x["hostname"]: x["up"] for x in web.get("/api/v1/hosts", headers=h).get_json()["hosts"]}

    assert up() == {"nas": True, "tv": False, "pi": None, "lamp": None}
    assert web.get(f"/api/v1/hosts/{ids['tv']}", headers=h).get_json()["host"]["up"] is False
    web.patch(f"/api/v1/hosts/{ids['tv']}", json={"check_ping": False}, headers=h)
    assert up()["tv"] is None  # check turned off: its old state is not shown before the next round deletes it
    settings.set("uptime.interval", 0)
    assert up() == {"nas": None, "tv": None, "pi": None, "lamp": None}  # checks stopped: results go stale


def test_status_sums_up_the_overview(web, con, admin, servers, found, router, settings):
    h = token(con, admin)
    nas = web.post("/api/v1/hosts", json=host_json(servers, check_ping=True), headers=h).get_json()["host"]
    _state(con, nas["id"], 0)
    reader = token(con, admin, scopes=("read",), name="home-assistant")
    status = web.get("/api/v1/status", headers=reader).get_json()
    assert status == {"down": 1, "inbox": 2, "sync": {"router": True, "pending": 1, "last": None}}
    web.post("/api/v1/sync/apply", headers=h)
    web.post(f"/api/v1/inbox/{found['pixel']}/ignore", headers=h)
    _state(con, nas["id"], 1)
    status = web.get("/api/v1/status", headers=reader).get_json()
    last = status["sync"].pop("last")
    assert status == {"down": 0, "inbox": 1, "sync": {"router": True, "pending": 0}}
    assert last["result"] == "applied" and last["kind"] == "apply" and last["error"] == "" and last["started_at"]
    router.fail_on = ow.READ_CMD
    web.patch(f"/api/v1/hosts/{nas['id']}", json={"ip": "10.0.10.20"}, headers=h)
    web.post("/api/v1/sync/apply", headers=h)
    sync = web.get("/api/v1/status", headers=reader).get_json()["sync"]
    assert sync["pending"] == 1 and sync["last"]["result"] == "failed" and sync["last"]["error"]
    settings.set("router.host", "")
    assert web.get("/api/v1/status", headers=reader).get_json()["sync"]["router"] is False
