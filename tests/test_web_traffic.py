import re
import time

import pytest
from conftest import PASSWORD, Client, make_config

from ip_manager import auth
from ip_manager import telemetry as tm
from ip_manager.sync.openwrt import OpenWrtAdapter
from ip_manager.web import create_app

NAS, PHONE = "aa:bb:cc:00:00:10", "16:1f:0c:cf:5f:79"
TOKEN = "s3cret-token-for-scripts"


def text(r):
    return r.get_data(as_text=True)


@pytest.fixture
def lab(con, inv, servers, settings):
    """Telemetry on; half an hour ago nas moved 3 GB, an unknown phone 1 GB, the internet link 5 GB."""
    settings.set("telemetry.enabled", True)
    nas, _ = inv.save_host(
        {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "reservation", "mac": NAS}
    )
    inv.save_host({"hostname": "pve", "subnet_id": servers["id"], "ip": "10.0.10.5", "type": "static"})
    with con:
        con.execute(
            "INSERT INTO discoveries (source, ref, mac, ip, first_seen, last_seen)"
            " VALUES ('lease', ?, ?, '10.0.10.230', 'x', 'x')",
            (PHONE, PHONE),
        )
        t = time.time() - 1800
        tm.store(con, {NAS: ("10.0.10.10", 2_000_000_000, 1_000_000_000)}, t, t + 60)
        tm.store(
            con,
            {PHONE: ("10.0.10.230", 900_000_000, 100_000_000), tm.WAN: ("", 4_000_000_000, 1_000_000_000)},
            t,
            t + 60,
        )
    return nas


def test_traffic_is_hidden_while_telemetry_is_off(client, con, servers, inv):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"})
    assert "24 h traffic" not in text(client.get("/hosts"))
    assert "Top hosts" not in text(client.get("/"))
    page = text(client.get(f"/hosts/{inv.hosts()[0]['id']}"))
    assert "Traffic per host is off" in page and "/settings#telemetry" in page


def test_hosts_table_shows_24h_traffic_and_sorts_by_it(client, lab):
    page = text(client.get("/hosts"))
    assert "24 h traffic" in page and "3.0 GB" in page
    assert "only traffic to and from the internet is counted" in page
    order = text(client.get("/hosts?sort=traffic"))
    assert order.index(">nas<") < order.index(">pve<")
    assert f'href="/hosts/{lab["id"]}"' in page  # the hostname opens the host page


def test_host_page_shows_totals_and_a_chart_for_each_range(client, lab):
    page = text(client.get(f"/hosts/{lab['id']}"))
    assert "nas.home.arpa" in page and "2.0 <small>GB</small>" in page and "1.0 <small>GB</small>" in page
    assert 'class="line-down" d="M0.00 ' in page and "15-minute averages" in page
    assert "Show as a table" in page and "data-points=" in page
    week = text(client.get(f"/hosts/{lab['id']}?range=7d"))
    assert 'aria-pressed="true">7 d<' in week and "hourly averages" in week
    year = text(client.get(f"/hosts/{lab['id']}?range=1y"))
    assert 'aria-pressed="true">1 y<' in year and "daily averages" in year
    assert re.search(r"data-points='\[\[\"\d\d \w{3}\", ", year)  # a daily point names its (UTC) day, no hour
    assert 'aria-pressed="true">24 h<' in text(client.get(f"/hosts/{lab['id']}?range=nonsense"))
    assert client.get("/hosts/9999").status_code == 404


def test_host_page_without_data(client, lab, inv):
    pve = next(h for h in inv.hosts() if h["hostname"] == "pve")
    assert "No traffic recorded" in text(client.get(f"/hosts/{pve['id']}"))


def test_overview_shows_internet_top_hosts_and_subnets(client, lab):
    page = text(client.get("/"))
    assert "Internet (WAN)" in page and "4.0 <small>GB</small>" in page
    assert page.index(">nas<") < page.index(PHONE)  # busiest first
    assert "/inbox#d" in page  # the unknown phone links to its row in the inbox
    assert "By subnet" in page and "Servers" in page


def test_settings_telemetry_saves_checks_and_deletes(client, settings, router, con, lab):
    page = text(client.get("/settings"))
    assert 'id="telemetry"' in page and "Collect traffic per host" in page
    form = {
        "telemetry.enabled": "1",
        "telemetry.interval": "300",
        "telemetry.wan_interface": "pppoe-wan",
        "telemetry.minute_days": "3",
        "telemetry.hourly_days": "60",
        "telemetry.daily_days": "400",
    }
    assert client.post("/settings/telemetry", form).status_code == 302
    assert (settings.get("telemetry.interval"), settings.get("telemetry.wan_interface")) == (300, "pppoe-wan")
    assert settings.get("telemetry.daily_days") == 400
    client.post("/settings/telemetry", {**form, "telemetry.wan_interface": "wan; reboot"})
    assert settings.get("telemetry.wan_interface") == "pppoe-wan"
    client.post("/settings/telemetry", {**form, "telemetry.interval": "5"})
    assert settings.get("telemetry.interval") == 300
    client.post("/settings/telemetry", {**form, "telemetry.minute_days": "0"})
    assert settings.get("telemetry.minute_days") == 3

    client.post("/settings/telemetry/check")  # the fake router has no nlbwmon
    page = text(client.get("/settings"))
    assert "cannot report traffic per host" in page and "luci-app-nlbwmon" in page
    router.nlbw, router.wan_bytes = '{"columns":["mac","ip","rx_bytes","tx_bytes"],"data":[]}', (1, 1)
    client.post("/settings/telemetry/check")
    assert "Collecting" in text(client.get("/settings"))

    client.post("/settings/telemetry/delete")
    assert con.execute("SELECT COUNT(*) FROM traffic").fetchone()[0] == 0


def test_viewer_sees_traffic_but_cannot_change_telemetry(app, con, lab):
    auth.Users(con).add("anna", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "anna", "password": PASSWORD})
    assert "3.0 GB" in text(c.get("/hosts"))
    assert "Delete collected data" not in text(c.get("/settings"))
    assert c.post("/settings/telemetry/delete").status_code == 403
    assert c.post("/settings/telemetry/check").status_code == 403


def test_api_gives_totals_and_series(client, lab):
    data = client.get("/api/traffic?range=24h").get_json()
    assert data["range"] == "24h" and data["wan"] == {"rx": 4_000_000_000, "tx": 1_000_000_000}
    assert [(h["hostname"], h["rx"], h["tx"]) for h in data["hosts"]] == [("nas", 2_000_000_000, 1_000_000_000)]
    assert data["unknown"] == [
        {"device": PHONE, "ip": "10.0.10.230", "rx": 900_000_000, "tx": 100_000_000, "in_inbox": True}
    ]
    assert data["subnets"][0]["name"] == "Servers"
    series = client.get(f"/api/traffic/hosts/{lab['id']}?range=1h").get_json()
    assert series["step"] == 60 and len(series["points"]) == 60
    assert sum(p["rx"] for p in series["points"]) == 2_000_000_000
    assert {"t", "rx", "tx", "rx_bps", "tx_bps"} <= set(series["points"][0])
    assert sum(p["tx"] for p in client.get("/api/traffic/wan").get_json()["points"]) == 1_000_000_000
    assert client.get("/api/traffic?range=1y").get_json()["hosts"][0]["rx"] == 2_000_000_000
    assert client.get("/api/traffic/hosts/9999").status_code == 404


def token_app(tmp_path, router, settings):
    (tmp_path / "api-token").write_text(TOKEN + "\n")
    config = make_config(tmp_path, api_token_file=str(tmp_path / "api-token"))
    return create_app(config, adapter=OpenWrtAdapter(router), background=False).test_client()


def test_api_token_opens_only_the_traffic_api(tmp_path, router, settings, con, lab):
    auth.Users(con).add("admin", PASSWORD)
    c = token_app(tmp_path, router, settings)
    auth_ok = {"Authorization": f"Bearer {TOKEN}"}
    assert c.get("/api/traffic").status_code == 401
    assert c.get("/api/traffic", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert c.get("/api/traffic", headers=auth_ok).get_json()["hosts"][0]["hostname"] == "nas"
    assert c.get("/api/traffic/wan", headers=auth_ok).status_code == 200
    assert c.get("/api/subnets/1/next-free", headers=auth_ok).status_code == 403  # valid, but for traffic only
    assert c.get("/hosts", headers=auth_ok).status_code == 302  # to the sign-in page


def test_a_short_api_token_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("IPM_API_TOKEN", "short")
    with pytest.raises(ValueError, match="at least 16"):
        make_config(tmp_path).api_token()
    monkeypatch.setenv("IPM_API_TOKEN", TOKEN)
    assert make_config(tmp_path).api_token() == TOKEN
