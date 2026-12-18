import re

from conftest import PASSWORD, Client

from ip_manager import auth, sources

FORM = {
    "leases.enabled": "1",
    "leases.interval": "5",
    "proxmox.interval": "15",
    "docker.url": "unix:///run/podman/podman.sock",
    "docker.verify_tls": "1",
    "docker.interval": "10",
    "tailscale.enabled": "1",
    "tailscale.tailnet": "example.com",
    "tailscale.interval": "30",
    "wireguard.enabled": "1",
    "wireguard.interval": "60",
    "discovery.enabled": "1",
    "discovery.interval": "15",
}


def text(r):
    return r.get_data(as_text=True)


def test_every_source_is_off_by_default(settings):
    for name in ("docker", "tailscale", "wireguard", "discovery"):
        assert not sources.SOURCES[name].enabled(settings), name


def test_settings_page_lists_the_new_sources(client):
    page = text(client.get("/settings"))
    for title in ("Docker", "Tailscale", "WireGuard peers", "mDNS and SSDP"):
        assert f'<div class="conn-title">{title} ' in page
    assert 'name="docker.url"' in page and 'name="tailscale.tailnet"' in page and "docker-token" in page


def test_settings_save_the_new_sources(client, settings):
    r = client.post("/settings/sources", FORM)
    assert r.status_code == 302
    got = {k: settings.get(k) for k in FORM if k.split(".")[0] in ("docker", "tailscale", "wireguard", "discovery")}
    assert got == {
        "docker.url": "unix:///run/podman/podman.sock",
        "docker.verify_tls": True,
        "docker.interval": 10,
        "tailscale.enabled": True,
        "tailscale.tailnet": "example.com",
        "tailscale.interval": 30,
        "wireguard.enabled": True,
        "wireguard.interval": 60,
        "discovery.enabled": True,
        "discovery.interval": 15,
    }
    client.post("/settings/sources", {**FORM, "docker.url": "", "tailscale.enabled": ""})
    assert (settings.get("docker.url"), settings.get("tailscale.enabled")) == ("", False)


def test_bad_values_are_refused(client, settings):
    for key, bad, message in [
        ("docker.url", "tcp://docker:2375", "starts with unix://, http:// or https://"),
        ("tailscale.tailnet", "a b", "Tailnet: its name"),
        ("wireguard.interval", "-5", "Scan WireGuard peers every: enter a whole number"),
    ]:
        r = client.post("/settings/sources", {**FORM, key: bad}, follow_redirects=True)
        assert message in text(r), key
    assert settings.get("docker.url") == "" and settings.get("wireguard.interval") == 60


def test_the_test_button_reads_a_source_without_touching_the_inbox(client, con, settings, router):
    r = client.post("/settings/sources/test", {"source": "wireguard"}, follow_redirects=True)
    assert "WireGuard peers is not set up" in text(r)
    settings.set("wireguard.enabled", True)
    r = client.post("/settings/sources/test", {"source": "wireguard"}, follow_redirects=True)
    assert "WireGuard peers: The router has no wg command" in text(r)
    router.wg = "wg0\txTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\t10.8.0.2/32\n"
    r = client.post("/settings/sources/test", {"source": "wireguard"}, follow_redirects=True)
    assert "WireGuard peers works: it lists 1 device. The inbox was not changed." in text(r)
    assert con.execute("SELECT COUNT(*) FROM discoveries").fetchone()[0] == 0
    assert client.post("/settings/sources/test", {"source": "nope"}).status_code == 404


def test_a_failing_source_shows_its_error(client, settings, tmp_path):
    settings.set("docker.url", f"unix://{tmp_path}/missing.sock")
    r = client.post("/settings/sources/test", {"source": "docker"}, follow_redirects=True)
    assert re.search(r"Docker: docker: \[Errno 2\]", text(r))
    page = text(client.post("/inbox/scan", {"source": "docker", "back": "settings"}, follow_redirects=True))
    assert "Failed" in page


def test_the_listener_error_shows_in_settings(client, settings):
    settings.set("discovery.enabled", True)
    settings.set_state(
        "discovery.listener", {"ok": False, "error": "cannot open UDP ports", "at": "2026-01-01T00:00:00+00:00"}
    )
    assert "cannot open UDP ports" in text(client.get("/settings"))


def test_viewers_cannot_test(app, con):
    auth.Users(con).add("admin", PASSWORD)
    auth.Users(con).add("anna", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "anna", "password": PASSWORD})
    c.get("/settings")
    assert c.post("/settings/sources/test", {"source": "lease"}).status_code == 403
