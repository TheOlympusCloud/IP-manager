import re
from datetime import UTC, datetime, timedelta

from conftest import PASSWORD, Client
from test_inbox import ON, PHONE, WIKI, never

from ip_manager import auth, devices, sources
from ip_manager.inbox import Inbox
from ip_manager.sources import Device, Kind, Report


def text(r):
    return r.get_data(as_text=True)


def first_id(con):
    return Inbox(con).pending(devices.BUNDLED)[0]["id"]


def test_inbox_shows_pending_devices_with_their_suggestion(client, con, servers):
    Inbox(con).record("lease", Report([PHONE]))
    page = text(client.get("/inbox"))
    assert "Phone_Kitchen" in page and PHONE.mac in page
    assert "from the Servers pool" in page
    assert "Will be saved as" in page and "phone-kitchen" in page and "10.0.10.2" in page
    assert 'aria-label="1 pending"' in page  # the count next to Inbox in the navigation


def test_approve_adds_the_host_and_queues_it_for_the_router(client, con, servers, inv):
    Inbox(con).record("lease", Report([PHONE]))
    s = Inbox(con).pending(devices.BUNDLED)[0]["suggestion"]
    form = {k: s[k] for k in ("hostname", "subnet_id", "ip", "type")}
    r = client.post(f"/inbox/{first_id(con)}/approve", form)
    assert r.status_code == 302
    [h] = inv.hosts()
    assert (h["hostname"], h["ip"], h["mac"], h["source"]) == ("phone-kitchen", "10.0.10.2", PHONE.mac, "lease")
    page = text(client.get("/inbox"))
    assert "Approved phone-kitchen" in page and "1 change" in page
    assert "Nothing waiting" in page


def test_a_bad_edit_shows_the_problem_in_place(client, con, servers, inv):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10"})
    Inbox(con).record("lease", Report([PHONE]))
    did = first_id(con)
    assert "Hostname" in text(client.get(f"/inbox?edit={did}"))
    r = client.post(f"/inbox/{did}/approve", {"hostname": "phone", "subnet_id": servers["id"], "ip": "10.0.10.10"})
    assert r.status_code == 422 and "already belongs to nas" in text(r)
    assert 'value="phone"' in text(r)  # what was typed stays


def test_ignore_and_restore(client, con, servers):
    Inbox(con).record("lease", Report([PHONE]))
    client.post(f"/inbox/{first_id(con)}/ignore")
    assert "Nothing waiting" in text(client.get("/inbox"))
    page = text(client.get("/inbox?view=ignored"))
    assert PHONE.mac in page and "Restore" in page
    did = Inbox(con).ignored()[0]["id"]
    assert client.post(f"/inbox/{did}/restore").status_code == 302
    assert len(Inbox(con).pending(devices.BUNDLED)) == 1


def test_possible_duplicate_merges_into_the_host(client, con, servers, inv):
    nas, _ = inv.save_host(
        {
            "hostname": "nas",
            "subnet_id": servers["id"],
            "ip": "10.0.10.14",
            "type": "reservation",
            "mac": "aa:bb:cc:00:00:14",
        }
    )
    Inbox(con).record("lease", Report([Device("a8:66:d4:59:9e:20", "a8:66:d4:59:9e:20", "10.0.10.231", "nas")]))
    page = text(client.get("/inbox"))
    assert "Possible duplicate" in page and "Merge into nas" in page and "Add as new" in page
    r = client.post(f"/inbox/{first_id(con)}/merge", {"host_id": nas["id"]})
    assert r.status_code == 302
    assert inv.host(nas["id"])["mac"] == "a8:66:d4:59:9e:20"
    assert "Merged into nas" in text(client.get("/inbox"))


def test_merge_picker_lists_the_hosts(client, con, servers, inv):
    inv.save_host({"hostname": "printer", "subnet_id": servers["id"], "ip": "10.0.10.30"})
    Inbox(con).record("proxmox", Report([WIKI]))
    page = text(client.get(f"/inbox?merge={first_id(con)}"))
    assert 'name="host_id"' in page and "printer · 10.0.10.30" in page


def test_scan_now_reads_the_router(client, con, router, servers):
    router.lease_file = f"1766012345 {PHONE.mac} 10.0.10.231 * *\n"
    r = client.post("/inbox/scan")
    assert r.status_code == 302
    page = text(client.get("/inbox"))
    assert "Found 1 new device" in page and PHONE.mac in page


def test_failed_scan_is_shown_with_its_error(client, router):
    router.lease_answer = "garbage"
    client.post("/inbox/scan")
    page = text(client.get("/inbox"))
    assert "Couldn't read Router leases" in page and "Unexpected answer from the router" in page


def test_inbox_without_any_source(client, settings):
    settings.set("router.host", "")
    page = text(client.get("/inbox"))
    assert "No import source is set up" in page and "Scan now" not in page


def test_viewer_cannot_act_on_the_inbox(app, con, servers):
    auth.Users(con).add("admin", PASSWORD)
    auth.Users(con).add("anna", PASSWORD, "viewer")
    Inbox(con).record("lease", Report([PHONE]))
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "anna", "password": PASSWORD})
    page = text(c.get("/inbox"))
    assert PHONE.mac in page and "Approve" not in page and "Scan now" not in page
    assert c.post(f"/inbox/{first_id(con)}/ignore").status_code == 403
    assert c.post("/inbox/scan").status_code == 403


def test_hosts_show_last_seen_and_filter_online(client, con, servers, inv):
    old = (datetime.now(UTC) - timedelta(hours=3)).isoformat(timespec="seconds")
    for name, ip in (("nas", "10.0.10.10"), ("tv", "10.0.10.11"), ("vm", "10.0.10.12")):
        inv.save_host({"hostname": name, "subnet_id": servers["id"], "ip": ip})
    Inbox(con).record("lease", Report([], seen=[("aa:bb:cc:00:00:99", "10.0.10.10")]))
    con.execute("UPDATE hosts SET last_seen = ?, missing_since = ? WHERE hostname = 'tv'", (old, old))
    con.commit()
    page = text(client.get("/hosts"))
    assert "Last seen" in page and "Online" in page and "3 hours ago" in page and "Missing" in page
    page = text(client.get("/hosts?online=1"))
    assert ">nas<" in page and ">tv<" not in page and ">vm<" not in page


def test_overview_counts_pending_devices_and_online_hosts(client, con, servers, inv):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10"})
    Inbox(con).record("lease", Report([PHONE], seen=[("aa:bb:cc:00:00:99", "10.0.10.10")]))
    Inbox(con).record("proxmox", Report([WIKI]))
    page = text(client.get("/"))
    assert "Pending devices" in page and "1 from Proxmox, 1 from Router leases" in page
    assert "1 online now" in page


def test_settings_import_sources(client, settings):
    page = text(client.get("/settings"))
    assert 'id="import"' in page and "Router leases" in page
    r = client.post("/settings/sources", {"proxmox.url": "http://pve.example.org:8006", "proxmox.token_id": "a@pve!b"})
    assert "must start with https://" in text(client.get("/settings"))
    assert settings.get("proxmox.url") == ""
    form = {
        "proxmox.url": "https://pve.example.org:8006",
        "proxmox.token_id": "ipm@pve!scan",
        "proxmox.verify_tls": "1",
        "proxmox.interval": "30",
        "leases.interval": "5",
    }
    r = client.post("/settings/sources", form)
    assert r.status_code == 302
    assert (settings.get("proxmox.url"), settings.get("proxmox.interval")) == ("https://pve.example.org:8006", 30)
    assert settings.get("leases.enabled") is False  # its switch was off
    client.post("/settings/sources", {**form, "leases.interval": "-1"})
    assert settings.get("leases.interval") == 5
    client.post("/settings/general", {"domain": "home.arpa", "instance_name": "Home", "offline_after": "20"})
    assert settings.get("offline_after") == 20
    client.post("/settings/general", {"domain": "home.arpa", "instance_name": "Home", "offline_after": "0"})
    assert settings.get("offline_after") == 20


def test_settings_scan_now_returns_to_settings(client, router):
    r = client.post("/inbox/scan", {"source": "lease", "back": "settings"})
    assert r.headers["Location"].endswith("/settings#import")
    assert re.search(r"Router leases.*OK", text(client.get("/settings")), re.S)


def test_inbox_pages_render(client, con, servers):
    Inbox(con).record("lease", Report([PHONE]))
    Inbox(con).record("proxmox", Report([WIKI, Device("qemu/7", name="no-details", label="VM 7 on pve3")]))
    for d in Inbox(con).pending(devices.BUNDLED):
        for url in (f"/inbox?edit={d['id']}", f"/inbox?merge={d['id']}"):
            assert client.get(url).status_code == 200, url
    assert client.get("/inbox?view=ignored").status_code == 200
    assert client.post("/inbox/999/approve", {}).status_code == 302


def test_error_of_a_source_that_was_turned_off_is_not_shown(client, router, settings):
    router.lease_answer = "garbage"
    client.post("/inbox/scan")
    settings.set("leases.enabled", False)
    assert "Couldn't read" not in text(client.get("/inbox"))


def test_pages_do_not_build_sources_to_know_they_are_set_up(client, monkeypatch):
    monkeypatch.setattr(sources, "SOURCES", {"proxmox": Kind("Proxmox", ON, never, "proxmox.interval")})
    assert "Scan now" in text(client.get("/inbox"))
    assert "Not scanned yet" in text(client.get("/settings"))


def test_clearing_the_proxmox_address_turns_it_off(client, settings):
    settings.set("proxmox.url", "https://pve.example.org:8006")
    settings.set("proxmox.token_id", "ipm@pve!scan")
    form = {"proxmox.url": "", "proxmox.token_id": "ipm@pve!scan", "proxmox.interval": "15", "leases.interval": "5"}
    client.post("/settings/sources", form)
    assert settings.get("proxmox.url") == ""
    assert "must start with https://" not in text(client.get("/settings"))


def test_inbox_shows_vendor_type_guess_and_private_mac(client, con, servers, inv):
    esp = Device("24:0a:c4:00:00:05", "24:0a:c4:00:00:05", "10.0.10.30", "", dhcp=True)
    Inbox(con).record("lease", Report([PHONE, esp]))
    page = text(client.get("/inbox"))
    assert "Espressif Inc." in page and "IoT device" in page and "Phone</span>" in page
    assert page.count("Private MAC</span>") == 1 and "Private Wi-Fi Address › Off" in page
    assert '<input type="hidden" name="tags" value="iot">' in page  # one-click Approve keeps the guess
    esp_id = next(d["id"] for d in Inbox(con).pending(devices.BUNDLED) if d["mac"] == esp.mac)
    s = next(d["suggestion"] for d in Inbox(con).pending(devices.BUNDLED) if d["mac"] == esp.mac)
    form = {k: s[k] for k in ("hostname", "subnet_id", "ip", "type", "tags")}
    assert client.post(f"/inbox/{esp_id}/approve", form).status_code == 302
    assert inv.hosts()[0]["tags"] == "iot"
    form = text(client.get(f"/inbox?edit={first_id(con)}"))
    assert 'name="tags" value="phone"' in form and "the suggested tag is a guess" in form
