import io
import re
from datetime import UTC, datetime, timedelta

from conftest import PASSWORD, Client
from fake_router import FakeRouter
from test_inbox import PHONE

from ip_manager import audit, auth, cli, notify, telemetry
from ip_manager.inbox import Inbox
from ip_manager.sources import Report
from ip_manager.sync import Syncer
from ip_manager.sync.openwrt import OpenWrtAdapter

HOST = {"hostname": "nas", "subnet_id": "", "ip": "10.0.10.20", "type": "static", "mac": "aa:bb:cc:00:00:01"}


def log(con, **kw):
    return audit.entries(con, **kw)


def test_host_add_change_delete_keep_before_and_after(con, inv, servers):
    host, _ = inv.save_host({**HOST, "subnet_id": servers["id"]})
    inv.save_host({**host, "ip": "10.0.10.21", "notes": "rack"}, host["id"])
    inv.delete_hosts([host["id"]])
    deleted, changed, added = log(con, area="host")
    assert added["summary"] == "Added host nas" and added["before"] is None and added["after"]["ip"] == "10.0.10.20"
    assert changed["summary"] == "Changed host nas: ip, notes"
    assert changed["changes"] == [("ip", "10.0.10.20", "10.0.10.21"), ("notes", "", "rack")]
    assert deleted["action"] == "delete" and deleted["before"]["ip"] == "10.0.10.21" and deleted["after"] is None
    assert {added["actor"], changed["actor"], deleted["actor"]} == {"system"}
    assert not {"id", "created_at", "updated_at", "subnet_id"} & set(added["after"])  # bookkeeping is left out
    assert "notes" not in [k for k, _, _ in added["changes"]], "an empty field is not shown as a change"


def test_a_save_that_changes_nothing_is_not_logged(con, inv, servers):
    host, _ = inv.save_host({**HOST, "subnet_id": servers["id"]})
    inv.save_host(host, host["id"])
    inv.save_subnet(servers, servers["id"])
    assert [e["summary"] for e in log(con)] == ["Added host nas", "Added subnet Servers"]


def test_subnet_delete_is_logged(con, inv, servers):
    assert inv.delete_subnet(servers["id"]) is None
    assert log(con, area="subnet")[0]["summary"] == "Deleted subnet Servers"


def test_a_setting_is_logged_when_its_value_changes(con, settings):
    settings.set("offline_after", 20)
    settings.set("offline_after", 20)
    (e,) = log(con, q="offline_after")
    assert e["changes"] == [("offline_after", 15, 20)] and e["area"] == "settings"


def test_users_are_logged_without_their_password_hash(con):
    users = auth.Users(con)
    bob = users.add("bob", PASSWORD, "viewer")
    users.add("admin", PASSWORD)
    users.set_role(bob["id"], "admin")
    users.set_password(bob["id"], "another long password")
    users.delete(bob["id"])
    assert [e["summary"] for e in log(con, area="user", q="bob")] == [
        "Deleted user bob",
        "Changed the password of bob",
        "Changed user bob: role",
        "Added user bob",
    ]
    stored = " ".join(str(r[0]) + str(r[1]) for r in con.execute("SELECT before, after FROM audit"))
    assert "scrypt" not in stored and "password_hash" not in stored and "session_version" not in stored


def test_inbox_decisions_are_logged(con, inv, servers):
    ib = Inbox(con)
    ib.record("lease", Report([PHONE]))
    d = ib.grouped("pending")[0]
    ib.ignore(d["id"])
    ib.restore(d["id"])
    ib.approve(d["id"], {"hostname": "phone", "subnet_id": servers["id"], "ip": "10.0.10.31", "type": "reservation"})
    approved, restored, ignored = log(con, area="inbox")
    assert ignored["summary"] == "Ignored Phone_Kitchen in the inbox"
    assert restored["summary"] == "Put Phone_Kitchen back in the inbox"
    assert approved["summary"] == "Approved Phone_Kitchen from the inbox as host phone"
    assert approved["before"] == {
        "source": "lease",
        "mac": PHONE.mac,
        "ip": PHONE.ip,
        "ipv6": "",
        "name": "Phone_Kitchen",
    }
    assert log(con, area="host")[0]["summary"] == "Added host phone"
    ib.ignore(d["id"])  # gone from the inbox: nothing to log
    assert len(log(con, area="inbox")) == 3


def test_merge_is_logged(con, inv, servers):
    host, _ = inv.save_host({**HOST, "subnet_id": servers["id"]})
    ib = Inbox(con)
    ib.record("lease", Report([PHONE]))
    ib.merge(ib.grouped("pending")[0]["id"], host["id"])
    assert log(con, area="inbox")[0]["summary"] == "Merged Phone_Kitchen from the inbox into host nas"
    assert log(con, area="host")[0]["changes"] == [("mac", HOST["mac"], PHONE.mac)]


def test_applies_are_logged_with_their_run_but_dry_runs_are_not(con, inv, settings, servers):
    inv.save_host({**HOST, "subnet_id": servers["id"]})
    sy = Syncer(con, settings, OpenWrtAdapter(FakeRouter()))
    sy.run("admin", dry_run=True)
    run_id = sy.run("admin", dry_run=False)
    (e,) = log(con, area="sync")
    assert e["summary"] == "Applied 1 change to router" and e["actor"] == "admin"
    assert e["after"] == {"run": run_id, "result": "applied", "changes": 1, "error": ""}


def test_channels_and_deleting_traffic_are_logged(con, settings):
    form = {"kind": "ntfy", "name": "phone", "server": "https://ntfy.sh", "topic": "home", "enabled": "1"}
    c, _ = notify.save_channel(con, form, ["new_device"])
    notify.save_channel(con, {**form, "topic": "house"}, ["new_device"], c["id"])
    notify.delete_channel(con, c["id"])
    telemetry.delete_all(con, settings)
    deleted, changed, added, traffic = log(con, q="phone") + log(con, q="traffic")
    assert added["summary"] == "Added notification channel phone" and added["after"]["topic"] == "home"
    assert changed["changes"] == [("topic", "home", "house")]
    assert deleted["summary"] == "Deleted notification channel phone"
    assert traffic["summary"] == "Deleted the collected traffic"


def test_web_changes_carry_the_signed_in_user(client, con, servers):
    client.post("/hosts/new", {**HOST, "subnet_id": servers["id"]})
    assert log(con, area="host")[0]["actor"] == "admin"
    assert audit.ACTOR.get() == "system", "the request's user must not stay on the thread"


def test_first_admin_is_logged_as_setup(app, con, tmp_path):
    c = Client(app.test_client())
    code = (tmp_path / "setup-code").read_text().strip()
    c.get("/setup")
    c.post("/setup", {"code": code, "username": "pablo", "password": PASSWORD, "password2": PASSWORD})
    assert log(con, area="user")[0]["actor"] == "setup"


def test_cli_changes_carry_cli(monkeypatch, tmp_path, con):
    monkeypatch.setenv("IPM_CONFIG", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("IPM_DATA_DIR", str(tmp_path))
    (tmp_path / "none.yaml").write_text("{}\n")
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    assert cli.main(["user", "add", "bob", "--password-stdin"]) == 0
    assert log(con, area="user")[0]["actor"] == "cli"
    assert audit.ACTOR.get() == "system"


def test_prune_keeps_the_retention(con):
    audit.record(con, "host", "add", "old", "Added host old")
    audit.prune(con, 30, datetime.now(UTC) + timedelta(days=31))
    assert log(con) == []
    audit.record(con, "host", "add", "new", "Added host new")
    audit.prune(con, 30)
    assert len(log(con)) == 1


def test_filters_and_paging(con):
    for i in range(5):
        audit.record(con, "host", "add", f"h{i}", f"Added host h{i}", actor="bob" if i % 2 else "admin")
    assert [e["target"] for e in log(con, actor="bob")] == ["h3", "h1"]
    assert [e["target"] for e in log(con, q="H4")] == ["h4"]
    assert log(con, area="user") == []
    first = log(con, limit=2)
    assert [e["target"] for e in log(con, before_id=first[-1]["id"], limit=2)] == ["h2", "h1"]
    today = datetime.now().date()
    assert len(log(con, since=today.isoformat(), until=today.isoformat())) == 5
    assert log(con, until=(today - timedelta(days=1)).isoformat()) == []


def test_page_shows_filters_changes_and_paging(client, con, servers, monkeypatch):
    client.post("/subnets/" + str(servers["id"]) + "/edit", {**servers, "notes": "rack 1"})
    page = client.get("/settings/audit").get_data(as_text=True)
    assert "Changed subnet Servers: notes" in page and "<ins>rack 1</ins>" in page
    assert "Added subnet Servers" in page
    assert "rack 1" not in client.get("/settings/audit?area=host").get_data(as_text=True)
    assert client.get("/settings/audit?since=yesterday").status_code == 400
    monkeypatch.setattr("ip_manager.web.audit.PAGE", 1)
    page = client.get("/settings/audit").get_data(as_text=True)
    older = re.search(r'href="([^"]*before=\d+)"', page)
    assert older and "Added subnet Servers" in client.get(older.group(1).replace("&amp;", "&")).get_data(as_text=True)


def test_viewer_can_read_the_log(app, con):
    auth.Users(con).add("admin", PASSWORD)
    auth.Users(con).add("anna", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "anna", "password": PASSWORD})
    assert "Added user anna" in c.get("/settings/audit").get_data(as_text=True)
    assert c.post("/settings/audit", {"audit.days": "5"}).status_code == 403


def test_retention_setting(client, settings):
    client.post("/settings/audit", {"audit.days": "0"})
    assert settings.get("audit.days") == 365
    client.post("/settings/audit", {"audit.days": "90"})
    assert settings.get("audit.days") == 90
