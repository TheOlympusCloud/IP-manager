import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import PASSWORD, Client
from fake_router import FakeRouter

from ip_manager import auth, notify
from ip_manager import telemetry as tm
from ip_manager.inbox import notify_presence, scan
from ip_manager.notify import Channel, Message, NotifyError
from ip_manager.notify.channels import Email, Gotify, Ntfy, Webhook
from ip_manager.sync import Syncer
from ip_manager.sync.openwrt import OpenWrtAdapter

NOON = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


class Capture(Channel):
    """Keeps what it is sent; ``fail`` makes it raise."""

    label = "Capture"
    sent: list[Message] = []
    fail: Exception | None = None

    def target(self):
        return "memory"

    def send(self, msg):
        if Capture.fail:
            raise Capture.fail
        Capture.sent.append(msg)


@pytest.fixture
def sent(monkeypatch):
    monkeypatch.setitem(notify.KINDS, "capture", Capture)
    monkeypatch.setattr(Capture, "sent", [])
    monkeypatch.setattr(Capture, "fail", None)
    return Capture.sent


def add(con, name="phone", events=tuple(notify.EVENTS), kind="capture", enabled=True, **params):
    row, problems = notify.save_channel(
        con, {"kind": kind, "name": name, "enabled": "1" if enabled else "", **params}, list(events)
    )
    assert row, problems
    return row


def history(con):
    return [(r["channel"], r["status"], r["note"]) for r in reversed(notify.history(con))]


@pytest.mark.parametrize(
    ("form", "field"),
    [
        ({"name": "Phone!", "topic": "home"}, "name"),
        ({"name": "phone", "topic": ""}, "topic"),
        ({"name": "phone", "topic": "has space"}, "topic"),
        ({"name": "phone", "topic": "home", "server": "ftp://ntfy.example.org"}, "server"),
        ({"name": "phone", "topic": "home", "server": "https://user:pw@ntfy.example.org"}, "server"),
    ],
)
def test_a_channel_is_checked_before_it_is_saved(con, form, field):
    row, problems = notify.save_channel(con, {"kind": "ntfy", "server": "https://ntfy.sh", **form}, [])
    assert row is None and [p.field for p in problems] == [field]


def test_email_settings_are_checked(con):
    form = {"kind": "email", "name": "mail", "host": "smtp.example.org", "port": "70000", "security": "ssl"}
    _, problems = notify.save_channel(con, {**form, "sender": "nope", "to": "a@example.org, b"}, [])
    assert [p.field for p in problems] == ["port", "security", "sender", "to"]


def test_signing_in_to_smtp_needs_encryption(con):
    form = {"kind": "email", "name": "mail", "host": "relay.lan", "port": "25", "security": "none"}
    form |= {"username": "me", "sender": "ipm@example.org", "to": "a@example.org"}
    _, problems = notify.save_channel(con, form, [])
    assert [p.field for p in problems] == ["security"]
    row, _ = notify.save_channel(con, {**form, "username": ""}, [])
    assert row["params"]["security"] == "none"


def test_channel_names_are_unique_and_the_kind_cannot_change(con):
    row = add(con, "phone", ["sync_failed"], kind="ntfy", server="https://ntfy.sh", topic="home")
    assert row["params"] == {"server": "https://ntfy.sh", "topic": "home"} and row["events"] == ["sync_failed"]
    _, problems = notify.save_channel(con, {"kind": "ntfy", "name": "phone", "topic": "x", "server": "https://a.b"}, [])
    assert problems[0].message == "Another channel has this name."
    edited, _ = notify.save_channel(
        con, {"kind": "webhook", "name": "phone2", "topic": "y", "server": "https://a.b"}, [], row["id"]
    )
    assert (edited["kind"], edited["name"], edited["events"], edited["enabled"]) == ("ntfy", "phone2", [], 0)


def test_the_secret_comes_from_the_environment_or_a_file_named_after_the_channel(settings, tmp_path):
    assert notify.secret(settings, "my-phone", env={}) == ("", "")
    (tmp_path / "notify").mkdir()
    (tmp_path / "notify" / "my-phone").write_text("tk_file\n")
    assert notify.secret(settings, "my-phone", env={}) == ("tk_file", str(tmp_path / "notify" / "my-phone"))
    env = {"IPM_NOTIFY_MY_PHONE_SECRET": "tk_env"}
    assert notify.secret(settings, "my-phone", env=env) == ("tk_env", "IPM_NOTIFY_MY_PHONE_SECRET")


def test_a_channel_that_needs_a_secret_says_where_to_put_it(con, settings, tmp_path):
    row = add(con, "gotify", kind="gotify", server="https://gotify.example.org")
    with pytest.raises(NotifyError, match=f"put it in {tmp_path}/notify/gotify .* IPM_NOTIFY_GOTIFY_SECRET"):
        notify.make(settings, row, env={})


class Hook(BaseHTTPRequestHandler):
    seen: list = []
    status = 200

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Hook.seen.append((self.path, dict(self.headers), body))
        self.send_response(Hook.status)
        if Hook.status == 302:
            self.send_header("Location", "http://127.0.0.1:9/elsewhere")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def hook():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Hook.seen, Hook.status = [], 200
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


MSG = Message("presence", "nas is offline", "10.0.10.10 in Servers.", "offline:1", high=True, data={"host": 1})


def test_ntfy_publishes_json_to_the_server_with_the_token(hook):
    Ntfy({"server": hook, "topic": "home-7f3a"}, "tk_123", 5).send(MSG)
    path, headers, body = Hook.seen[0]
    assert (path, headers["Authorization"]) == ("/", "Bearer tk_123")
    assert body == {"topic": "home-7f3a", "title": "nas is offline", "message": "10.0.10.10 in Servers.", "priority": 4}
    Ntfy({"server": hook + "/ntfy", "topic": "t"}).send(Message("test", "a", "b"))
    assert Hook.seen[1][0] == "/ntfy/" and "Authorization" not in Hook.seen[1][1] and Hook.seen[1][2]["priority"] == 3


def test_gotify_posts_a_message_with_the_app_token(hook):
    Gotify({"server": hook + "/"}, "app-token", 5).send(MSG)
    path, headers, body = Hook.seen[0]
    assert (path, headers["X-Gotify-Key"], body["priority"], body["title"]) == (
        "/message",
        "app-token",
        8,
        "nas is offline",
    )


def test_the_webhook_gets_the_event_and_its_data(hook):
    Webhook({"url": hook + "/hooks/ipm"}, "bearer-1", 5).send(MSG)
    path, headers, body = Hook.seen[0]
    assert (path, headers["Authorization"]) == ("/hooks/ipm", "Bearer bearer-1")
    assert {k: body[k] for k in ("event", "title", "message", "key", "high", "data")} == {
        "event": "presence",
        "title": "nas is offline",
        "message": "10.0.10.10 in Servers.",
        "key": "offline:1",
        "high": True,
        "data": {"host": 1},
    }
    assert datetime.fromisoformat(body["at"]).tzinfo


@pytest.mark.parametrize("status", [401, 302])
def test_an_error_answer_or_a_redirect_is_a_failure(hook, status):
    Hook.status = status
    with pytest.raises(NotifyError, match=str(status)):
        Webhook({"url": hook}, "bearer-1", 5).send(MSG)
    assert len(Hook.seen) == 1  # the redirect was not followed with the token


def test_an_unreachable_server_is_a_failure():
    with pytest.raises(NotifyError):
        Webhook({"url": "http://127.0.0.1:9/"}, timeout=2).send(MSG)


class FakeSMTP:
    log: list = []

    def __init__(self, host, port, timeout=None, context=None):
        FakeSMTP.log.append(("connect", type(self).__name__, host, port))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        FakeSMTP.log.append(("quit",))

    def starttls(self, context=None):
        FakeSMTP.log.append(("starttls",))

    def login(self, user, password):
        FakeSMTP.log.append(("login", user, password))

    def send_message(self, m):
        FakeSMTP.log.append(("send", m["Subject"], m["From"], m["To"], m.get_content().strip()))


class FakeSMTPSSL(FakeSMTP):
    pass


EMAIL = {
    "host": "smtp.example.org",
    "port": "587",
    "security": "starttls",
    "username": "me",
    "sender": "ipm@example.org",
}


def test_email_goes_out_over_starttls_with_the_password(monkeypatch):
    monkeypatch.setattr("smtplib.SMTP", FakeSMTP)
    FakeSMTP.log = []
    Email({**EMAIL, "to": "a@example.org, b@example.org"}, "pw", 5).send(MSG)
    assert FakeSMTP.log == [
        ("connect", "FakeSMTP", "smtp.example.org", 587),
        ("starttls",),
        ("login", "me", "pw"),
        ("send", "nas is offline", "ipm@example.org", "a@example.org, b@example.org", "10.0.10.10 in Servers."),
        ("quit",),
    ]


def test_email_over_tls_or_to_a_relay_without_signing_in(monkeypatch):
    monkeypatch.setattr("smtplib.SMTP_SSL", FakeSMTPSSL)
    monkeypatch.setattr("smtplib.SMTP", FakeSMTP)
    FakeSMTP.log = []
    Email({**EMAIL, "port": "465", "security": "tls", "to": "a@example.org"}, "pw").send(MSG)
    Email({**EMAIL, "security": "none", "username": "", "to": "a@example.org"}).send(MSG)
    assert [e[0:2] for e in FakeSMTP.log if e[0] in ("connect", "starttls", "login")] == [
        ("connect", "FakeSMTPSSL"),
        ("login", "me"),
        ("connect", "FakeSMTP"),
    ]
    with pytest.raises(NotifyError, match="needs a password"):
        Email({**EMAIL, "to": "a@example.org"}).send(MSG)


def test_a_message_goes_to_the_channels_that_are_on_and_want_the_event(con, settings, sent):
    add(con, "all")
    add(con, "syncs", ["sync_failed"])
    add(con, "off", enabled=False)
    notify.emit(con, settings, MSG, NOON)
    assert sent == [MSG]
    assert history(con) == [("all", "sent", "")]


def test_the_same_key_is_sent_once_per_cooldown_on_each_channel(con, settings, sent):
    add(con)
    settings.set("notify.cooldown", 30)
    for minutes in (0, 10, 29, 31):
        notify.emit(con, settings, MSG, NOON + timedelta(minutes=minutes))
    assert len(sent) == 2
    assert [s for _, s, _ in history(con)] == ["sent", "skipped", "skipped", "sent"]
    assert history(con)[1][2] == "Already sent in the last 30 min"
    notify.emit(con, settings, Message("sync_failed", "a", "b"), NOON)  # no key: never a repeat
    notify.emit(con, settings, Message("sync_failed", "a", "b"), NOON)
    assert len(sent) == 4


def test_emit_says_whether_the_message_went_out(con, settings, sent):
    assert notify.emit(con, settings, MSG, NOON)  # no channel takes it: nothing to wait for
    add(con)
    assert notify.emit(con, settings, MSG, NOON)
    assert not notify.emit(con, settings, MSG, NOON)  # a repeat
    Capture.fail = NotifyError("down")
    assert not notify.emit(con, settings, Message("sync_failed", "a", "b"), NOON)


def test_a_channel_sends_at_most_the_hourly_limit(con, settings, sent):
    add(con)
    settings.set("notify.max_per_hour", 2)
    for minutes in (0, 1, 2, 61):
        notify.emit(con, settings, Message("sync_failed", "a", "b"), NOON + timedelta(minutes=minutes))
    assert [s for _, s, _ in history(con)] == ["sent", "sent", "skipped", "sent"]


@pytest.mark.parametrize(
    ("start", "end", "quiet", "loud"),
    [
        ("22:00", "07:00", ["22:00", "23:59", "00:00", "06:59"], ["07:00", "12:00", "21:59"]),
        ("13:00", "14:30", ["13:00", "14:29"], ["12:59", "14:30", "23:00"]),
        ("22:00", "22:00", [], ["22:00", "03:00"]),
        ("22:00", "", [], ["23:00"]),
        ("25:00", "07:00", [], ["03:00"]),
    ],
)
def test_quiet_hours(settings, start, end, quiet, loud):
    settings.set("notify.quiet_start", start)
    settings.set("notify.quiet_end", end)
    for t, expected in [(t, True) for t in quiet] + [(t, False) for t in loud]:
        at = datetime.strptime(t, "%H:%M")
        assert notify.is_quiet(settings, at) is expected, t


def test_quiet_hours_skip_but_keep_the_message_and_a_test_still_goes_out(con, settings, sent):
    row = add(con)
    settings.set("notify.quiet_start", "00:00")
    settings.set("notify.quiet_end", "23:59")
    local = datetime.now().replace(hour=12)
    notify.emit(con, settings, MSG, local.astimezone(UTC))
    assert sent == [] and history(con) == [("phone", "skipped", "Quiet hours")]
    assert notify.send_test(con, settings, row) is None
    assert sent[0].event == "test" and history(con)[-1] == ("phone", "sent", "")


def test_a_failing_channel_is_recorded_and_the_others_still_get_it(con, settings, sent, monkeypatch):
    class Down(Capture):
        def send(self, msg):
            raise NotifyError("503 Service Unavailable")

    class Buggy(Capture):
        def send(self, msg):
            raise KeyError("oops")

    monkeypatch.setitem(notify.KINDS, "down", Down)
    monkeypatch.setitem(notify.KINDS, "buggy", Buggy)
    add(con, "a-down", kind="down")
    add(con, "b-buggy", kind="buggy")
    add(con, "c-phone")
    notify.emit(con, settings, MSG, NOON)
    assert sent == [MSG]
    assert history(con) == [
        ("a-down", "failed", "503 Service Unavailable"),
        ("b-buggy", "failed", "Unexpected error: 'oops'"),
        ("c-phone", "sent", ""),
    ]
    assert notify.last_results(con)[notify.channels(con)[0]["id"]]["note"] == "503 Service Unavailable"


def test_emit_never_raises(con, settings, sent, monkeypatch):
    add(con)
    monkeypatch.setattr(notify, "channels", lambda con: 1 / 0)
    notify.emit(con, settings, MSG, NOON)


def test_titles_lose_line_breaks_from_names_the_network_reported(con, settings, sent):
    add(con)
    notify.emit(con, settings, Message("new_device", "New device: evil\r\nBcc: x@example.org", "b"), NOON)
    assert sent[0].title == "New device: evil Bcc: x@example.org"


def test_old_history_is_deleted_and_a_deleted_channel_keeps_its_history(con, settings, sent):
    row = add(con)
    settings.set("notify.history_days", 2)
    notify.emit(con, settings, Message("sync_failed", "old", "b"), NOON - timedelta(days=3))
    notify.emit(con, settings, Message("sync_failed", "new", "b"), NOON)
    notify.delete_channel(con, row["id"])
    assert [(r["title"], r["channel"], r["channel_id"]) for r in notify.history(con)] == [("new", "phone", None)]


def test_a_scan_sends_new_devices_once(con, settings, servers, sent):
    add(con, events=["new_device"])
    router = FakeRouter()
    router.lease_file = "1766012345 16:1f:0c:cf:5f:79 10.0.10.231 phone-kitchen *\n"
    scan(con, settings, OpenWrtAdapter(router))
    scan(con, settings, OpenWrtAdapter(router))
    assert [(m.title, m.key) for m in sent] == [("New device: phone-kitchen", "device:16:1f:0c:cf:5f:79")]
    assert "10.0.10.231 · 16:1f:0c:cf:5f:79" in sent[0].body and "inbox" in sent[0].body
    router.lease_file += "".join(f"1766012345 aa:bb:cc:00:01:{i:02x} 10.0.10.{100 + i} * *\n" for i in range(12))
    scan(con, settings, OpenWrtAdapter(router))
    assert sent[1].title == "12 new devices" and sent[1].body.count("\n") == 11  # 10 devices, "and 2 more", source
    assert len(sent[1].data["devices"]) == 12


@pytest.fixture
def lab(inv, servers, settings):
    settings.set("offline_after", 15)
    nas, _ = inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "tags": "watch"})
    tv, _ = inv.save_host({"hostname": "tv", "subnet_id": servers["id"], "ip": "10.0.10.11"})
    return nas, tv


def seen(con, host, at):
    con.execute("UPDATE hosts SET last_seen = ? WHERE id = ?", (at.isoformat(timespec="seconds"), host["id"]))
    con.commit()


def test_hosts_going_offline_and_coming_back(con, settings, lab, sent):
    nas, tv = lab
    add(con, events=["presence"])
    seen(con, nas, NOON)
    notify_presence(con, settings, NOON)  # the first check only takes note
    assert sent == []
    notify_presence(con, settings, NOON + timedelta(minutes=16))
    assert [(m.title, m.key, m.high) for m in sent] == [("nas is offline", f"presence:{nas['id']}-", True)]
    assert sent[0].body.startswith("10.0.10.10 in Servers, last seen ")
    seen(con, nas, NOON + timedelta(minutes=20))
    seen(con, tv, NOON + timedelta(minutes=20))
    notify_presence(con, settings, NOON + timedelta(minutes=20))
    assert [(m.title, m.high) for m in sent[1:]] == [("2 hosts back online", False)]  # one message per check
    assert sent[1].body == "nas back online: 10.0.10.10 in Servers\ntv back online: 10.0.10.11 in Servers"
    assert [h["hostname"] for h in sent[1].data["hosts"] if h["online"]] == ["nas", "tv"]


def test_a_change_that_was_skipped_goes_out_once_it_may(con, settings, lab, sent):
    nas, _ = lab
    add(con, events=["presence"])
    settings.set("notify.watch_tag", "watch")
    seen(con, nas, NOON)
    notify_presence(con, settings, NOON)
    notify_presence(con, settings, NOON + timedelta(minutes=16))  # offline
    seen(con, nas, NOON + timedelta(minutes=17))
    notify_presence(con, settings, NOON + timedelta(minutes=17))  # back online
    for minutes in (33, 60, 90, 120):  # offline again, first within the cooldown of the first "offline"
        notify_presence(con, settings, NOON + timedelta(minutes=minutes))
    assert [m.title for m in sent] == ["nas is offline", "nas is back online", "nas is offline"]
    assert [s for _, s, _ in history(con)] == ["sent", "sent", "skipped", "skipped", "sent"]


def test_a_host_that_went_offline_in_quiet_hours_is_reported_after(con, settings, lab, sent):
    nas, _ = lab
    add(con, events=["presence"])
    settings.set("notify.watch_tag", "watch")
    local = datetime.now().replace(hour=12, minute=0, second=0, microsecond=0).astimezone(UTC)
    seen(con, nas, local)
    notify_presence(con, settings, local)
    settings.set("notify.quiet_start", "12:10")
    settings.set("notify.quiet_end", "13:00")
    notify_presence(con, settings, local + timedelta(minutes=20))
    assert sent == []
    notify_presence(con, settings, local + timedelta(minutes=65))
    assert [m.title for m in sent] == ["nas is offline"]


def test_offline_alerts_can_be_limited_to_a_tag(con, settings, lab, sent):
    nas, tv = lab
    add(con, events=["presence"])
    settings.set("notify.watch_tag", "watch")
    notify_presence(con, settings, NOON)
    seen(con, nas, NOON)
    seen(con, tv, NOON)
    notify_presence(con, settings, NOON)
    assert [m.title for m in sent] == ["nas is back online"]


def test_a_failed_lease_scan_does_not_make_hosts_look_offline(con, settings, lab, sent):
    nas, _ = lab
    add(con, events=["presence"])
    seen(con, nas, NOON)
    notify_presence(con, settings, NOON)
    router = FakeRouter()
    router.lease_answer = "garbage"
    assert not scan(con, settings, OpenWrtAdapter(router))["lease"]["ok"]
    assert sent == [] and settings.state("notify.online") == {str(nas["id"]): True, str(lab[1]["id"]): False}


def test_a_lease_scan_checks_who_went_offline(con, settings, lab, sent):
    nas, _ = lab
    add(con, events=["presence"])
    seen(con, nas, datetime.now(UTC))
    notify_presence(con, settings)
    seen(con, nas, datetime.now(UTC) - timedelta(minutes=30))
    scan(con, settings, OpenWrtAdapter(FakeRouter()))
    assert [m.title for m in sent] == ["nas is offline"]


def test_a_failed_sync_is_sent_once_per_cooldown(con, settings, sent):
    add(con, events=["sync_failed"])
    settings.set("router.name", "openwrt-main")
    settings.set("domain", "")
    sy = Syncer(con, settings, OpenWrtAdapter(FakeRouter()))
    sy.run("cli", dry_run=False)
    sy.run("cli", dry_run=True)
    assert [(m.title, m.high, m.key) for m in sent] == [("Sync with openwrt-main failed", True, "sync:openwrt-main")]
    assert sent[0].body.startswith("Apply started by cli: Set the home domain in Settings first.")
    assert sent[0].data["run"] and [s for _, s, _ in history(con)] == ["sent", "skipped"]


def test_a_working_sync_sends_nothing(con, settings, sent):
    add(con, events=["sync_failed"])
    Syncer(con, settings, OpenWrtAdapter(FakeRouter())).run("cli", dry_run=False)
    assert sent == []


T0 = 1_765_998_000  # a whole hour, in UTC
NAS, CAM = "aa:bb:cc:00:00:10", "aa:bb:cc:00:00:20"


def test_a_host_moving_more_than_the_limit_is_a_spike(con, settings, lab, sent, inv):
    add(con, events=["traffic_spike"])
    inv.save_host({**lab[0], "mac": NAS, "type": "reservation"}, lab[0]["id"])
    settings.set("notify.spike_mbps", 50)
    mbit = 1e6 / 8 * 60  # bytes for 1 Mbit/s over a minute
    moved = {NAS: ("10.0.10.10", int(40 * mbit), int(20 * mbit)), CAM: ("10.0.40.5", int(10 * mbit), 0)}
    moved[tm.WAN] = ("", int(900 * mbit), 0)
    tm.spikes(con, settings, moved, T0, T0 + 60)
    assert [(m.title, m.key) for m in sent] == [("Traffic spike: nas", f"spike:{NAS}")]
    assert sent[0].body == "60.0 Mbit/s over the last 60 s: 40.0 down, 20.0 up."
    settings.set("notify.spike_mbps", 0)
    tm.spikes(con, settings, moved, T0, T0 + 60)
    assert len(sent) == 1


def test_a_spike_can_also_need_to_be_unusual_for_the_host(con, settings, sent):
    add(con, events=["traffic_spike"])
    settings.set("notify.spike_mbps", 10)
    settings.set("notify.spike_factor", 5)
    hour = 450_000_000  # bytes in an hour at 1 Mbit/s
    con.executemany(
        "INSERT INTO traffic (step, at, dev, ip, rx, tx) VALUES (3600, ?, ?, '', ?, 0)",
        [
            (T0 - 3600, NAS, 20 * hour),
            (T0 - 7200, NAS, 4 * hour),
            (T0 - 8 * 86400, NAS, 999 * hour),
            (T0, NAS, 999 * hour),
        ],
    )
    assert tm.usual_rate(con, NAS, T0 + 60) == pytest.approx(12e6)  # (20 + 4) / 2 hours; older and this hour left out
    mbit = 1e6 / 8 * 60
    tm.spikes(con, settings, {NAS: ("", int(50 * mbit), 0), CAM: ("10.0.40.5", int(11 * mbit), 0)}, T0, T0 + 60)
    assert [m.title for m in sent] == ["Traffic spike: 10.0.40.5"]  # no history: the limit alone
    tm.spikes(con, settings, {NAS: ("", int(61 * mbit), 0)}, T0, T0 + 60)
    assert sent[-1].body.endswith("Usually 12.0 Mbit/s.")


def test_a_traffic_reading_checks_for_spikes(con, settings, sent):
    add(con, events=["traffic_spike"])
    settings.set("notify.spike_mbps", 1)
    router = FakeRouter()
    router.nlbw = json.dumps({"columns": ["mac", "ip", "rx_bytes", "tx_bytes"], "data": [[NAS, "10.0.10.10", 0, 0]]})
    adapter = OpenWrtAdapter(router)
    tm.poll(con, settings, adapter, at=T0)
    router.nlbw = router.nlbw.replace("0, 0]", "60000000, 0]")
    assert tm.poll(con, settings, adapter, at=T0 + 60)["ok"]
    assert [m.title for m in sent] == ["Traffic spike: 10.0.10.10"]


def page(client, url="/settings"):
    return client.get(url).get_data(as_text=True)


def test_adding_a_channel_from_the_settings_page(client, con, sent):
    assert 'href="/settings?add=ntfy#notifications"' in page(client)
    html = page(client, "/settings?add=ntfy")
    assert 'value="https://ntfy.sh"' in html and 'name="events" value="new_device" checked' in html
    r = client.post(
        "/settings/notify/channels",
        {"kind": "ntfy", "name": "phone", "server": "https://ntfy.sh", "topic": "bad topic", "events": ["presence"]},
    )
    html = r.get_data(as_text=True)
    assert r.status_code == 422 and "Topic: Letters, digits" in html and 'value="bad topic"' in html
    assert 'name="events" value="presence" checked' in html and 'name="events" value="new_device" checked' not in html
    r = client.post(
        "/settings/notify/channels",
        {
            "kind": "ntfy",
            "name": "phone",
            "server": "https://ntfy.sh",
            "topic": "home-7f3a",
            "enabled": "1",
            "events": ["presence", "sync_failed"],
        },
    )
    assert r.status_code == 302
    (row,) = notify.channels(con)
    assert (row["name"], row["kind"], row["events"], row["enabled"]) == (
        "phone",
        "ntfy",
        ["presence", "sync_failed"],
        1,
    )
    html = page(client)
    assert "ntfy.sh/home-7f3a" in html and "Host offline or back online · Sync failed" in html


def test_editing_and_deleting_a_channel(client, con, sent):
    row = add(con)
    assert 'value="phone"' in page(client, f"/settings?channel={row['id']}")
    r = client.post(f"/settings/notify/channels/{row['id']}", {"kind": "pager", "name": "Bad Name"})
    assert r.status_code == 422 and "Edit Bad Name" in r.get_data(as_text=True)  # the stored kind's form
    r = client.post(f"/settings/notify/channels/{row['id']}", {"name": "phone", "events": ["sync_failed"]})
    assert r.status_code == 302 and notify.channel(con, row["id"])["enabled"] == 0
    assert client.post(f"/settings/notify/channels/{row['id']}/delete").status_code == 302
    assert notify.channels(con) == []
    assert client.post(f"/settings/notify/channels/{row['id']}", {"kind": "capture", "name": "x"}).status_code == 404
    assert notify.save_channel(con, {"kind": "capture", "name": "x"}, [], row["id"])[1][0].field == "id"
    assert client.post("/settings/notify/channels", {"kind": "pager", "name": "x"}).status_code == 400


def test_send_test_shows_the_result_and_lands_in_the_history(client, con, sent):
    row = add(con)
    client.post(f"/settings/notify/channels/{row['id']}/test")
    assert "Sent a test message to phone." in page(client)
    Capture.fail = NotifyError("401 Unauthorized")
    client.post(f"/settings/notify/channels/{row['id']}/test")
    html = page(client)
    assert "phone: 401 Unauthorized" in html and "Failed just now" in html
    html = page(client, "/settings/notifications")
    assert html.count("Test from Home network") == 2 and "Test message" in html and "401 Unauthorized" in html


def test_a_channel_of_an_unknown_type_is_shown_and_can_be_deleted(client, con):
    with con:
        cid = con.execute(
            "INSERT INTO notify_channels (name, kind, created_at) VALUES ('old', 'pager', '2026-01-01T00:00:00+00:00')"
        ).lastrowid
    assert "Unknown type pager" in page(client)
    assert "Edit old" not in page(client, f"/settings?channel={cid}")
    assert client.post(f"/settings/notify/channels/{cid}/delete").status_code == 302


def test_a_missing_secret_is_shown_where_it_is_needed(client, con, tmp_path):
    add(con, "gotify", kind="gotify", server="https://gotify.example.org")
    html = page(client)
    assert '<span class="warn-text">Application token not set</span>' in html
    (tmp_path / "notify").mkdir()
    (tmp_path / "notify" / "gotify").write_text("tk")
    assert f'Application token from <span class="mono">{tmp_path}/notify/gotify</span>' in page(client)


def test_the_rules_are_checked_and_saved(client, settings):
    form = {
        "notify.cooldown": "30",
        "notify.max_per_hour": "10",
        "notify.quiet_start": "22:00",
        "notify.quiet_end": "07:30",
        "notify.watch_tag": " Watch ",
        "notify.spike_mbps": "200",
        "notify.spike_factor": "5",
        "notify.history_days": "14",
    }
    for bad in (
        {"notify.quiet_end": ""},
        {"notify.quiet_start": "7pm"},
        {"notify.max_per_hour": "0"},
        {"notify.watch_tag": "a, b"},
    ):
        client.post("/settings/notify", {**form, **bad})
        assert 'class="toast is-error"' in page(client), bad
        assert settings.get("notify.cooldown") == 60
    client.post("/settings/notify", form)
    assert [settings.get(k) for k in form] == [30, 10, "22:00", "07:30", "watch", 200, 5, 14]


def test_read_only_users_see_the_history_but_cannot_change_channels(app, con, sent):
    row = add(con)
    auth.Users(con).add("viewer", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "viewer", "password": PASSWORD})
    c.get("/")
    assert "Send test" not in c.get("/settings").get_data(as_text=True)
    assert c.get("/settings/notifications").status_code == 200
    for url in ("/settings/notify", "/settings/notify/channels", f"/settings/notify/channels/{row['id']}/test"):
        assert c.post(url, {"name": "x"}).status_code == 403


def test_an_empty_history(client):
    assert "Nothing sent yet" in page(client, "/settings/notifications")
