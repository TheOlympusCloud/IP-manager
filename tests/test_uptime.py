import os
import socket
import sqlite3
import struct
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from test_notify import Capture, add

from ip_manager import notify, uptime
from ip_manager.uptime import Result

T = datetime(2026, 12, 17, 12, 0, tzinfo=UTC).timestamp()


def stamp(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).isoformat(timespec="seconds")


def text(r):
    return r.get_data(as_text=True)


@pytest.fixture
def net(monkeypatch):
    """A fake network: ``answers[ip]`` or ``answers[(ip, port)]`` is True (answers), False (no answer),
    "refused", or "blocked" (this server may not ping). ``tried`` lists every probe in order."""
    answers, tried = {}, []

    def ping(ip, timeout):
        tried.append((ip, None))
        a = answers.get(ip, True)
        if a == "blocked":
            raise uptime.Unavailable(uptime.PING_HELP)
        if a is False:
            raise TimeoutError
        return 2.5

    def tcp(ip, port, timeout):
        tried.append((ip, port))
        a = answers.get((ip, port), answers.get(ip, True))
        if a == "refused":
            raise ConnectionRefusedError
        if a is False:
            raise TimeoutError
        return 4.0

    monkeypatch.setattr(uptime, "ping", ping)
    monkeypatch.setattr(uptime, "tcp", tcp)
    monkeypatch.setattr(uptime, "can_ping", lambda: True)
    return SimpleNamespace(answers=answers, tried=tried)


@pytest.fixture
def sent(monkeypatch):
    monkeypatch.setitem(notify.KINDS, "capture", Capture)
    monkeypatch.setattr(Capture, "sent", [])
    monkeypatch.setattr(Capture, "fail", None)
    return Capture.sent


@pytest.fixture
def hosts(inv, servers):
    def host(name, ip, **checks):
        h, problems = inv.save_host({"hostname": name, "subnet_id": servers["id"], "ip": ip, **checks})
        assert h, problems
        return h

    return SimpleNamespace(
        nas=host("nas", "10.0.10.10", check_ping="1"),
        web=host("web", "10.0.10.20", check_ports="80, 443"),
        tv=host("tv", "10.0.10.30"),
    )


def rounds(con, settings, *times):
    for t in times:
        uptime.run_round(con, settings, at=t)


@pytest.mark.parametrize(
    ("ports", "message"),
    [
        ("0", "“0” is not a TCP port"),
        ("65536", "“65536” is not a TCP port"),
        ("22, ssh", "“ssh” is not a TCP port"),
        ("²", "“²” is not a TCP port"),
        (",".join(str(p) for p in range(1, 10)), "at most 8 ports"),
    ],
)
def test_ports_are_checked_before_a_host_is_saved(inv, servers, ports, message):
    form = {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "check_ports": ports}
    host, problems = inv.save_host(form)
    assert host is None and [p.field for p in problems] == ["check_ports"] and message in problems[0].message


def test_checks_are_saved_cleaned_and_kept_by_a_merge(inv, servers, con):
    form = {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "reservation"}
    host, _ = inv.save_host({**form, "mac": "aa:bb:cc:00:00:10", "check_ping": "on", "check_ports": "443 22, 0443"})
    assert host["check_ping"] == 1 and host["check_ports"] == "443,22"
    con.execute(
        "INSERT INTO discoveries (source, ref, mac, first_seen, last_seen) VALUES ('lease', 'x', ?, '', '')",
        ("aa:bb:cc:00:00:11",),
    )
    from ip_manager.inbox import Inbox

    merged, _ = Inbox(con).merge(con.execute("SELECT id FROM discoveries").fetchone()[0], host["id"])
    assert merged["mac"] == "aa:bb:cc:00:00:11" and merged["check_ping"] == 1 and merged["check_ports"] == "443,22"


def test_a_check_pings_first_then_tries_each_port_up_to_the_first_failure(net):
    host = {"hostname": "nas", "ip": "10.0.10.10", "check_ping": 1, "check_ports": "22,80,443"}
    assert uptime.check(host, 2) == Result(True, 2.5)
    net.tried.clear()
    net.answers[("10.0.10.10", 80)] = "refused"
    assert uptime.check(host, 2) == Result(False, error="port 80: connection refused")
    assert net.tried == [("10.0.10.10", None), ("10.0.10.10", 22), ("10.0.10.10", 80)]
    net.answers["10.0.10.10"] = False
    assert uptime.check(host, 2) == Result(False, error="ping: no answer within 2 s")


def test_without_ping_permission_the_ports_decide(net):
    net.answers["10.0.10.10"] = "blocked"
    both = {"hostname": "nas", "ip": "10.0.10.10", "check_ping": 1, "check_ports": "22"}
    assert uptime.check(both, 2) == Result(True, 4.0, uptime.PING_HELP)
    assert uptime.check({**both, "check_ports": ""}, 2) == Result(None, None, uptime.PING_HELP)


class FakeIcmp:
    """An ICMP datagram socket whose replies are made from the request by ``replies``."""

    def __init__(self, *replies):
        self.replies, self.sent = list(replies), None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def sendto(self, data, addr):
        self.sent = (data, addr)

    def settimeout(self, seconds):
        pass

    def recvfrom(self, size):
        if not self.replies:
            raise TimeoutError
        return self.replies.pop(0)(self.sent[0])


def reply(req, ip="10.0.10.10", kind=0, seq_offset=0):
    seq = (struct.unpack("!H", req[6:8])[0] + seq_offset) % 65536
    return struct.pack("!BBHHH", kind, 0, 0, 0, seq) + req[8:], (ip, 0)


def test_ping_waits_for_its_own_echo_reply(monkeypatch):
    sock = FakeIcmp(
        lambda r: reply(r, kind=3),  # not an echo reply
        lambda r: reply(r, seq_offset=1),  # an older request's reply
        lambda r: reply(r, ip="10.0.10.11"),  # someone else
        reply,
    )
    monkeypatch.setattr(uptime, "_icmp", lambda: sock)
    assert uptime.ping("10.0.10.10", 1) >= 0 and not sock.replies
    data, addr = sock.sent
    assert data[:2] == b"\x08\x00" and addr == ("10.0.10.10", 0)
    monkeypatch.setattr(uptime, "_icmp", lambda: FakeIcmp(lambda r: reply(r, seq_offset=1)))
    with pytest.raises(TimeoutError):
        uptime.ping("10.0.10.10", 1)


def test_ping_needs_the_kernel_to_allow_it(monkeypatch):
    def refused(*args):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(socket, "socket", refused)
    assert not uptime.can_ping()
    with pytest.raises(uptime.Unavailable, match="ping_group_range"):
        uptime.ping("10.0.10.10", 1)


def test_tcp_times_a_connection_and_a_closed_port_is_refused():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        assert uptime.tcp("127.0.0.1", port, 2) >= 0
    host = {"hostname": "me", "ip": "127.0.0.1", "check_ping": 0, "check_ports": str(port)}
    assert uptime.check(host, 2) == Result(False, error=f"port {port}: connection refused")


def test_the_state_changes_only_when_enough_checks_in_a_row_agree():
    up, down = Result(True, 3.0), Result(False, error="ping: no answer within 2 s")
    s = uptime.advance(None, up, "t0", 3)
    assert (s["up"], s["since"], s["sent"], s["latency"]) == (True, "t0", True, 3.0)  # the first result: no message
    s = uptime.advance(uptime.advance(s, down, "t1", 3), down, "t2", 3)
    assert (s["up"], s["streak"], s["streak_at"], s["error"]) == (True, 2, "t1", "ping: no answer within 2 s")
    s = uptime.advance(s, up, "t3", 3)
    assert (s["up"], s["streak"], s["streak_at"]) == (True, 0, None)
    for t in ("t4", "t5", "t6"):
        s = uptime.advance(s, down, t, 3)
    assert (s["up"], s["since"], s["streak"], s["sent"]) == (False, "t4", 0, True)
    s = uptime.advance(s, Result(None, error="unknown"), "t7", 3)
    assert (s["up"], s["since"], s["checked_at"], s["error"]) == (False, "t4", "t7", "unknown")


def test_a_round_stores_each_result_per_minute_and_hour(con, settings, hosts, net):
    status = uptime.run_round(con, settings, at=T)
    assert (
        status == {"ok": True, "at": stamp(T), "hosts": 2, "down": 0, "ping": True} == settings.state("uptime.status")
    )
    states = uptime.states(con)
    assert set(states) == {hosts.nas["id"], hosts.web["id"]}  # tv has no check
    assert states[hosts.nas["id"]]["latency"] == 2.5 and states[hosts.web["id"]]["latency"] == 4.0
    uptime.run_round(con, settings, at=T + 30)
    rows = con.execute("SELECT step, at, checks, up, latency FROM uptime WHERE host_id = ?", (hosts.nas["id"],))
    assert [tuple(r) for r in rows] == [(60, T, 2, 2, 5.0), (3600, T, 2, 2, 5.0)]


def test_a_host_down_sends_one_message_after_the_threshold(con, settings, hosts, net, sent):
    add(con, events=["uptime"])
    settings.set("uptime.flap_threshold", 2)
    uptime.run_round(con, settings, at=T)
    net.answers["10.0.10.10"] = False
    rounds(con, settings, T + 60)
    assert sent == [] and uptime.states(con)[hosts.nas["id"]]["up"] == 1  # one lost ping is not enough
    status = uptime.run_round(con, settings, at=T + 120)
    assert status["down"] == 1
    (msg,) = sent
    assert (msg.event, msg.title, msg.high) == ("uptime", "nas is down", True)
    assert msg.body == "10.0.10.10 in Servers, ping: no answer within 2 s."
    assert msg.data == {
        "hosts": [
            {"id": hosts.nas["id"], "hostname": "nas", "ip": "10.0.10.10", "up": False, "since": stamp(T + 60)}
            | {"error": "ping: no answer within 2 s"}
        ]
    }
    rounds(con, settings, T + 180)
    assert len(sent) == 1  # still down: nothing new
    net.answers["10.0.10.10"] = True
    rounds(con, settings, T + 240, T + 300)
    assert sent[-1].title == "nas is back up" and sent[-1].body == "10.0.10.10 in Servers answers again, 2.5 ms."
    assert not sent[-1].high


def test_changes_of_one_round_go_in_one_message(con, settings, hosts, net, sent):
    add(con, events=["uptime"])
    settings.set("uptime.flap_threshold", 1)
    uptime.run_round(con, settings, at=T)
    net.answers.update({"10.0.10.10": False, ("10.0.10.20", 443): "refused"})
    uptime.run_round(con, settings, at=T + 60)
    (msg,) = sent
    assert msg.title == "2 hosts down" and msg.key == f"uptime:{hosts.nas['id']}-,{hosts.web['id']}-"
    assert msg.body.splitlines() == [
        "nas down: 10.0.10.10 in Servers, ping: no answer within 2 s",
        "web down: 10.0.10.20 in Servers, port 443: connection refused",
    ]


def test_changes_wait_until_quiet_hours_end(con, settings, hosts, net, sent):
    add(con, events=["uptime"])
    settings.set("uptime.flap_threshold", 1)
    local = datetime.fromtimestamp(T + 60, UTC).astimezone()
    settings.set("notify.quiet_start", local.strftime("%H:%M"))
    settings.set("notify.quiet_end", (local + timedelta(hours=1)).strftime("%H:%M"))
    uptime.run_round(con, settings, at=T)
    net.answers["10.0.10.10"] = False
    rounds(con, settings, T + 60, T + 120, T + 1800)
    assert sent == [] and notify.history(con) == []  # waiting, without a skipped message per round
    uptime.run_round(con, settings, at=T + 3660)
    assert [m.title for m in sent] == ["nas is down"]


def test_a_change_skipped_as_a_repeat_goes_out_later_if_it_still_holds(con, settings, hosts, net, sent):
    add(con, events=["uptime"])
    settings.set("uptime.flap_threshold", 1)
    settings.set("notify.cooldown", 10)
    uptime.run_round(con, settings, at=T)
    for t, answers in ((60, False), (120, True), (180, False)):
        net.answers["10.0.10.10"] = answers
        uptime.run_round(con, settings, at=T + t)
    assert [m.title for m in sent] == ["nas is down", "nas is back up"]  # the second "down" is a repeat
    assert notify.history(con)[0]["status"] == "skipped"
    uptime.run_round(con, settings, at=T + 61 + 600)
    assert [m.title for m in sent][-1] == "nas is down"


def test_turning_checks_off_forgets_the_state_and_deleting_a_host_its_results(con, settings, inv, hosts, net):
    uptime.run_round(con, settings, at=T)
    inv.save_host({**hosts.nas, "check_ping": ""}, hosts.nas["id"])
    uptime.run_round(con, settings, at=T + 60)
    assert set(uptime.states(con)) == {hosts.web["id"]}
    assert con.execute("SELECT COUNT(*) FROM uptime WHERE host_id = ?", (hosts.nas["id"],)).fetchone()[0] == 2
    inv.delete_hosts([hosts.nas["id"], hosts.web["id"]])
    assert con.execute("SELECT COUNT(*) FROM uptime").fetchone()[0] == 0 and uptime.states(con) == {}


def test_uptime_percent_and_the_latency_sparkline(con, settings, hosts, net):
    for i, answers in enumerate((True, True, False, True)):
        net.answers["10.0.10.10"] = answers
        uptime.run_round(con, settings, at=T + i * 60)
    nas = hosts.nas["id"]
    assert [uptime.percent(con, nas, r, T + 300) for r in uptime.RANGES] == [75.0, 75.0, 75.0]
    assert uptime.percent(con, nas, "24 h", T + 2 * 86400) is None
    assert uptime.percent(con, hosts.tv["id"], "7 d", T) is None
    points = uptime.spark(con, nas, T + 300)
    assert len(points) == 96 and points[-1] == {"at": T, "checks": 4, "up": 3, "latency": 2.5}
    view = uptime.spark_view(points)
    assert view["line"] == "M99.48 8.00" and view["bands"] == [98.958] and view["width"] == 1.042
    assert (view["avg"], view["max"], view["down"], view["checked"]) == (2.5, 2.5, 1, 1)
    points[0].update(checks=1, up=1, latency=1.25)
    assert uptime.spark_view(points)["line"] == "M0.52 52.00 M99.48 8.00"  # broken where nothing answered


def test_old_results_are_pruned_per_resolution(con, settings, hosts, net):
    uptime.run_round(con, settings, at=T)
    uptime.run_round(con, settings, at=T + 3 * 86400)
    steps = [r[0] for r in con.execute("SELECT step FROM uptime WHERE host_id = ? AND at = ?", (hosts.nas["id"], T))]
    assert steps == [3600]  # per-minute rows are kept 2 days, hourly ones 31


def test_rounds_follow_the_interval(settings):
    assert uptime.due(settings, T)
    settings.set_state("uptime.status", {"at": stamp(T)})
    assert not uptime.due(settings, T + 59) and uptime.due(settings, T + 60)
    settings.set("uptime.interval", 5)
    assert not uptime.due(settings, T + 9) and uptime.due(settings, T + 10)
    settings.set("uptime.interval", 0)
    assert not uptime.due(settings, T + 3600)


def test_the_host_form_turns_checks_on_and_the_pages_show_the_state(client, con, settings, servers, net):
    form = {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"}
    r = client.post("/hosts/new", {**form, "check_ports": "22, http"})
    assert r.status_code == 422 and "“http” is not a TCP port" in text(r)
    assert client.post("/hosts/new", {**form, "check_ping": "1", "check_ports": "22, 443"}).status_code == 302
    host = con.execute("SELECT * FROM hosts").fetchone()
    assert (host["check_ping"], host["check_ports"]) == (1, "22,443")
    assert "Waiting <small>for the first check" in text(client.get(f"/hosts/{host['id']}"))
    assert "22, 443" in text(client.get(f"/hosts/{host['id']}/edit"))
    now = time.time()  # the pages read the last 24 hours up to the real clock
    uptime.run_round(con, settings, at=now - 120)
    page = text(client.get(f"/hosts/{host['id']}"))
    assert "Ping and TCP 22, 443, every 60 s" in page and "Up <small>since" in page and "100 <small>%" in page
    assert 'class="dot dot-ok dot-inline" role="img" aria-label="Up, 2.5 ms"' in text(client.get("/hosts"))
    assert "Every checked host answers." in text(client.get("/"))
    settings.set("uptime.flap_threshold", 1)
    net.answers["10.0.10.10"] = False
    uptime.run_round(con, settings, at=now - 60)
    page = text(client.get(f"/hosts/{host['id']}"))
    assert "Down <small>since" in page and "50.00 <small>%" in page and "ping: no answer within 2 s" in page
    assert 'class="spark"' in page and 'class="spark-down"' in page
    overview = text(client.get("/"))
    assert (
        "Down now" in overview
        and "ping: no answer within 2 s" in overview
        and f"/hosts/{host['id']}#uptime" in overview
    )


def test_a_host_deleted_during_a_round_is_skipped(con, settings, inv, hosts, net, monkeypatch):
    real = uptime.check

    def check(host, timeout):
        if host["hostname"] == "nas":
            inv.delete_hosts([host["id"]])
        return real(host, timeout)

    monkeypatch.setattr(uptime, "check", check)
    assert uptime.run_round(con, settings, at=T)["hosts"] == 2
    assert set(uptime.states(con)) == {hosts.web["id"]}


def test_with_checks_off_the_host_page_says_so_and_the_overview_hides_old_states(client, settings, hosts, con, net):
    settings.set("uptime.interval", 5)  # from the config file it can be below the least, which is used instead
    uptime.run_round(con, settings, at=T)
    assert "Ping, every 10 s" in text(client.get(f"/hosts/{hosts.nas['id']}"))
    settings.set("uptime.interval", 0)
    assert "Uptime checks are off." in text(client.get(f"/hosts/{hosts.nas['id']}"))
    assert "Down now" not in text(client.get("/"))


def test_a_host_without_checks_says_how_to_add_one(client, inv, servers):
    host, _ = inv.save_host({"hostname": "tv", "subnet_id": servers["id"], "ip": "10.0.10.30"})
    assert "No uptime check for this host" in text(client.get(f"/hosts/{host['id']}"))
    assert "Down now" not in text(client.get("/"))


def test_uptime_settings_are_checked_and_saved(client, settings):
    form = {
        "uptime.interval": "5",
        "uptime.timeout": "3",
        "uptime.flap_threshold": "2",
        "uptime.concurrency": "4",
        "uptime.minute_days": "3",
        "uptime.hourly_days": "40",
    }
    client.post("/settings/uptime", form)
    assert "10 seconds or more, or off" in text(client.get("/settings")) and settings.get("uptime.interval") == 60
    client.post("/settings/uptime", {**form, "uptime.timeout": "0"})
    assert "Wait for an answer for: enter a whole number, 1 or more." in text(client.get("/settings"))
    client.post("/settings/uptime", {**form, "uptime.interval": "0"})
    assert [settings.get(k) for k in form] == [0, 3, 2, 4, 3, 40]
    page = text(client.get("/settings"))
    assert '<option value="0" selected>Off</option>' in page and 'badge-neutral">Off</span>' in page
    settings.set_state("uptime.status", {"at": stamp(T), "hosts": 2, "down": 1, "ping": False})
    client.post("/settings/uptime", {**form, "uptime.interval": "60"})
    page = text(client.get("/settings"))
    assert "This server may not send pings." in page and "1 of 2 down" in page


class OneTick:
    calls = 0

    def wait(self, timeout):
        self.calls += 1
        return self.calls > 1


def test_the_checker_runs_a_due_round_and_a_bug_marks_no_host_down(config, con, settings, hosts, net, monkeypatch):
    real = uptime.check

    def check(host, timeout):
        if host["hostname"] == "web":
            raise RuntimeError("bug in a probe")
        return real(host, timeout)

    monkeypatch.setattr(uptime, "check", check)
    uptime.run_checker(config, OneTick(), tick=0)
    states = uptime.states(con)
    assert states[hosts.nas["id"]]["up"] == 1 and settings.state("uptime.status")["hosts"] == 2
    assert states[hosts.web["id"]]["up"] is None and "bug in a probe" in states[hosts.web["id"]]["error"]


def test_a_failing_round_is_shown_and_retried_at_the_next_interval(
    client, config, con, settings, hosts, net, monkeypatch, caplog
):
    uptime.run_round(con, settings, at=time.time() - 120)  # a good round first: its green state must not stay
    monkeypatch.setattr(uptime, "prune", lambda *a: 1 / 0)
    settings.set_state("uptime.pruned", None)
    uptime.run_checker(config, OneTick(), tick=0)
    status = settings.state("uptime.status")
    assert "ZeroDivisionError" in caplog.text and status["ok"] is False and "division by zero" in status["error"]
    assert not uptime.due(settings, time.time()) and uptime.due(settings, time.time() + 60)
    page = text(client.get("/settings"))
    assert 'badge-danger">Failed just now</span>' in page and "Unexpected error: division by zero" in page
    assert "Every checked host answers." not in text(client.get("/"))
    assert "The last round of uptime checks failed just now" in text(client.get(f"/hosts/{hosts.nas['id']}"))


def test_without_a_database_the_checker_waits_before_trying_again(config, monkeypatch, caplog):
    def boom(*args):
        raise RuntimeError("bug")

    def locked(*args):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(uptime, "run_round", boom)
    monkeypatch.setattr(uptime.Settings, "set_state", locked)
    stop = OneTick()
    uptime.run_checker(config, stop, tick=0)
    assert "bug" in caplog.text and stop.calls == 3  # the extra wait: not again at every tick


def test_the_overview_counts_hosts_with_no_result_apart(client, con, settings, hosts, net):
    net.answers["10.0.10.10"] = "blocked"  # nas pings only: unknown while ping is not allowed
    page = text(client.get("/"))
    assert "No host is down. 2 hosts with no result yet" in page and "Every checked host answers." not in page
    uptime.run_round(con, settings, at=time.time())
    page = text(client.get("/"))
    assert "No host is down. 1 host with no result yet" in page and "Every checked host answers." not in page
    settings.set_state("uptime.status", {**settings.state("uptime.status"), "ping": False})
    gid = os.getgid()
    page = text(client.get("/settings"))
    assert f"net.ipv4.ping_group_range = {gid} {gid}" in page and "2147483647" not in page
