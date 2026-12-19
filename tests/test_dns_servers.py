import base64
import json
import re
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fake_dns import FakeAdGuard, FakePihole

from ip_manager import cli, sources
from ip_manager.inbox import Inbox
from ip_manager.sources import Device, DnsQueryLog, Report
from ip_manager.sync import AdapterError, DnsSyncer, Entry, Syncer, conflicts
from ip_manager.sync import dns as dns_mod
from ip_manager.sync.api import Refused
from ip_manager.sync.dns import (
    AdGuardAdapter,
    AdGuardAPI,
    Owned,
    PiholeAdapter,
    PiholeAPI,
    make_dns_adapter,
)
from ip_manager.sync.openwrt import OpenWrtAdapter
from ip_manager.web import create_app

NAS = Entry("dns", "nas.home.arpa", "10.0.10.10")
CAM = Entry("dns", "cam.home.arpa", "10.0.10.11")
NAS6 = Entry("dns6", "nas.home.arpa", "fd12::10")
MEDIA = Entry("cname", "media.home.arpa", "", target="nas.home.arpa")
ALL = sorted([NAS, CAM, NAS6, MEDIA])


def text(r):
    return r.get_data(as_text=True)


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).isoformat(timespec="seconds")


@pytest.fixture
def pi(monkeypatch):
    monkeypatch.setattr(PiholeAdapter, "pause", 0)  # no waiting between tries after a restart
    return FakePihole()


@pytest.fixture
def ag():
    return FakeAdGuard()


def apply(a, desired, remove=()):
    return a.apply(a.read(), desired, list(remove), dry_run=False)


def test_pihole_writes_one_item_per_name_and_leaves_its_own_alone(pi, settings):
    pi.dns["hosts"] = ["10.0.0.2 printer.lan"]
    pi.dns["cnameRecords"] = ["www.lan,printer.lan,300"]
    a = PiholeAdapter(pi, Owned(settings, "pi"))
    steps = apply(a, ALL)
    assert steps == [
        "Deleted 0 and added 4 records",
        "Restarted Pi-hole's DNS server for the CNAME records",
        "Checked the DNS server matches the inventory",
    ]
    assert sorted(pi.dns["hosts"]) == [
        "10.0.0.2 printer.lan",
        "10.0.10.10 nas.home.arpa",
        "10.0.10.11 cam.home.arpa",
        "fd12::10 nas.home.arpa",
    ]
    assert pi.dns["cnameRecords"] == ["www.lan,printer.lan,300", "media.home.arpa,nas.home.arpa"]
    state = a.read()
    assert state.entries == ALL
    assert sorted(e.name for _, e in state.foreign) == ["printer.lan", "www.lan"]
    assert pi.logins == pi.logouts == 3 and pi.open == 0, "each read and apply signs in once and out again"

    pi.calls = []
    moved = Entry("dns", "nas.home.arpa", "10.0.10.12")
    apply(a, sorted([moved, CAM, NAS6]))
    assert sorted(pi.dns["hosts"]) == [
        "10.0.0.2 printer.lan",
        "10.0.10.11 cam.home.arpa",
        "10.0.10.12 nas.home.arpa",
        "fd12::10 nas.home.arpa",
    ]
    assert pi.dns["cnameRecords"] == ["www.lan,printer.lan,300"]
    assert pi.writes() == [
        ("DELETE", "/config/dns/hosts/10.0.10.10%20nas.home.arpa"),
        ("DELETE", "/config/dns/cnameRecords/media.home.arpa%2Cnas.home.arpa?restart=false"),
        ("PUT", "/config/dns/hosts/10.0.10.12%20nas.home.arpa"),
    ]


def test_a_dry_run_sends_nothing(pi, ag, settings):
    for a in (PiholeAdapter(pi, Owned(settings, "pi")), AdGuardAdapter(ag, Owned(settings, "ag"))):
        steps = a.apply(a.read(), ALL, [], dry_run=True)
        assert steps == [f"Would delete 0 and add 4 records. {a.label} cannot stage changes, so nothing was sent to it"]
    assert pi.writes() == [] and ag.writes() == [] and pi.dns["hosts"] == [] and ag.rewrites == []


def test_an_item_written_by_hand_is_the_users_own_even_when_it_matches(pi, settings):
    pi.dns["hosts"] = ["10.0.10.10 nas.home.arpa", "10.0.10.99  cam.home.arpa", "10.0.10.98 web.home.arpa web"]
    a = PiholeAdapter(pi, Owned(settings, "pi"))
    state = a.read()
    assert state.entries == [] and state.records == []
    found = sorted((rid, e.name, e.ip) for rid, e in state.foreign)
    assert found == [
        ("/config/dns/hosts/10.0.10.10%20nas.home.arpa", "nas.home.arpa", "10.0.10.10"),
        ("/config/dns/hosts/10.0.10.98%20web.home.arpa%20web", "web", "10.0.10.98"),
        ("/config/dns/hosts/10.0.10.98%20web.home.arpa%20web", "web.home.arpa", "10.0.10.98"),
        ("/config/dns/hosts/10.0.10.99%20%20cam.home.arpa", "cam.home.arpa", "10.0.10.99"),
    ]
    clash = conflicts(state.foreign, [NAS, CAM, Entry("dns", "web.home.arpa", "10.0.10.12")], full_names=True)
    assert sorted(f.name for _, f, _ in clash) == ["cam.home.arpa", "nas.home.arpa", "web.home.arpa"]
    remove = sorted({rid for rid, _, _ in clash})
    apply(a, sorted([NAS, CAM, Entry("dns", "web.home.arpa", "10.0.10.12")]), remove)
    assert sorted(pi.dns["hosts"]) == [
        "10.0.10.10 nas.home.arpa",
        "10.0.10.11 cam.home.arpa",
        "10.0.10.12 web.home.arpa",
    ]
    assert len(a.read().records) == 3, "replaced entries are IP Manager's now"
    pi.dns["hosts"].append("10.0.10.11\tcam.home.arpa")  # a copy of an item of IP Manager's, by hand
    state = a.read()
    assert len(state.records) == 3 and [e.name for _, e in state.foreign] == ["cam.home.arpa"]
    apply(a, sorted([NAS, CAM, Entry("dns", "web.home.arpa", "10.0.10.12")]))
    assert "10.0.10.11\tcam.home.arpa" in pi.dns["hosts"], "the copy is the user's: never deleted as a duplicate"


def test_a_refused_write_is_not_owned_and_one_without_an_answer_is(pi, settings):
    a = PiholeAdapter(pi, Owned(settings, "pi"))
    pi.fail_on = ("PUT", "/config/dns/hosts/10.0.10.11%20cam.home.arpa")
    with pytest.raises(AdapterError, match="failed after 0 of 2 records") as e:
        apply(a, [CAM, NAS])
    assert not e.value.changed and pi.dns["hosts"] == []
    assert Owned(settings, "pi").keys() == set()

    pi.fail_with, pi.keep_failed_write = AdapterError, True  # timed out, but Pi-hole did write it
    with pytest.raises(AdapterError, match="failed after 0 of 2 records") as e:
        apply(a, [CAM, NAS])
    assert e.value.changed and pi.dns["hosts"] == ["10.0.10.11 cam.home.arpa"]
    pi.fail_on = None
    state = a.read()
    assert state.entries == [CAM] and state.foreign == [], "no clash with what the failed apply wrote"
    apply(a, [CAM, NAS])
    assert sorted(pi.dns["hosts"]) == ["10.0.10.10 nas.home.arpa", "10.0.10.11 cam.home.arpa"]


def test_ownership_is_per_server_and_forgotten_when_deleted(pi, settings):
    a = PiholeAdapter(pi, Owned(settings, "one"))
    apply(a, [NAS])
    assert PiholeAdapter(pi, Owned(settings, "two")).read().entries == [], "another server's records are not ours"
    apply(a, [])
    assert pi.dns["hosts"] == [] and Owned(settings, "one").keys() == set()
    pi.dns["hosts"] = ["10.0.10.10 nas.home.arpa"]  # the user adds it back by hand
    assert a.read().entries == []


def test_pihole_calls_happen_in_a_session_and_bad_answers_say_so(pi, settings):
    a = PiholeAdapter(pi, Owned(settings, "pi"))
    assert a.test() == "Pi-hole v6.1.4, FTL v6.2.3"
    assert pi.logins == pi.logouts == 1
    pi.dns = {"hosts": "not a list", "cnameRecords": []}
    with pytest.raises(AdapterError, match="Unexpected answer from Pi-hole for /config/dns"):
        a.read()
    assert pi.open == 0, "the session is closed after a failure too"


def test_pihole_restarts_once_for_its_cname_records(pi, settings):
    a = PiholeAdapter(pi, Owned(settings, "pi"))
    aliases = [Entry("cname", f"{n}.home.arpa", "", target="nas.home.arpa") for n in ("backup", "files", "media")]
    steps = apply(a, sorted([NAS, *aliases]))
    assert steps == [
        "Deleted 0 and added 4 records",
        "Restarted Pi-hole's DNS server for the CNAME records",
        "Checked the DNS server matches the inventory",
    ]
    assert pi.restarts == 1 and len(pi.dns["cnameRecords"]) == 3
    assert [p for _, p in pi.writes() if "cnameRecords" in p and not p.endswith("?restart=false")] == []
    apply(a, [NAS])
    assert pi.restarts == 2 and pi.dns["cnameRecords"] == [], "deleting them restarts once too"
    apply(a, [NAS, CAM])
    assert pi.restarts == 2, "host records need no restart"
    assert pi.open == 0 and pi.logins == pi.logouts


def test_an_apply_that_stops_after_a_cname_still_restarts_for_it(pi, settings):
    pi.fail_on = ("PUT", "/config/dns/hosts/10.0.10.10%20nas.home.arpa")  # the CNAME is written first
    with pytest.raises(AdapterError, match="failed after 1 of 2 records") as e:
        apply(PiholeAdapter(pi, Owned(settings, "pi")), [MEDIA, NAS])
    assert e.value.changed and pi.restarts == 1 and pi.dns["cnameRecords"] == ["media.home.arpa,nas.home.arpa"]


def test_the_apply_waits_for_the_old_ftl_to_stop(pi, settings):
    pi.lag = 1  # it still answers once after the restart was asked for
    apply(PiholeAdapter(pi, Owned(settings, "pi")), [NAS, MEDIA])
    assert pi.restarts == 1 and pi.dns["cnameRecords"] == ["media.home.arpa,nas.home.arpa"]


def test_a_restart_pihole_does_not_carry_out_is_not_reported_as_done(pi, settings, monkeypatch):
    answer = pi.request

    def request(method, path, body=None):
        if path == "/action/restartdns":
            raise AdapterError(f"{method} {path}: 500 Internal Server Error")
        return answer(method, path, body)

    monkeypatch.setattr(pi, "request", request)
    monkeypatch.setattr(PiholeAdapter, "settle", 0.05)
    with pytest.raises(
        AdapterError, match="Pi-hole did not restart, so the CNAME records take effect at its next"
    ) as e:
        apply(PiholeAdapter(pi, Owned(settings, "pi")), [NAS, MEDIA])
    assert e.value.changed and pi.restarts == 0 and pi.dns["cnameRecords"] == ["media.home.arpa,nas.home.arpa"]


def test_a_restart_that_loses_the_session_signs_in_again(pi, settings):
    pi.restore_sessions = False
    apply(PiholeAdapter(pi, Owned(settings, "pi")), [NAS, MEDIA])
    assert pi.restarts == 1 and pi.logins == 3, "the read, the apply, and once more after the restart"
    assert pi.dns["cnameRecords"] == ["media.home.arpa,nas.home.arpa"] and pi.open == 0


def test_a_pihole_that_may_not_restart_says_so(pi, settings):
    pi.allow_destructive = False
    with pytest.raises(AdapterError, match="webserver.api.allow_destructive is off") as e:
        apply(PiholeAdapter(pi, Owned(settings, "pi")), [NAS, MEDIA])
    assert e.value.changed and pi.restarts == 0 and pi.dns["cnameRecords"] == ["media.home.arpa,nas.home.arpa"]


def test_a_pihole_that_does_not_come_back(pi, settings):
    pi.downtime = 10**9
    a = PiholeAdapter(pi, Owned(settings, "pi"))
    a.timeout = 0.05
    with pytest.raises(AdapterError, match="Pi-hole did not come back within 0 s of its restart") as e:
        apply(a, [MEDIA, NAS])
    assert e.value.changed


def test_a_restart_is_asked_for_once_even_when_the_wait_fails(pi, settings):
    pi.break_reads = True  # Pi-hole restarts, but its config never reads again
    a = PiholeAdapter(pi, Owned(settings, "pi"))
    a.timeout = 0.05
    with pytest.raises(AdapterError, match="did not come back"):
        apply(a, [MEDIA])
    assert pi.restarts == 1


def test_a_failed_check_after_the_writes_says_the_server_may_have_changed(con, settings, inv, servers, pi):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"})
    pi.break_reads = True
    sy = DnsSyncer(con, settings, PiholeAdapter(pi, Owned(settings, "pi")))
    row = dict(con.execute("SELECT * FROM sync_runs WHERE id = ?", (sy.run("admin", dry_run=False),)).fetchone())
    assert row["result"] == "failed" and "The records were written but reading them back failed" in row["error"]
    assert "nothing was changed" not in row["error"]


def test_adguard_rewrites_and_the_users_own(ag, settings):
    ag.add("printer.lan", "10.0.0.2")
    ag.add("cam.home.arpa", "AAAA")  # keep the upstream AAAA: an exception, not a record
    a = AdGuardAdapter(ag, Owned(settings, "ag"))
    assert a.test() == "AdGuard Home v0.107.57"
    apply(a, ALL)
    assert sorted((r["domain"], r["answer"]) for r in ag.rewrites) == [
        ("cam.home.arpa", "10.0.10.11"),
        ("cam.home.arpa", "AAAA"),
        ("media.home.arpa", "nas.home.arpa"),
        ("nas.home.arpa", "10.0.10.10"),
        ("nas.home.arpa", "fd12::10"),
        ("printer.lan", "10.0.0.2"),
    ]
    state = a.read()
    assert state.entries == ALL and [e.name for _, e in state.foreign] == ["printer.lan"]

    apply(a, [NAS, CAM])  # deletes send the rewrite as listed, with "enabled"
    assert sorted(r["domain"] for r in ag.rewrites) == [
        "cam.home.arpa",
        "cam.home.arpa",
        "nas.home.arpa",
        "printer.lan",
    ]

    next(r for r in ag.rewrites if r["domain"] == "nas.home.arpa")["enabled"] = False
    state = a.read()
    assert state.entries == [CAM], "a rewrite turned off in AdGuard Home is the user's now"
    assert [f.name for _, f, _ in conflicts(state.foreign, [NAS, CAM], full_names=True)] == ["nas.home.arpa"]


def test_adguard_before_rewrites_could_be_turned_off(settings):
    ag = FakeAdGuard(enabled_field=False)
    a = AdGuardAdapter(ag, Owned(settings, "ag"))
    apply(a, [NAS, MEDIA])
    apply(a, [NAS])
    assert ag.rewrites == [{"domain": "nas.home.arpa", "answer": "10.0.10.10", "enabled": True}]


def test_the_dns_sync_writes_names_only_and_keeps_its_own_history(con, settings, inv, servers, pi, router, tmp_path):
    nas = {"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static", "aliases": "media"}
    assert inv.save_host(nas)[0]
    assert inv.save_host(
        {
            "hostname": "cam",
            "subnet_id": servers["id"],
            "ip": "10.0.10.11",
            "type": "reservation",
            "mac": "aa:bb:cc:00:00:02",
            "dhcp_lease": "1h",
        }
    )[0]
    pi.dns["hosts"] = ["10.0.10.10 nas.home.arpa", "10.0.0.2 nas.lan"]  # made by hand before
    sy = DnsSyncer(con, settings, PiholeAdapter(pi, Owned(settings, "pi")))
    assert sy.desired() == sorted([NAS, CAM, MEDIA]), "a reservation is an A record of its full name"
    pv = sy.preview()
    assert [(c.op, c.entry.name) for c in pv.changes] == [
        ("add", "cam.home.arpa"),
        ("add", "media.home.arpa"),
        ("add", "nas.home.arpa"),
    ]
    assert [f.name for _, f, _ in pv.conflicts] == ["nas.home.arpa"], "nas.lan is another name on a DNS server"

    run = sy.run("admin", dry_run=False)
    row = dict(con.execute("SELECT * FROM sync_runs WHERE id = ?", (run,)).fetchone())
    assert row["target"] == "dns" and row["result"] == "failed" and pi.writes() == []
    assert (
        "The DNS server has entries IP Manager does not manage that clash with the inventory: nas.home.arpa"
        in (row["error"])
    )
    assert row["error"].endswith("nothing was changed on the DNS server")

    run = sy.run("admin", dry_run=False, adopt=True, expect=pv.fingerprint)
    row = dict(con.execute("SELECT * FROM sync_runs WHERE id = ?", (run,)).fetchone())
    assert row["result"] == "applied" and row["router"] == "Pi-hole v6", json.loads(row["steps"])
    assert row["backup"].startswith(str(tmp_path.resolve() / "backups" / "dns-"))
    assert json.loads(open(row["backup"]).read())["dns.hosts"] == ["10.0.10.10 nas.home.arpa", "10.0.0.2 nas.lan"]
    assert sorted(pi.dns["hosts"]) == ["10.0.0.2 nas.lan", "10.0.10.10 nas.home.arpa", "10.0.10.11 cam.home.arpa"]
    assert sy.pending() == [] and sy.preview().changes == []

    router_sync = Syncer(con, settings, OpenWrtAdapter(router))
    assert router_sync.last_run() is None and len(router_sync.pending()) == 3, "the router's history is its own"
    settings.set("dns.name", "pihole-lab")
    assert sy.router_name() == "pihole-lab"


def test_make_dns_adapter_checks_the_settings(settings, monkeypatch, tmp_path):
    monkeypatch.delenv("IPM_DNS_SECRET", raising=False)
    assert make_dns_adapter(settings) is None
    with pytest.raises(AdapterError, match="No DNS server is set up. Add one in Settings."):
        DnsSyncer(settings.con, settings).preview()
    settings.set("dns.url", "10.0.10.53")
    with pytest.raises(AdapterError, match="The DNS server address must start with https://"):
        make_dns_adapter(settings)
    settings.set("dns.url", "http://10.0.10.53/")
    with pytest.raises(AdapterError, match=r"No password for the DNS server: put it in .*dns-secret .*IPM_DNS_SECRET"):
        make_dns_adapter(settings)
    (tmp_path / "dns-secret").write_text("pw\n")
    a = make_dns_adapter(settings)
    assert isinstance(a, PiholeAdapter) and a.api.base == "http://10.0.10.53/api" and a.api.password == "pw"
    settings.set("dns.url", "http://10.0.10.53")
    assert make_dns_adapter(settings).owned.name == a.owned.name, "a trailing / is the same server"
    settings.set("dns.adapter", "adguard")
    with pytest.raises(AdapterError, match="No AdGuard Home user"):
        make_dns_adapter(settings)
    settings.set("dns.user", "ipm")
    a = make_dns_adapter(settings)
    assert isinstance(a, AdGuardAdapter) and a.api.base == "http://10.0.10.53/control"
    assert a.api.headers == {"Authorization": "Basic " + base64.b64encode(b"ipm:pw").decode()}
    settings.set("dns.adapter", "bind")
    with pytest.raises(AdapterError, match="Unknown DNS server type 'bind': use pihole or adguard"):
        make_dns_adapter(settings)


def test_the_query_log_gives_last_seen_and_devices_no_one_else_knows(con, settings, inv, servers, pi):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"})
    t = time.time()
    pi.queries = [
        {"time": t, "client": {"ip": "10.0.10.50", "name": "phone.lan"}},
        {"time": t - 10, "client": {"ip": "10.0.10.10", "name": "nas.home.arpa"}},
        {"time": t - 20, "client": {"ip": "10.0.10.50", "name": None}},
        {"time": t - 25, "client": {"ip": "10.0.10.60", "name": "10.0.10.60"}},
        {"time": t - 26, "client": {"ip": "10.0.10.0", "name": ""}},
        {"time": t - 27, "client": {"ip": "10.0.10.255", "name": ""}},
        {"time": t - 30, "client": {"ip": "192.168.99.5", "name": "elsewhere"}},
        {"time": t - 40, "client": {"ip": "fd12::50", "name": "phone6"}},
        {"time": t - 4000, "client": {"ip": "10.0.10.70", "name": "old"}},
    ]
    log = DnsQueryLog(PiholeAdapter(pi, Owned(settings, "pi")), t - 600, settings, "Pi-hole")
    report = log.scan()
    assert report.devices == [
        Device("10.0.10.50", ip="10.0.10.50", name="phone", label="Asks Pi-hole for names"),
        Device("10.0.10.60", ip="10.0.10.60", name="", label="Asks Pi-hole for names"),
    ]
    assert report.seen_ips == {
        "10.0.10.50": iso(t),
        "10.0.10.10": iso(t - 10),
        "10.0.10.60": iso(t - 25),
        "10.0.10.0": iso(t - 26),
        "10.0.10.255": iso(t - 27),
        "192.168.99.5": iso(t - 30),
    }
    Inbox(con).record("dnslog", report)
    assert inv.hosts()[0]["last_seen"] == iso(t - 10)
    Inbox(con).record("dnslog", Report([], seen_ips={"10.0.10.10": iso(t - 500)}))
    assert inv.hosts()[0]["last_seen"] == iso(t - 10), "last seen never goes back"
    assert pi.open == 0


def test_a_device_another_source_has_is_left_to_it(con, settings, servers, pi):
    con.execute(
        "INSERT INTO discoveries (source, ref, mac, ip, first_seen, last_seen)"
        " VALUES ('lease', 'm', 'm', '10.0.10.50', 'x', 'x')"
    )
    pi.queries = [{"time": time.time(), "client": {"ip": "10.0.10.50", "name": "phone"}}]
    report = DnsQueryLog(PiholeAdapter(pi, Owned(settings, "pi")), 0, settings, "Pi-hole").scan()
    assert report.devices == [] and list(report.seen_ips) == ["10.0.10.50"]


def test_adguard_query_log_pages_back_to_the_start(ag, settings, monkeypatch):
    monkeypatch.setattr(dns_mod, "PAGE", 2)
    ag.log = [
        {"time": "2026-12-19T07:20:05.123456789Z", "client": "10.0.10.50", "client_info": {"name": "phone"}},
        {"time": "2026-12-19T07:20:04Z", "client": "10.0.10.51", "client_info": {"name": "", "whois": {}}},
        {"time": "2026-12-19T08:20:03+01:00", "client": "10.0.10.52"},
        {"time": "2026-12-19T07:10:00Z", "client": "10.0.10.53", "client_info": {"name": "too old"}},
        {"time": "2026-12-19T07:00:00Z", "client": "10.0.10.54", "client_info": {"name": "never read"}},
    ]
    since = datetime(2026, 12, 19, 7, 15, tzinfo=UTC).timestamp()
    got = AdGuardAdapter(ag, Owned(settings, "ag")).queries(since)
    assert [(q.ip, q.name, iso(q.at)) for q in got] == [
        ("10.0.10.50", "phone", "2026-12-19T07:20:05+00:00"),
        ("10.0.10.51", "", "2026-12-19T07:20:04+00:00"),
        ("10.0.10.52", "", "2026-12-19T07:20:03+00:00"),
    ]
    assert [p for m, p in ag.calls] == ["/querylog?limit=2", "/querylog?limit=2&older_than=2026-12-19T07%3A20%3A04Z"]


def test_adguard_query_log_stops_when_paging_goes_nowhere(ag, settings, monkeypatch):
    monkeypatch.setattr(dns_mod, "PAGE", 2)
    ag.log = [{"time": "garbled", "client": "10.0.10.50"}, {"time": "garbled", "client": "10.0.10.51"}]
    ag.request = lambda method, path, body=None: ag.calls.append(path) or {"data": ag.log, "oldest": "same"}
    assert AdGuardAdapter(ag, Owned(settings, "ag")).queries(0) == []
    assert len(ag.calls) == 2, "the second page had the same oldest time"


def test_the_query_log_source_is_set_up_with_the_dns_server(settings, monkeypatch, pi):
    kind = sources.SOURCES["dnslog"]
    assert not kind.enabled(settings)
    settings.set("dns.querylog", True)
    assert not kind.enabled(settings), "it needs a DNS server"
    settings.set("dns.url", "http://10.0.10.53")
    assert kind.enabled(settings) and kind.reports_seen and kind.interval == "dns.interval"
    monkeypatch.setattr(dns_mod, "make_dns_adapter", lambda s: PiholeAdapter(pi, Owned(s, "pi")))
    settings.set("dns.interval", 0)
    source = kind.make(settings, None)
    assert abs(source.since - (time.time() - 16 * 60)) < 5, "on demand only: back as far as the offline time"


class Server(BaseHTTPRequestHandler):
    seen: list[tuple] = []
    sudo = True

    def _handle(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(size)) if size else None
        Server.seen.append((self.command, self.path, self.headers.get("X-FTL-SID"), self.headers.get("Authorization")))
        if self.path == "/api/auth" and self.command == "POST":
            if body != {"password": "app-pw"}:
                return self._send(401, {"session": {"valid": False, "sid": None}, "error": {"message": "Unauthorized"}})
            return self._send(200, {"session": {"valid": True, "sid": "s1d", "validity": 300}})
        if self.path.startswith("/api/") and self.headers.get("X-FTL-SID") != "s1d":
            return self._send(401, {"error": {"key": "unauthorized", "message": "Unauthorized"}})
        if self.path == "/api/auth" and self.command == "DELETE":
            return self._send(204, None)
        if self.path == "/api/config/dns":
            return self._send(200, {"config": {"dns": {"hosts": [], "cnameRecords": []}}})
        if self.path.startswith("/api/config/dns/hosts/") and self.command == "PUT":
            if not Server.sudo:
                return self._send(403, {"error": {"key": "forbidden", "message": "Unable to change configuration"}})
            return self._send(400, {"error": {"key": "bad_request", "message": "Item already present"}})
        return self._send(404, {"error": {"message": "Not found"}})

    def do_POST(self):
        if self.path.startswith("/control/"):
            Server.seen.append((self.command, self.path, None, self.headers.get("Authorization")))
            if self.headers.get("Authorization") != "Basic " + base64.b64encode(b"ipm:pw").decode():
                return self._send(401, None)
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path == "/control/rewrite/add":
                return self._send(200, b"OK\n")
            return self._send(400, b"json.Decode: unexpected EOF\n")
        return self._handle()

    do_GET = do_PUT = do_DELETE = _handle

    def _send(self, code, doc):
        raw = doc if isinstance(doc, bytes) else b"" if doc is None else json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture
def base():
    Server.seen, Server.sudo = [], True
    server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_pihole_signs_in_once_per_job_and_out_again(base, settings):
    a = PiholeAdapter(PiholeAPI(base + "/api", "app-pw"), Owned(settings, "pi"))
    with a.api.session():
        a.read()
        a.read()
    assert [(m, p, sid) for m, p, sid, _ in Server.seen] == [
        ("POST", "/api/auth", None),
        ("GET", "/api/config/dns", "s1d"),
        ("GET", "/api/config/dns", "s1d"),
        ("DELETE", "/api/auth", "s1d"),
    ]
    assert all(auth is None for *_, auth in Server.seen), "Pi-hole gets no basic auth"
    with pytest.raises(AdapterError, match="0 of 1 records: PUT /config/dns/hosts/10.0.10.10%20nas.home.arpa: 400"):
        apply(a, [NAS])
    assert Owned(settings, "pi").keys() == set(), "a refused write is not IP Manager's"
    Server.sudo = False
    with pytest.raises(AdapterError, match="not allowed. An app password may only change settings with .*app_sudo"):
        apply(a, [NAS])
    with pytest.raises(Refused, match="POST /auth: Pi-hole refused the login. Check the password"):
        PiholeAdapter(PiholeAPI(base + "/api", "wrong"), Owned(settings, "pi")).read()
    assert Server.seen[-1][1] == "/api/auth", "nothing is read without a session"


def test_adguard_writes_take_an_answer_that_is_not_json(base, settings):
    api = AdGuardAPI(base + "/control", "ipm", "pw")
    assert api.send("POST", "/rewrite/add", {"domain": "nas.home.arpa", "answer": "10.0.10.10"}) == b"OK\n"
    with pytest.raises(Refused, match="POST /rewrite/delete: 400 Bad Request: json.Decode: unexpected EOF"):
        api.send("POST", "/rewrite/delete", {})
    with pytest.raises(Refused, match="AdGuard Home refused the login. Check the user and the password"):
        AdGuardAPI(base + "/control", "ipm", "wrong").send("POST", "/rewrite/add", {})


@pytest.fixture
def app(config, router, settings, pi):
    settings.set("dns.url", "http://10.0.10.53")
    app = create_app(
        config, adapter=OpenWrtAdapter(router), background=False, dns_adapter=PiholeAdapter(pi, Owned(settings, "pi"))
    )
    app.config["TESTING"] = True
    return app


def test_the_sync_page_has_a_dns_server_tab(client, inv, servers, pi, router, settings):
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"})
    page = text(client.get("/sync"))
    assert 'href="/sync?target=dns" aria-pressed="false">DNS server' in page
    assert '<a class="status-pill" href="/sync"><i class="dot dot-pending"></i><span>2 changes<' in page
    page = text(client.get("/sync?target=dns"))
    assert "Waiting to be applied" in page and "DNS server records" in page and "dns.hosts, dns.cnameRecords" in page
    assert '<span class="diff-line add">10.0.10.10 nas.home.arpa</span>' in page
    fp = re.search(r'name="fingerprint" value="([^"]+)"', page).group(1)
    r = client.post("/sync", {"action": "apply", "fingerprint": fp, "target": "dns"})
    assert r.status_code == 302 and "target=dns" in r.headers["Location"]
    assert pi.dns["hosts"] == ["10.0.10.10 nas.home.arpa"] and router.reloads == 0
    page = text(client.get(r.headers["Location"]))
    assert "Applied 1 change to Pi-hole v6" in page and "The DNS server is in sync" in page
    assert '<a class="status-pill" href="/sync"><i class="dot dot-pending"></i><span>1 change<' in page
    run_id = re.search(r"/sync/runs/(\d+)", page).group(1)
    detail = text(client.get(f"/sync/runs/{run_id}"))
    assert "Backed up the DNS server config" in detail and "Backup of the DNS server records" in detail
    assert f"/sync/runs/{run_id}" not in text(client.get("/sync")), "the router's history is its own"
    assert client.get("/sync?target=nope").status_code == 404
    settings.set("router.host", "")
    page = text(client.get("/sync"))
    assert "No router connected" in page and 'href="/sync?target=dns" aria-pressed="false"' in page
    inv.save_host({"hostname": "cam", "subnet_id": servers["id"], "ip": "10.0.10.11", "type": "static"})
    assert '<a class="status-pill" href="/sync?target=dns"><i class="dot dot-pending">' in text(client.get("/"))


def test_dns_server_settings(client, settings, pi):
    r = client.post("/settings/dns", {"dns.adapter": "adguard", "dns.url": "http://10.0.10.53", "dns.interval": "5"})
    assert r.headers["Location"].endswith("#dns")
    assert "AdGuard Home user: enter the user" in text(client.get("/settings"))
    client.post("/settings/dns", {"dns.adapter": "pihole", "dns.url": "10.0.10.53", "dns.interval": "5"})
    assert "The DNS server address must start with https://" in text(client.get("/settings"))
    client.post("/settings/dns", {"dns.adapter": "pihole", "dns.url": "http://10.0.10.9", "dns.interval": "x"})
    assert "Scan the query log every: enter a whole number" in text(client.get("/settings"))
    assert settings.get("dns.url") == "http://10.0.10.53"
    client.post(
        "/settings/dns",
        {
            "dns.adapter": "pihole",
            "dns.name": "pi",
            "dns.url": "https://pi.home.arpa",
            "dns.querylog": "1",
            "dns.interval": "10",
        },
    )
    assert (settings.get("dns.url"), settings.get("dns.name"), settings.get("dns.querylog")) == (
        "https://pi.home.arpa",
        "pi",
        True,
    )
    assert settings.get("dns.verify_tls") is False, "an unticked switch is off"
    page = text(client.get("/settings"))
    assert 'id="dns"' in page and "Not tested" in page and "DNS query log" in page and "Every 10 min" in page
    client.post("/settings/dns/test")
    assert settings.state("dns.last_test")["message"] == "Pi-hole v6.1.4, FTL v6.2.3"
    assert "Connected" in text(client.get("/settings"))


def test_the_api_and_the_cli_sync_the_dns_server(app, con, settings, servers, inv, pi, monkeypatch, tmp_path, capsys):
    from conftest import PASSWORD
    from test_api import token

    from ip_manager import auth

    user = auth.Users(con).add("admin", PASSWORD, "admin")
    h = token(con, user)
    web = app.test_client()
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"})
    assert web.get("/api/v1/sync/preview?target=bind", headers=h).status_code == 400
    preview = web.get("/api/v1/sync/preview?target=dns", headers=h).get_json()
    assert [c["new"]["name"] for c in preview["changes"]] == ["nas.home.arpa"]
    run = web.post("/api/v1/sync/apply?target=dns", json={"fingerprint": preview["fingerprint"]}, headers=h).get_json()
    assert run["run"]["target"] == "dns" and run["run"]["result"] == "applied"
    assert web.get("/api/v1/sync/pending?target=dns", headers=h).get_json()["changes"] == []
    assert len(web.get("/api/v1/sync/pending", headers=h).get_json()["changes"]) == 1

    monkeypatch.setenv("IPM_CONFIG", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("IPM_DATA_DIR", str(tmp_path))
    (tmp_path / "none.yaml").write_text("{}\n")
    monkeypatch.setattr(dns_mod, "make_dns_adapter", lambda s: PiholeAdapter(pi, Owned(s, "pi")))
    assert cli.main(["sync", "preview", "--dns"]) == 0
    assert capsys.readouterr().out == "0 change(s)\n"
