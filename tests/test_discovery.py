import random
import socket
import sqlite3
import struct
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest

from ip_manager import db, devices
from ip_manager.inbox import Inbox
from ip_manager.sources import Device, Report, SourceError
from ip_manager.sources import discovery as disc
from ip_manager.sources.discovery import DiscoverySource, Listener, parse_description, parse_mdns, parse_ssdp


def name(*labels: str) -> bytes:
    return b"".join(bytes([len(x.encode())]) + x.encode() for x in labels) + b"\0"


def rr(owner: bytes, rtype: int, rdata: bytes, ttl: int = 120) -> bytes:
    return owner + struct.pack("!HHIH", rtype, 0x8001, ttl, len(rdata)) + rdata


def txt(**kv: str) -> bytes:
    return b"".join(bytes([len(x)]) + x for x in (f"{k}={v}".encode() for k, v in kv.items()))


def srv(target: bytes, port: int = 8009) -> bytes:
    return struct.pack("!HHH", 0, 0, port) + target


def a(ip: str) -> bytes:
    return socket.inet_aton(ip)


def packet(*records: bytes, flags: int = 0x8400, questions: tuple[bytes, ...] = ()) -> bytes:
    head = struct.pack("!6H", 0, flags, len(questions), len(records), 0, 0)
    return head + b"".join(q + b"\0\x0c\0\x01" for q in questions) + b"".join(records)


CAST = name("Chromecast-Ultra-0f1e2d", "_googlecast", "_tcp", "local")
CHROMECAST = packet(
    rr(name("_googlecast", "_tcp", "local"), 12, CAST),
    rr(CAST, 33, srv(name("0f1e2d-cast", "local"))),
    rr(CAST, 16, txt(id="0f1e2d", md="Chromecast Ultra", fn="Living Room TV")),
    rr(name("0f1e2d-cast", "local"), 1, a("10.0.10.60")),
)
PRINTER_NAME = name("HP LaserJet M110w (5C2A1B)", "_ipp", "_tcp", "local")
PRINTER = packet(  # no SRV: the packet's only address is the printer's
    rr(PRINTER_NAME, 16, txt(ty="HP LaserJet M110w", product="(HP LaserJet M110w)")),
    rr(name("NPI5C2A1B", "local"), 1, a("10.0.10.70")),
)


def test_mdns_answer_gives_host_name_friendly_name_and_model():
    assert parse_mdns(CHROMECAST, {}) == {
        "10.0.10.60": {"host": "0f1e2d-cast", "name": "Living Room TV", "model": "Chromecast Ultra"}
    }
    assert parse_mdns(PRINTER, {}) == {
        "10.0.10.70": {"host": "npi5c2a1b", "name": "HP LaserJet M110w (5C2A1B)", "model": "HP LaserJet M110w"}
    }


def test_compression_pointers_are_followed():
    head = struct.pack("!6H", 0, 0x8400, 0, 2, 0, 0)
    first = rr(CAST, 16, txt(fn="Kitchen speaker", md="Nest Mini"))
    host_at = len(head) + len(first) + 2 + 10 + 6  # the SRV target, inside the second record
    second = rr(b"\xc0\x0c", 33, srv(name("speaker", "local")))  # its owner: a pointer to the TXT owner
    third = rr(bytes([0xC0, host_at]), 1, a("10.0.10.61"))
    data = struct.pack("!6H", 0, 0x8400, 0, 3, 0, 0) + first + second + third
    assert parse_mdns(data, {}) == {"10.0.10.61": {"host": "speaker", "name": "Kitchen speaker", "model": "Nest Mini"}}


def test_a_service_finds_its_address_from_an_earlier_answer_never_the_sender():
    hosts: dict[str, str] = {}
    parse_mdns(packet(rr(name("0f1e2d-cast", "local"), 1, a("10.0.40.60"))), hosts)
    # What a reflector sends: two devices' records; the service names its host, not one of them
    reflected = packet(
        rr(CAST, 33, srv(name("0f1e2d-cast", "local"))),
        rr(CAST, 16, txt(fn="Bedroom TV")),
        rr(name("tv-a", "local"), 1, a("10.0.40.61")),
        rr(name("tv-b", "local"), 1, a("10.0.40.62")),
        rr(name("Unrelated", "_airplay", "_tcp", "local"), 16, txt(model="AppleTV6,2")),
    )
    got = parse_mdns(reflected, hosts)
    assert got["10.0.40.60"] == {"host": "", "name": "Bedroom TV", "model": ""}
    assert got["10.0.40.61"]["name"] == got["10.0.40.62"]["name"] == ""  # the AirPlay TXT has no owner
    assert hosts["tv-a.local"] == "10.0.40.61"


@pytest.mark.parametrize(
    "data",
    [
        packet(rr(name("x", "local"), 1, a("10.0.10.9")), flags=0),  # a query
        packet(rr(name("x", "local"), 1, a("10.0.10.9"), ttl=0)),  # a goodbye
        packet(rr(name("x", "local"), 1, a("169.254.1.1"))),  # link-local
        CHROMECAST[:-3],  # cut short
        struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c",  # a pointer to itself
        struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + b"\x80abc",  # a reserved label type
        b"",
    ],
)
def test_queries_goodbyes_and_broken_packets_say_nothing(data):
    assert parse_mdns(data, {}) == {}


def test_random_bytes_never_raise():
    rnd = random.Random(7)  # noqa: S311  a fixed seed, so a failure can be replayed
    for _ in range(2000):
        data = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 80)))
        parse_mdns(struct.pack("!2H", 0, 0x8400) + data, {})
        parse_ssdp(data)


def test_ssdp_announcements_and_answers_give_their_location():
    alive = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNTS: ssdp:alive\r\nLOCATION: http://10.0.10.80:1400/xml/device_description.xml\r\n\r\n"
    assert parse_ssdp(alive) == "http://10.0.10.80:1400/xml/device_description.xml"
    assert parse_ssdp(b"HTTP/1.1 200 OK\r\nLocation: http://10.0.10.81/d.xml\r\n\r\n") == "http://10.0.10.81/d.xml"
    assert parse_ssdp(alive.replace(b"ssdp:alive", b"ssdp:byebye")) == ""
    assert parse_ssdp(b"M-SEARCH * HTTP/1.1\r\nLOCATION: http://10.0.10.9/\r\n\r\n") == ""


DESCRIPTION = """<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>
<root><device><friendlyName>Living Room &amp; Kitchen</friendlyName><manufacturer>Sonos, Inc.</manufacturer>
<modelName>Era 100</modelName><deviceList><device><friendlyName>Inner</friendlyName></device></deviceList>
</device></root>"""


def test_upnp_description():
    assert parse_description(DESCRIPTION) == ("Living Room & Kitchen", "Sonos, Inc. Era 100")
    assert parse_description("<modelName>Sonos Era 100</modelName><manufacturer>Sonos</manufacturer>") == (
        "",
        "Sonos Era 100",
    )
    assert parse_description("<friendlyName>&lol2;</friendlyName>") == ("&lol2;", "")  # no entity expansion


def alive(location: str) -> bytes:
    return f"NOTIFY * HTTP/1.1\r\nNTS: ssdp:alive\r\nLOCATION: {location}\r\n\r\n".encode()


def test_descriptions_are_fetched_only_from_the_sender_and_not_too_often():
    fetched = []
    listener = Listener(fetch=lambda url: fetched.append(url) or DESCRIPTION)
    listener.ssdp(alive("http://10.0.10.80:1400/d.xml"), "10.0.10.80", 100.0)
    listener.ssdp(alive("http://10.0.10.80:1400/d.xml"), "10.0.10.80", 200.0)  # fetched already
    listener.ssdp(alive("http://192.168.1.1/cgi-bin/reboot"), "10.0.10.99", 300.0)  # another address
    listener.ssdp(alive("https://10.0.10.82/d.xml"), "10.0.10.82", 300.0)
    listener.ssdp(alive("http://127.0.0.1/d.xml"), "127.0.0.1", 300.0)
    assert fetched == ["http://10.0.10.80:1400/d.xml"]
    assert listener.heard["10.0.10.80"] == {
        "host": "",
        "name": "Living Room & Kitchen",
        "model": "Sonos, Inc. Era 100",
        "via": {"ssdp"},
    }
    listener.ssdp(alive("http://10.0.10.80:1400/d.xml"), "10.0.10.80", 100.0 + disc.FETCH_EVERY)
    assert len(fetched) == 2


def test_a_failed_fetch_is_ignored():
    def fail(url):
        raise OSError("connection refused")

    listener = Listener(fetch=fail)
    listener.ssdp(alive("http://10.0.10.80/d.xml"), "10.0.10.80", 1.0)
    assert listener.heard == {}


def test_flush_writes_merges_and_forgets(con):
    listener = Listener()
    listener.mdns(CHROMECAST)
    listener.flush(con, datetime.now(UTC) - timedelta(days=8))
    listener.mdns(PRINTER)
    listener.mdns(packet(rr(name("0f1e2d-cast", "local"), 1, a("10.0.10.60"))))  # no name this time
    listener.flush(con, datetime.now(UTC))
    heard = disc.heard(con)
    assert set(heard) == {"10.0.10.60", "10.0.10.70"}
    assert (heard["10.0.10.60"]["name"], heard["10.0.10.60"]["model"]) == ("Living Room TV", "Chromecast Ultra")
    assert disc.describe(heard["10.0.10.70"]) == "HP LaserJet M110w · mDNS"
    assert disc.via_label("mdns,ssdp") == "mDNS and SSDP" and disc.describe({"model": "", "via": ""}) == ""
    listener.heard = {"10.0.10.71": {"host": "old", "name": "", "model": "", "via": {"mdns"}}}
    listener.flush(con, datetime.now(UTC) - timedelta(days=8))  # heard long ago
    assert "10.0.10.71" not in disc.heard(con)
    listener.flush(con, datetime.now(UTC))
    assert con.execute("SELECT COUNT(*) FROM announcements").fetchone()[0] == 2  # deleted


def test_memory_is_bounded(monkeypatch):
    monkeypatch.setattr(disc, "MAX_TRACKED", 2)
    listener = Listener()
    for i in range(5):
        listener.mdns(packet(rr(name(f"d{i}", "local"), 1, a(f"10.0.10.{i + 1}"))))
    assert len(listener.heard) == 2


def local_sockets():
    socks = []
    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        socks.append(s)
    return socks


def wait_for(check, seconds=5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


def test_the_listener_follows_the_setting_and_writes_what_it_hears(con, config, settings):
    opened = []

    def opener():
        opened.append(local_sockets())
        return opened[-1]

    stop = threading.Event()
    listener = Listener(fetch=lambda url: "<friendlyName>Hall speaker</friendlyName>")
    t = threading.Thread(target=disc.run_listener, args=(config, stop, 0.01, 0.05, opener, listener), daemon=True)
    t.start()
    try:
        time.sleep(0.15)
        assert opened == [] and settings.state(disc.STATE) is None  # off by default: nothing listens
        settings.set("discovery.enabled", True)
        assert wait_for(lambda: opened)
        mdns, ssdp = opened[0]
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.sendto(CHROMECAST, mdns.getsockname())
        port = sender.getsockname()[1]
        sender.sendto(alive(f"http://127.0.0.2:{port}/d.xml"), ssdp.getsockname())  # not the sender's address
        assert wait_for(lambda: "10.0.10.60" in disc.heard(con))
        assert settings.state(disc.STATE)["ok"]
        settings.set("discovery.enabled", False)
        assert wait_for(lambda: settings.state(disc.STATE) is None)
        assert disc.heard(con) == {} and mdns.fileno() == -1  # closed, and what was heard is forgotten
    finally:
        stop.set()
        t.join(5)


def test_a_port_that_cannot_be_opened_is_reported(con, config, settings):
    def opener():
        raise OSError(98, "Address already in use")

    settings.set("discovery.enabled", True)
    stop = threading.Event()
    t = threading.Thread(target=disc.run_listener, args=(config, stop, 0.01, 0.05, opener), daemon=True)
    t.start()
    try:
        assert wait_for(lambda: settings.state(disc.STATE))
    finally:
        stop.set()
        t.join(5)
    with pytest.raises(SourceError, match="cannot open UDP ports 5353 and 1900.*Address already in use"):
        DiscoverySource(settings).scan()


def test_a_listener_that_fails_says_so_instead_of_listening(con, config, settings):
    class Broken(Listener):
        def flush(self, con, at):
            raise sqlite3.OperationalError("database is locked")

    settings.set("discovery.enabled", True)
    stop = threading.Event()
    t = threading.Thread(
        target=disc.run_listener, args=(config, stop, 0.01, 0.05, local_sockets, Broken()), daemon=True
    )
    t.start()
    try:
        assert wait_for(lambda: (settings.state(disc.STATE) or {}).get("ok") is False)
    finally:
        stop.set()
        t.join(5)
    with pytest.raises(SourceError, match="Unexpected error: database is locked"):
        DiscoverySource(settings).scan()


def test_the_multicast_sockets_open_on_this_host():
    try:
        socks = disc.open_sockets()
    except OSError as e:  # no multicast route in this sandbox
        pytest.skip(str(e))
    assert [s.getsockname() for s in socks] == [disc.MDNS, disc.SSDP]
    for s in socks:
        s.close()


def heard_now(con, *packets):
    listener = Listener()
    for p in packets:
        listener.mdns(p)
    listener.flush(con, datetime.now(UTC))


def test_scan_needs_a_running_listener(con, settings):
    with pytest.raises(SourceError, match="not running"):
        DiscoverySource(settings).scan()
    settings.set_state(disc.STATE, {"ok": True, "at": (datetime.now(UTC) - timedelta(minutes=10)).isoformat()})
    with pytest.raises(SourceError, match="stopped"):
        DiscoverySource(settings).scan()


def test_scan_reports_devices_nothing_else_knows(con, settings, inv, servers):
    settings.set_state(disc.STATE, {"ok": True, "at": db.now()})
    outside = packet(rr(name("far", "local"), 1, a("192.168.99.5")))
    heard_now(con, CHROMECAST, PRINTER, outside, packet(rr(name("nas", "local"), 1, a("10.0.10.10"))))
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"})
    Inbox(con).record("lease", Report([Device("aa:bb:cc:00:00:60", "aa:bb:cc:00:00:60", "10.0.10.60", dhcp=True)]))
    assert DiscoverySource(settings).scan() == Report(
        [Device("10.0.10.70", ip="10.0.10.70", name="HP LaserJet M110w (5C2A1B)", label="HP LaserJet M110w · mDNS")]
    )


def test_inbox_items_take_the_announced_name_model_and_type(con, servers):
    heard_now(con, CHROMECAST)
    Inbox(con).record("lease", Report([Device("aa:bb:cc:00:00:60", "aa:bb:cc:00:00:60", "10.0.10.60", dhcp=True)]))
    [d] = Inbox(con).pending(devices.BUNDLED)
    assert (d["name"], d["announced"]["model"], d["kind"]) == ("Living Room TV", "Chromecast Ultra", "media")
    assert d["suggestion"]["hostname"] == "living-room-tv"


def test_pages_show_what_a_device_announced(client, con, inv, servers):
    heard_now(con, CHROMECAST)
    Inbox(con).record("lease", Report([Device("aa:bb:cc:00:00:60", "aa:bb:cc:00:00:60", "10.0.10.60", dhcp=True)]))
    page = client.get("/inbox").get_data(as_text=True)
    assert "Announces itself as <b" in page and "Chromecast Ultra" in page and "over mDNS" in page
    h, problems = inv.save_host({"hostname": "tv", "subnet_id": servers["id"], "ip": "10.0.10.60", "type": "static"})
    assert h, problems
    page = client.get(f"/hosts/{h['id']}").get_data(as_text=True)
    assert "<dt>Announces itself as</dt><dd>Living Room TV" in page


def test_the_api_lists_what_a_device_announced(client, con, servers):
    heard_now(con, CHROMECAST)
    Inbox(con).record("lease", Report([Device("aa:bb:cc:00:00:60", "aa:bb:cc:00:00:60", "10.0.10.60", dhcp=True)]))
    [d] = client.c.get("/api/v1/inbox").get_json()["devices"]
    assert d["announced"] == {
        "name": "Living Room TV",
        "host": "0f1e2d-cast",
        "model": "Chromecast Ultra",
        "via": "mdns",
    }
    assert d["name"] == "Living Room TV"
