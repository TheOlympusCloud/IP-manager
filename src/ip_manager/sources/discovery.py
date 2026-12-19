"""mDNS and SSDP: what devices say about themselves on the local network.

A listener inside ``ip-manager serve`` joins the mDNS (224.0.0.251:5353) and SSDP
(239.255.255.250:1900) multicast groups and only listens; it never asks. From mDNS answers it keeps
each device's .local name, the friendly name of a service it offers ("Living Room TV") and a model;
from an SSDP announcement it reads the device's UPnP description (friendly name, maker, model),
fetched once in a while from the address the announcement came from. It writes what it heard to the
``announcements`` table every ``FLUSH`` seconds.

That enriches inbox items and host pages, matched by IPv4 address, and the ``discovery`` source
turns devices that nothing else reports into inbox items. Multicast stays on its own network
segment, so only devices on the app host's VLAN are heard, unless a reflector repeats them; see
docs/import-sources.md.
"""

from __future__ import annotations

import html
import http.client
import ipaddress
import logging
import re
import select
import socket
import sqlite3
import struct
import threading
import time
import urllib.parse
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from .. import db, http_client
from .. import validation as val
from ..config import Config
from ..db import Settings
from . import Device, Report, Source, SourceError

log = logging.getLogger(__name__)
NAME = "discovery"  # the source's key in SOURCES
STATE = "discovery.listener"  # settings state: {"ok", "error", "at"} from the listener
MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
FLUSH = 30  # seconds between writes to the database and checks of the setting
STALE = timedelta(minutes=5)  # a listener state older than this means the listener is not running
FORGET_AFTER = timedelta(days=7)  # a device not heard for this long is dropped
FETCH_EVERY = 6 * 3600  # seconds before a device's UPnP description is read again
FETCH_TIMEOUT = 3
MAX_DESCRIPTION = 64 * 1024
MAX_TRACKED = 1024  # devices kept in memory between writes; more are not tracked (a flood)
MODEL_KEYS = ("md", "ty", "model", "usb_mdl", "product")  # TXT keys that name a model, best first
VIA = {"mdns": "mDNS", "ssdp": "SSDP"}


def _usable(ip: str) -> bool:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)


def _name(data: bytes, i: int) -> tuple[tuple[str, ...], int]:
    """The DNS name at ``i`` as labels, and where the record goes on. Raises IndexError or ValueError."""
    labels: list[str] = []
    end = None
    for _ in range(128):  # bounds both the labels and the compression pointer hops
        n = data[i]
        if n == 0:
            return tuple(labels), end if end is not None else i + 1
        if n >= 0xC0:
            end = i + 2 if end is None else end
            i = ((n & 0x3F) << 8) | data[i + 1]
        elif n > 63:
            raise ValueError("unknown label type")
        else:
            labels.append(data[i + 1 : i + 1 + n].decode("utf-8", "replace"))
            i += 1 + n
    raise ValueError("name too long")


def _txt(rdata: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    i = 0
    while i < len(rdata):
        n = rdata[i]
        key, _, value = rdata[i + 1 : i + 1 + n].decode("utf-8", "replace").partition("=")
        out.setdefault(key.lower(), value)
        i += 1 + n
    return out


def parse_mdns(data: bytes, hosts: dict[str, str]) -> dict[str, dict[str, str]]:
    """What one mDNS answer says, by IPv4 address: ``host`` (its .local name), ``name`` (the friendly
    name of a service it offers) and ``model``. A service belongs to the address its SRV target has,
    in this packet or an earlier one (``hosts``, .local name: address, which this updates), or else
    to the packet's only address. Never to the sender: a reflector sends other devices' answers.
    A query, a goodbye or a malformed packet says nothing: {}."""
    try:
        _, flags, qd, an, ns, ar = struct.unpack_from("!6H", data)
        if not flags & 0x8000:
            return {}
        i = 12
        for _ in range(qd):
            i = _name(data, i)[1] + 4
        a: dict[str, str] = {}
        srv: dict[tuple[str, ...], str] = {}
        txt: dict[tuple[str, ...], dict[str, str]] = {}
        for _ in range(an + ns + ar):
            name, i = _name(data, i)
            rtype, _, ttl, size = struct.unpack_from("!HHIH", data, i)
            start, i = i + 10, i + 10 + size
            if i > len(data):
                raise ValueError("record past the end")
            if ttl == 0:
                continue  # a goodbye
            if rtype == 1 and size == 4:
                a[".".join(name).lower()] = socket.inet_ntoa(data[start:i])
            elif rtype == 33 and size > 6:
                srv[name] = ".".join(_name(data, start + 6)[0]).lower()
            elif rtype == 16:
                txt[name] = _txt(data[start:i])
    except (IndexError, ValueError, struct.error, OSError):
        return {}
    hosts.update(a)
    out: dict[str, dict[str, str]] = {}
    for host, ip in a.items():
        out.setdefault(ip, {"host": "", "name": "", "model": ""})["host"] = host.removesuffix(".local")
    only = next(iter(a.values())) if len(set(a.values())) == 1 else None
    # A service whose TXT has a friendly name (fn) beats one known only by its instance name.
    for inst in sorted([*srv, *(k for k in txt if k not in srv)], key=lambda k: "fn" not in txt.get(k, {})):
        ip = hosts.get(srv.get(inst, "")) or only
        if not ip:
            continue
        t = txt.get(inst, {})
        e = out.setdefault(ip, {"host": "", "name": "", "model": ""})
        e["name"] = e["name"] or t.get("fn") or (inst[0] if len(inst) >= 4 else "")
        e["model"] = e["model"] or next((t[k].strip("()") for k in MODEL_KEYS if t.get(k, "").strip("()")), "")
    return {ip: e for ip, e in out.items() if _usable(ip)}


def parse_ssdp(data: bytes) -> str:
    """The LOCATION of an SSDP alive announcement or search answer, or ""."""
    lines = data.decode("latin-1").splitlines()
    if not lines:
        return ""
    first = lines[0].upper()
    head = {k.strip().lower(): v.strip() for k, sep, v in (x.partition(":") for x in lines[1:]) if sep}
    alive = first.startswith("NOTIFY ") and head.get("nts", "").lower() == "ssdp:alive"
    return head.get("location", "") if alive or first.startswith("HTTP/1.1 200") else ""


def parse_description(text: str) -> tuple[str, str]:
    """The friendly name and the model ("maker model") in a UPnP device description. The first match
    is the root device's. Read with patterns, not an XML parser, so entity tricks do nothing."""

    def tag(name: str) -> str:
        m = re.search(rf"<{name}>([^<]{{1,200}})</{name}>", text)
        return html.unescape(m.group(1)).strip() if m else ""

    maker, model = tag("manufacturer"), tag("modelName")
    if maker and model and not model.lower().startswith(maker.lower().split()[0]):
        model = f"{maker} {model}"
    return tag("friendlyName"), model or maker


def _fetch(url: str) -> str:
    # The caller allows only http:// on the address the announcement came from; no redirects.
    with http_client.opener().open(url, timeout=FETCH_TIMEOUT) as r:
        return r.read(MAX_DESCRIPTION).decode("utf-8", "replace")


class Listener:
    """What the listener heard since its last write, by IPv4 address."""

    def __init__(self, fetch: Callable[[str], str] = _fetch):
        self.fetch = fetch
        self.heard: dict[str, dict] = {}
        self.hosts: dict[str, str] = {}  # .local name: address, from earlier mDNS answers
        self.fetched: dict[str, float] = {}  # address: when its description was last read

    def _merge(self, ip: str, info: dict[str, str], via: str) -> None:
        if ip not in self.heard and len(self.heard) >= MAX_TRACKED:
            return
        e = self.heard.setdefault(ip, {"host": "", "name": "", "model": "", "via": set()})
        for k in ("host", "name", "model"):
            e[k] = (info.get(k) or e[k])[:100]
        e["via"].add(via)

    def mdns(self, data: bytes) -> None:
        if len(self.hosts) > MAX_TRACKED:
            self.hosts.clear()  # shortcut: forgets every name, not the oldest; fine for a home network
        for ip, info in parse_mdns(data, self.hosts).items():
            self._merge(ip, info, "mdns")

    def ssdp(self, data: bytes, src: str, now: float) -> None:
        p = urllib.parse.urlsplit(parse_ssdp(data))
        # Only from the device that announced it: a packet must not make the app fetch any other address.
        if p.scheme != "http" or p.hostname != src or not _usable(src):
            return
        if now - self.fetched.get(src, -FETCH_EVERY) < FETCH_EVERY:
            return
        if len(self.fetched) >= MAX_TRACKED:
            self.fetched.clear()
        self.fetched[src] = now
        try:
            name, model = parse_description(self.fetch(p.geturl()))
        except (OSError, ValueError, http.client.HTTPException):
            return
        if name or model:
            self._merge(src, {"name": name, "model": model}, "ssdp")

    def flush(self, con, at: datetime) -> None:
        """Write what was heard and forget devices not heard for ``FORGET_AFTER``."""
        ts = at.isoformat(timespec="seconds")
        with con:
            for ip, e in self.heard.items():
                con.execute(
                    "INSERT INTO announcements (ip, host, name, model, via, last_heard) VALUES (?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT (ip) DO UPDATE SET host = COALESCE(NULLIF(excluded.host, ''), host),"
                    " name = COALESCE(NULLIF(excluded.name, ''), name),"
                    " model = COALESCE(NULLIF(excluded.model, ''), model),"
                    " via = excluded.via, last_heard = excluded.last_heard",
                    (ip, e["host"], e["name"], e["model"], ",".join(sorted(e["via"])), ts),
                )
            con.execute(
                "DELETE FROM announcements WHERE last_heard < ?", ((at - FORGET_AFTER).isoformat(timespec="seconds"),)
            )
        self.heard.clear()


def _since() -> str:
    return (datetime.now(UTC) - FORGET_AFTER).isoformat(timespec="seconds")


def heard(con) -> dict[str, dict]:
    """What devices announced about themselves lately, by IPv4 address: host, name, model, via."""
    return {r["ip"]: dict(r) for r in con.execute("SELECT * FROM announcements WHERE last_heard >= ?", (_since(),))}


def announced(con, ip: str) -> dict | None:
    """What the device at ``ip`` announced lately, or None."""
    row = con.execute("SELECT * FROM announcements WHERE ip = ? AND last_heard >= ?", (ip, _since())).fetchone()
    return dict(row) if row else None


def via_label(via: str) -> str:
    """How it was heard, as stored ("mdns,ssdp"), for people: "mDNS and SSDP"."""
    return " and ".join(VIA.get(v, v) for v in via.split(",") if v)


def describe(a: dict) -> str:
    """The model and how it was heard, such as "Chromecast Ultra · mDNS"."""
    return " · ".join(x for x in (a["model"], via_label(a["via"])) if x)


def _socket(group: str, port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        # Shared with avahi-daemon or minissdpd, if they run on this host too.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind((group, port))
        # The group on the interface the kernel picks for it: the one of the default route.
        mreq = struct.pack("=4sl", socket.inet_aton(group), socket.INADDR_ANY)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    except OSError:
        s.close()
        raise
    return s


def open_sockets() -> list[socket.socket]:
    """The mDNS socket, then the SSDP one, joined on the interface of the default route."""
    mdns = _socket(*MDNS)
    try:
        return [mdns, _socket(*SSDP)]
    except OSError:
        mdns.close()
        raise


def run_listener(
    config: Config,
    stop: threading.Event,
    tick: float = 1.0,
    every: float = FLUSH,
    opener: Callable[[], list[socket.socket]] = open_sockets,
    listener: Listener | None = None,
) -> None:
    """Listen while ``discovery.enabled`` is on, writing what was heard every ``every`` seconds, until
    ``stop`` is set. Turning it off closes the sockets and forgets what was heard."""
    con = db.connect(config.database)
    listener = listener or Listener()
    socks: list[socket.socket] = []
    check = 0.0
    try:
        while not stop.is_set():
            try:
                now = time.monotonic()
                if now >= check:
                    check = now + every
                    socks = _check(con, config, listener, socks, opener)
                if not socks:
                    stop.wait(tick)
                    continue
                for s in select.select(socks, [], [], tick)[0]:
                    data, (src, _) = s.recvfrom(9000)
                    if s is socks[0]:
                        listener.mdns(data)
                    else:
                        listener.ssdp(data, src, now)
            except Exception as e:  # record it, so Settings does not keep showing "Listening"
                log.exception("The mDNS/SSDP listener failed")
                try:
                    error = {"ok": False, "error": f"Unexpected error: {e}", "at": db.now()}
                    Settings(con, config).set_state(STATE, error)
                except sqlite3.Error:
                    pass  # the database itself fails; the next check tries again
                stop.wait(tick)
    finally:
        for s in socks:
            s.close()
        con.close()


def _check(con, config: Config, listener: Listener, socks: list, opener) -> list[socket.socket]:
    """Write what was heard, then open or close the sockets to match the setting. Returns the sockets."""
    settings = Settings(con, config)
    if socks:
        listener.flush(con, datetime.now(UTC))
    if not settings.get("discovery.enabled"):
        if socks:
            for s in socks:
                s.close()
            listener.heard.clear()
            with con:
                con.execute("DELETE FROM announcements")
        if settings.state(STATE) is not None:
            settings.set_state(STATE, None)
        return []
    if not socks:
        try:
            socks = opener()
        except OSError as e:
            error = f"The listener cannot open UDP ports 5353 and 1900 on this host: {e.strerror or e}"
            settings.set_state(STATE, {"ok": False, "error": error, "at": db.now()})
            return []
    settings.set_state(STATE, {"ok": True, "at": db.now()})
    return socks


def start_listener(config: Config) -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=run_listener, args=(config, stop), name="ipm-discovery", daemon=True).start()
    return stop


class DiscoverySource(Source):
    """Devices that announced themselves and that no host and no other source has: say, a printer
    with a static address. Devices other sources report get the names and models in the inbox."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def scan(self) -> Report:
        state = self.settings.state(STATE)
        if not state:
            raise SourceError(
                "The listener is not running. It runs inside ip-manager serve and starts within a minute."
            )
        if not state["ok"]:
            raise SourceError(state["error"])
        if datetime.now(UTC) - datetime.fromisoformat(state["at"]) > STALE:
            raise SourceError("The listener stopped writing what it hears. Is ip-manager serve running?")
        con = self.settings.con
        known = {
            r[0]
            for r in con.execute(
                "SELECT ip FROM hosts UNION SELECT ip FROM discoveries WHERE source != ? AND ip != ''", (NAME,)
            )
        }
        nets = [val.network(s) for s in con.execute("SELECT cidr FROM subnets")]
        out = []
        for ip, a in heard(con).items():
            # Only addresses in a subnet: one could be made up by anyone sending multicast.
            if ip in known or not any(ipaddress.IPv4Address(ip) in n for n in nets):
                continue
            out.append(Device(ip, ip=ip, name=a["name"] or a["host"], label=describe(a)))
        return Report(out)
