import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import make_config

from ip_manager import db, devices
from ip_manager.inbox import Inbox
from ip_manager.sources import Device, Report, SourceError, secret
from ip_manager.sources.tailscale import TailscaleAPI, TailscaleSource, check_tailnet

KEY = "tskey-api-k123456CNTRL-abcdefghijklmnop"
DEVICES = [
    {
        "id": "92960230385",
        "nodeId": "n292kg92CNTRL",
        "name": "pablo-laptop.tail1234.ts.net",
        "hostname": "Pablos-MacBook",
        "os": "macOS",
        "addresses": ["100.101.102.103", "fd7a:115c:a1e0::1"],
        "authorized": True,
    },
    {
        "id": "57720230385",
        "nodeId": "nT8kg92CNTRL",
        "name": "",
        "hostname": "pixel-8",
        "os": "android",
        "addresses": ["fd7a:115c:a1e0::2", "100.101.7.8"],
        "authorized": False,
    },
    {"id": "1", "nodeId": "nShared", "name": "friend.other.ts.net", "addresses": ["100.90.0.1"], "isExternal": True},
]


class FakeAPI:
    def __init__(self, devices):
        self._devices = devices

    def devices(self):
        if isinstance(self._devices, Exception):
            raise self._devices
        return self._devices


def test_scan_lists_each_device_with_its_tailnet_addresses():
    assert TailscaleSource(FakeAPI(DEVICES)).scan() == Report(
        [
            Device(
                "n292kg92CNTRL",
                ip="100.101.102.103",
                name="pablo-laptop",
                label="Tailscale · macOS",
                ipv6="fd7a:115c:a1e0::1",
            ),
            Device(
                "nT8kg92CNTRL",
                ip="100.101.7.8",
                name="pixel-8",
                label="Tailscale · android · not authorized",
                ipv6="fd7a:115c:a1e0::2",
            ),
        ]
    )


@pytest.mark.parametrize("bad", [[{"addresses": ["100.1.2.3"]}], [{"id": "1", "addresses": ["nope"]}], [None]])
def test_an_unexpected_answer_fails_the_scan(bad):
    with pytest.raises(SourceError, match="unexpected answer"):
        TailscaleSource(FakeAPI(bad)).scan()


def test_tailnet_names():
    assert check_tailnet("-") is None and check_tailnet("example.com") is None
    assert check_tailnet("user@gmail.com") is None
    assert check_tailnet("") and check_tailnet("a/b") and check_tailnet("x y")


def test_the_key_comes_from_the_environment_or_a_file(tmp_path, con):
    s = db.Settings(con, make_config(tmp_path))
    with pytest.raises(SourceError, match="No Tailscale API key: put it in .*tailscale-api-key"):
        TailscaleSource.from_settings(s, env={})
    assert TailscaleSource.from_settings(s, env={"IPM_TAILSCALE_API_KEY": KEY}).api.headers["Authorization"] == (
        f"Bearer {KEY}"
    )
    (tmp_path / "tailscale-api-key").write_text(KEY + "\n")
    api = TailscaleSource.from_settings(s, env={}).api
    assert api.url == "https://api.tailscale.com/api/v2/tailnet/-/devices"
    (tmp_path / "tailscale-api-key").write_text("tskey with\r\nInjected: header")
    with pytest.raises(SourceError, match="unexpected characters"):
        TailscaleSource.from_settings(s, env={})


def test_secret_is_empty_when_nothing_is_set(tmp_path, con):
    s = db.Settings(con, make_config(tmp_path))
    assert secret(s, "docker.token_file", "docker-token", "IPM_DOCKER_TOKEN", env={}) == (
        "",
        tmp_path / "docker-token",
    )


class Tailscale(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        Tailscale.seen.append((self.path, self.headers.get("Authorization")))
        if self.headers.get("Authorization") != f"Bearer {KEY}":
            return self._send(401, b'{"message":"API token invalid"}')
        if self.path == "/api/v2/tailnet/example.com/devices":
            return self._send(200, json.dumps({"devices": DEVICES[:1]}).encode())
        self.send_response(302)
        self.send_header("Location", "/api/v2/tailnet/example.com/devices")
        self.end_headers()
        return None

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def api_base():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Tailscale)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Tailscale.seen = []
    yield f"http://127.0.0.1:{server.server_port}/api/v2"
    server.shutdown()


def test_api_sends_the_key_and_never_follows_a_redirect(api_base):
    assert [d["nodeId"] for d in TailscaleAPI(KEY, "example.com", base=api_base).devices()] == ["n292kg92CNTRL"]
    with pytest.raises(SourceError, match="401 Unauthorized .check the API key"):
        TailscaleAPI("tskey-api-wrong-key", "example.com", base=api_base).devices()
    with pytest.raises(SourceError, match="302"):
        TailscaleAPI(KEY, "-", base=api_base).devices()
    assert len(Tailscale.seen) == 3  # the redirect was not followed


def test_an_approved_device_is_linked_and_its_removal_flagged(con, inv):
    subnet, problems = inv.save_subnet({"name": "Tailnet", "cidr": "100.101.0.0/16"})
    assert subnet, problems
    ib = Inbox(con)
    report = TailscaleSource(FakeAPI(DEVICES)).scan()
    ib.record("tailscale", report)
    laptop = next(d for d in ib.pending(devices.BUNDLED) if d["name"] == "pablo-laptop")
    assert (laptop["suggestion"]["ip"], laptop["suggestion"]["tags"]) == ("100.101.102.103", "vpn")
    host, problems = ib.approve(laptop["id"], laptop["suggestion"])
    assert host, problems
    ib.record("tailscale", report)
    assert [d["name"] for d in ib.pending(devices.BUNDLED)] == ["pixel-8"]
    ib.record("tailscale", Report(report.devices[1:]))
    assert inv.host(host["id"])["missing_since"]
