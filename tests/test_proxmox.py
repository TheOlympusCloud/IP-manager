import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import make_config

from ip_manager import db
from ip_manager.sources import Device, SourceError
from ip_manager.sources.proxmox import ProxmoxAPI, ProxmoxSource

GUESTS = [
    {"id": "qemu/101", "type": "qemu", "vmid": 101, "node": "pve1", "name": "media", "status": "running"},
    {"id": "qemu/102", "type": "qemu", "vmid": 102, "node": "pve1", "name": "win11", "status": "stopped"},
    {"id": "qemu/103", "type": "qemu", "vmid": 103, "node": "pve1", "name": "fresh-vm", "status": "running"},
    {"id": "qemu/9000", "type": "qemu", "vmid": 9000, "node": "pve1", "name": "debian-tpl", "template": 1},
    {"id": "lxc/131", "type": "lxc", "vmid": 131, "node": "pve2", "name": "wiki-staging", "status": "running"},
    {"id": "lxc/132", "type": "lxc", "vmid": 132, "node": "pve2", "name": "dns", "status": "running"},
    {"id": "qemu/140", "type": "qemu", "vmid": 140, "node": "pve3", "name": "on-a-dead-node", "status": "unknown"},
    {"id": "storage/pve1/local", "type": "storage", "node": "pve1"},
]
AGENT_101 = {
    "result": [
        {
            "name": "lo",
            "hardware-address": "00:00:00:00:00:00",
            "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}],
        },
        {
            "name": "eth0",
            "hardware-address": "bc:24:11:aa:00:01",
            "ip-addresses": [
                {"ip-address": "fe80::be24:11ff:feaa:1", "ip-address-type": "ipv6"},
                {"ip-address": "169.254.3.3", "ip-address-type": "ipv4"},
                {"ip-address": "10.0.10.21", "ip-address-type": "ipv4"},
            ],
        },
    ]
}
ROUTES = {
    "/cluster/resources?type=vm": GUESTS,
    "/nodes/pve1/qemu/101/config": {
        "agent": "1,fstrim_cloned_disks=1",
        "net1": "virtio=BC:24:11:AA:00:02,bridge=vmbr1",
        "net0": "virtio=BC:24:11:AA:00:01,bridge=vmbr0,tag=10",
    },
    "/nodes/pve1/qemu/101/agent/network-get-interfaces": AGENT_101,
    "/nodes/pve1/qemu/102/config": {"agent": "1", "net0": "model=e1000,macaddr=BC:24:11:AA:00:03,bridge=vmbr0"},
    "/nodes/pve1/qemu/103/config": {"agent": "enabled=1", "net0": "virtio=BC:24:11:AA:00:04,bridge=vmbr0"},
    "/nodes/pve1/qemu/103/agent/network-get-interfaces": SourceError("proxmox: 500 QEMU guest agent is not running"),
    "/nodes/pve2/lxc/131/config": {
        "hostname": "wiki-staging",
        "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:06:64:48,ip=10.0.10.3/24,gw=10.0.10.1,type=veth",
    },
    "/nodes/pve2/lxc/132/config": {"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:00:05,ip=dhcp,type=veth"},
    "/nodes/pve3/qemu/140/config": SourceError("proxmox: 595 No route to host"),
}


class FakeAPI:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, path):
        self.calls.append(path)
        value = self.routes[path]
        if isinstance(value, Exception):
            raise value
        return value


def test_scan_lists_every_guest_with_its_first_nic():
    api = FakeAPI(ROUTES)
    assert ProxmoxSource(api).scan().devices == [
        Device("qemu/101", "bc:24:11:aa:00:01", "10.0.10.21", "media", "VM 101 on pve1"),
        Device("qemu/102", "bc:24:11:aa:00:03", "", "win11", "VM 102 on pve1"),
        Device("qemu/103", "bc:24:11:aa:00:04", "", "fresh-vm", "VM 103 on pve1"),
        Device("lxc/131", "bc:24:11:06:64:48", "10.0.10.3", "wiki-staging", "LXC 131 on pve2"),
        Device("lxc/132", "bc:24:11:aa:00:05", "", "dns", "LXC 132 on pve2", dhcp=True),
        # Its node is down: still listed, so its host is not flagged as removed
        Device("qemu/140", "", "", "on-a-dead-node", "VM 140 on pve3"),
    ]
    # No agent call for a stopped VM, nothing for the template
    assert "/nodes/pve1/qemu/102/agent/network-get-interfaces" not in api.calls
    assert not any("9000" in c for c in api.calls)


def test_scan_reports_the_node_of_every_guest():
    nodes = {"qemu/101": "pve1", "qemu/102": "pve1", "qemu/103": "pve1", "lxc/131": "pve2", "lxc/132": "pve2"}
    assert ProxmoxSource(FakeAPI(ROUTES)).scan().runs_on == nodes | {"qemu/140": "pve3"}


def test_scan_fails_when_the_guest_list_cannot_be_read():
    with pytest.raises(SourceError):
        ProxmoxSource(FakeAPI({"/cluster/resources?type=vm": SourceError("proxmox: 401 Unauthorized")})).scan()


class PVE(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        PVE.seen.append((self.path, self.headers.get("Authorization")))
        if self.path == "/api2/json/cluster/resources?type=vm":
            if self.headers.get("Authorization") != "PVEAPIToken=ipm@pve!scan=0b1c2d3e-aaaa-bbbb-cccc-0123456789ab":
                return self._send(401, b'{"data":null}')
            return self._send(200, json.dumps({"data": GUESTS[:1]}).encode())
        if self.path == "/api2/json/moved":
            self.send_response(302)
            self.send_header("Location", "/api2/json/cluster/resources?type=vm")
            self.end_headers()
            return None
        return self._send(200, b"<html>not json</html>")

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def pve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), PVE)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    PVE.seen = []
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


SECRET = "0b1c2d3e-aaaa-bbbb-cccc-0123456789ab"


def test_api_sends_the_token_and_unwraps_data(pve):
    api = ProxmoxAPI(pve, "ipm@pve!scan", SECRET, timeout=5)
    assert api.get("/cluster/resources?type=vm") == GUESTS[:1]


def test_api_errors_are_source_errors(pve):
    with pytest.raises(SourceError, match="401"):
        ProxmoxAPI(pve, "ipm@pve!scan", "wrong", timeout=5).get("/cluster/resources?type=vm")
    with pytest.raises(SourceError, match="unexpected answer"):
        ProxmoxAPI(pve, "ipm@pve!scan", SECRET, timeout=5).get("/version")
    with pytest.raises(SourceError, match="proxmox: "):
        ProxmoxAPI("http://127.0.0.1:9", "ipm@pve!scan", SECRET, timeout=5).get("/version")


def test_api_never_follows_a_redirect_with_the_token(pve):
    with pytest.raises(SourceError, match="302"):
        ProxmoxAPI(pve, "ipm@pve!scan", SECRET, timeout=5).get("/moved")
    assert [p for p, _ in PVE.seen] == ["/api2/json/moved"]


def test_from_settings_reads_the_secret_from_the_environment_or_a_file(settings, tmp_path):
    settings.set("proxmox.url", "https://pve.example.org:8006")
    settings.set("proxmox.token_id", "ipm@pve!scan")
    with pytest.raises(SourceError, match="proxmox-token"):
        ProxmoxSource.from_settings(settings, env={})
    src = ProxmoxSource.from_settings(settings, env={"IPM_PROXMOX_TOKEN_SECRET": SECRET})
    assert src.api.auth == f"PVEAPIToken=ipm@pve!scan={SECRET}"
    (tmp_path / "proxmox-token").write_text(SECRET + "\n")
    assert ProxmoxSource.from_settings(settings, env={}).api.auth.endswith(SECRET)


@pytest.mark.parametrize(
    ("url", "token_id", "secret"),
    [
        ("http://pve.example.org:8006", "ipm@pve!scan", SECRET),  # the token would cross the network in clear
        ("https://user:pw@pve.example.org", "ipm@pve!scan", SECRET),
        ("https://pve.example.org:8006", "ipm@pve", SECRET),
        ("https://pve.example.org:8006", "ipm@pve!scan\r\nX-Evil: 1", SECRET),
        ("https://pve.example.org:8006", "ipm@pve!scan", "abc\r\nX-Evil: 1"),
    ],
)
def test_from_settings_rejects_unsafe_values(settings, url, token_id, secret):
    settings.set("proxmox.url", url)
    settings.set("proxmox.token_id", token_id)
    with pytest.raises(SourceError):
        ProxmoxSource.from_settings(settings, env={"IPM_PROXMOX_TOKEN_SECRET": secret})


def test_missing_ca_file_is_a_source_error(con, tmp_path):
    s = db.Settings(con, make_config(tmp_path, **{"proxmox.ca_file": "/nonexistent/ca.pem"}))
    s.set("proxmox.url", "https://pve.example.org:8006")
    s.set("proxmox.token_id", "ipm@pve!scan")
    with pytest.raises(SourceError, match="ca.pem"):
        ProxmoxSource.from_settings(s, env={"IPM_PROXMOX_TOKEN_SECRET": SECRET})


@pytest.mark.parametrize(
    "routes",
    [
        {"/cluster/resources?type=vm": {"not": "a list"}},
        {"/cluster/resources?type=vm": [{"type": "qemu", "node": "pve1"}]},  # no vmid
        {**ROUTES, "/nodes/pve1/qemu/102/config": None},
    ],
)
def test_an_unexpected_answer_fails_the_scan(routes):
    with pytest.raises(SourceError, match="unexpected answer"):
        ProxmoxSource(FakeAPI(routes)).scan()


def test_an_odd_guest_agent_answer_only_loses_that_address():
    # The agent's answer comes from inside the guest, so it must not break the whole scan
    devices = ProxmoxSource(FakeAPI({**ROUTES, "/nodes/pve1/qemu/101/agent/network-get-interfaces": [1, 2]})).scan()
    assert devices.devices[0] == Device("qemu/101", "bc:24:11:aa:00:01", "", "media", "VM 101 on pve1")
