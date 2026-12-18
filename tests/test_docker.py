import json
import socketserver
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import make_config

from ip_manager import db, devices
from ip_manager.inbox import Inbox
from ip_manager.sources import Device, SourceError
from ip_manager.sources.docker import DockerAPI, DockerSource, check_url

NETWORKS = [
    {"Name": "bridge", "Id": "b1", "Driver": "bridge"},
    {"Name": "lan", "Id": "m1", "Driver": "macvlan"},
    {"Name": "iot", "Id": "v1", "Driver": "ipvlan"},
]
CONTAINERS = [
    {  # on the LAN with its own address
        "Id": "a" * 64,
        "Names": ["/pihole"],
        "Ports": [{"PrivatePort": 53, "Type": "udp"}, {"PrivatePort": 53, "Type": "tcp"}, {"PrivatePort": 80}],
        "NetworkSettings": {
            "Networks": {
                "lan": {"NetworkID": "m1", "IPAddress": "10.0.10.53", "GlobalIPv6Address": "fd00:10::53"},
                "bridge": {"NetworkID": "b1", "IPAddress": "172.17.0.2"},
            }
        },
    },
    {  # stopped: no address now, but the one it is set to get
        "Id": "b" * 64,
        "Names": ["/homebridge"],
        "NetworkSettings": {
            "Networks": {"iot": {"NetworkID": "", "IPAddress": "", "IPAMConfig": {"IPv4Address": "10.0.40.9"}}}
        },
    },
    {  # behind ports published on the Docker host: not a device of its own
        "Id": "c" * 64,
        "Names": ["/jellyfin"],
        "Ports": [{"IP": "0.0.0.0", "PrivatePort": 8096, "PublicPort": 8096, "Type": "tcp"}],  # noqa: S104
        "NetworkSettings": {"Networks": {"bridge": {"NetworkID": "b1", "IPAddress": "172.17.0.3"}}},
    },
]
PIHOLE = Device(
    "pihole/lan", ip="10.0.10.53", name="pihole", label="Container on lan · 53/tcp, 53/udp, 80/tcp", ipv6="fd00:10::53"
)
HOMEBRIDGE = Device("homebridge/iot", ip="10.0.40.9", name="homebridge", label="Container on iot")


class FakeAPI:
    def __init__(self, routes):
        self.routes = routes

    def get(self, path):
        value = self.routes[path]
        if isinstance(value, Exception):
            raise value
        return value


def test_scan_lists_containers_with_an_address_of_their_own():
    api = FakeAPI({"/networks": NETWORKS, "/containers/json?all=1": CONTAINERS})
    assert DockerSource(api).scan().devices == [PIHOLE, HOMEBRIDGE]


@pytest.mark.parametrize(
    "containers",
    [
        [{"Names": ["/x"], "NetworkSettings": {"Networks": {"lan": {"NetworkID": "m1", "IPAddress": "not-an-ip"}}}}],
        [{"Names": ["/x"], "NetworkSettings": {"Networks": {"lan": {"NetworkID": "m1", "IPAddress": "fd00::1"}}}}],
        [{"Names": ["/x"], "Ports": [{"Type": "tcp"}], "NetworkSettings": {"Networks": {"lan": {"NetworkID": "m1"}}}}],
        "not a list",
    ],
)
def test_an_unexpected_answer_fails_the_scan(containers):
    with pytest.raises(SourceError, match="unexpected answer"):
        DockerSource(FakeAPI({"/networks": NETWORKS, "/containers/json?all=1": containers})).scan()


def test_addresses():
    assert check_url("unix:///var/run/docker.sock") is None
    assert check_url("http://socket-proxy:2375") is None
    assert check_url("https://portainer.example.org:9443/api/endpoints/1/docker") is None
    for bad in ("", "tcp://host:2375", "unix://var/run/docker.sock", "https://user:pw@host", "https://h/?x=1"):
        assert check_url(bad), bad


def test_settings(tmp_path, con):
    s = db.Settings(con, make_config(tmp_path, **{"docker.url": "https://portainer.lan:9443/api/endpoints/2/docker"}))
    api = DockerSource.from_settings(s, env={"IPM_DOCKER_TOKEN": "ptr_0123456789abcdef"}).api
    assert (api.prefix, api.headers["X-API-Key"]) == ("/api/endpoints/2/docker", "ptr_0123456789abcdef")
    assert "X-API-Key" not in DockerSource.from_settings(s, env={}).api.headers  # the key is optional
    s = db.Settings(con, make_config(tmp_path, **{"docker.url": "http://portainer.lan:9000/api/endpoints/2/docker"}))
    with pytest.raises(SourceError, match="only sent over https"):
        DockerSource.from_settings(s, env={"IPM_DOCKER_TOKEN": "ptr_0123456789abcdef"})


class Engine(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        Engine.seen.append((self.path, self.headers.get("X-API-Key")))
        if self.path.endswith("/networks"):
            return self._send(200, json.dumps(NETWORKS).encode())
        if self.path.endswith("/containers/json?all=1"):
            return self._send(200, json.dumps(CONTAINERS).encode())
        if self.path.endswith("/moved"):
            self.send_response(301)
            self.send_header("Location", "http://elsewhere.example/")
            self.end_headers()
            return None
        return self._send(404, b'{"message":"page not found"}')

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class UnixEngine(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class UnixHandler(Engine):
    def address_string(self):
        return "unix"


@pytest.fixture
def short_dir():
    """A socket path has to fit in 108 bytes, which pytest's tmp_path can exceed."""
    with tempfile.TemporaryDirectory(prefix="ipm") as d:
        yield d


def test_reads_the_engine_over_a_unix_socket(short_dir):
    path = f"{short_dir}/docker.sock"
    server = UnixEngine(path, UnixHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert DockerSource(DockerAPI(f"unix://{path}")).scan().devices == [PIHOLE, HOMEBRIDGE]
    finally:
        server.shutdown()
    with pytest.raises(SourceError, match="docker: "):
        DockerAPI(f"unix://{short_dir}/missing.sock").get("/networks")


def test_over_http_errors_and_redirects_fail():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Engine)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/api/endpoints/1/docker"
    Engine.seen = []
    try:
        api = DockerAPI(base, token="ptr_0123456789abcdef")
        assert api.get("/networks") == NETWORKS
        with pytest.raises(SourceError, match="301"):
            api.get("/moved")
        with pytest.raises(SourceError, match="404 Not Found"):
            api.get("/info")
    finally:
        server.shutdown()
    assert Engine.seen[0] == ("/api/endpoints/1/docker/networks", "ptr_0123456789abcdef")
    assert len(Engine.seen) == 3  # the redirect was not followed


def test_an_approved_container_becomes_a_static_dns_name(con, servers):
    ib = Inbox(con)
    ib.record("docker", DockerSource(FakeAPI({"/networks": NETWORKS, "/containers/json?all=1": CONTAINERS})).scan())
    [pihole] = [d for d in ib.pending(devices.BUNDLED) if d["name"] == "pihole"]
    s = pihole["suggestion"]
    assert (s["hostname"], s["ip"], s["type"], s["tags"], s["ok"]) == (
        "pihole",
        "10.0.10.53",
        "static",
        "container",
        True,
    )
    host, problems = ib.approve(pihole["id"], s)
    assert host and host["source_ref"] == "docker:pihole/lan", problems
