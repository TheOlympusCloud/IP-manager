import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import make_config

from ip_manager import db
from ip_manager.http_client import check_url, default_url
from ip_manager.sync import AdapterError, Entry
from ip_manager.sync.api import Refused, RestAPI
from ip_manager.sync.mikrotik import MikroTikAdapter

AUTH = "Basic " + base64.b64encode(b"ipm:pa:ss").decode()


class Router(BaseHTTPRequestHandler):
    seen: list[tuple] = []

    def _handle(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(size)) if size else None
        Router.seen.append((self.command, self.path, self.headers.get("Content-Type"), body))
        if self.headers.get("Authorization") != AUTH:
            return self._send(401, b"")
        if self.path == "/rest/moved":
            self.send_response(302)
            self.send_header("Location", "https://elsewhere.example/rest")
            self.end_headers()
            return None
        if self.path == "/rest/ip/dhcp-server/lease" and self.command == "PUT":
            detail = {"error": 400, "message": "Bad Request", "detail": "failure: already have static lease"}
            return self._send(400, json.dumps(detail).encode())
        if (
            self.path in ("/rest/broken", "/rest/ip/dns/static")
            and self.command in ("GET", "PUT")
            and (self.path == "/rest/broken" or self.command == "PUT")
        ):
            doc = {"error": 502, "message": "Bad Gateway", "detail": "upstream timed out"}
            return self._send(502, json.dumps(doc).encode())
        if self.path == "/rest/user":
            return self._send(403, json.dumps({"status": 403, "message": "Forbidden"}).encode())
        if self.path == "/rest/html":
            return self._send(200, b"<html>login</html>")
        if self.path.startswith("/rest/ip/dns/static/*1") and self.command == "DELETE":
            return self._send(204, b"")
        return self._send(200, json.dumps([{".id": "*1", "name": "x"}]).encode())

    do_GET = do_PUT = do_DELETE = do_POST = _handle

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def base():
    Router.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Router)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/rest"
    server.shutdown()


def test_requests_send_json_with_basic_auth(base):
    api = RestAPI(base, "ipm", "pa:ss")
    assert api.request("GET", "/ip/dns/static") == [{".id": "*1", "name": "x"}]
    api.request("POST", "/x/add", {"a": "1"})
    assert api.request("DELETE", "/ip/dns/static/*1") is None
    assert Router.seen[1][2:] == ("application/json", {"a": "1"})
    assert Router.seen[0][2] is None, "a GET has no body"
    assert Router.seen[2][1] == "/rest/ip/dns/static/*1", "RouterOS refuses an encoded *"


def test_errors_say_what_the_router_said(base):
    api = RestAPI(base, "ipm", "pa:ss")
    with pytest.raises(Refused, match="PUT /ip/dhcp-server/lease: 400 Bad Request: failure: already have"):
        api.request("PUT", "/ip/dhcp-server/lease", {"address": "10.0.0.5"})
    with pytest.raises(AdapterError, match="GET /broken: 502 Bad Gateway: upstream timed out") as e:
        api.request("GET", "/broken")
    assert not isinstance(e.value, Refused), "a 5xx may come after the router did the work"
    with pytest.raises(AdapterError, match="GET /user: not allowed. Give the login the rights"):
        api.request("GET", "/user")
    with pytest.raises(AdapterError, match="did not answer with JSON"):
        api.request("GET", "/html")
    with pytest.raises(AdapterError, match="302"):
        api.request("GET", "/moved")  # a redirect would send the password elsewhere
    with pytest.raises(AdapterError, match="refused the login"):
        RestAPI(base, "ipm", "wrong").request("GET", "/ip/dns/static")
    with pytest.raises(AdapterError, match="Connection refused|refused") as e:
        RestAPI("http://127.0.0.1:9/rest", "ipm", "x", timeout=2).request("GET", "/system/resource")
    assert not isinstance(e.value, Refused), "no answer is not a refusal: the router may have done it"


def test_addresses_and_secrets(tmp_path, monkeypatch):
    assert check_url("https://192.168.88.1", "API", "x") is None
    assert check_url("http://[fd00::1]:8080/", "API", "x") is None
    for bad in ("192.168.88.1", "ftp://x", "https://user:pw@x", "https://x/?a=1"):
        assert check_url(bad, "API", "x") == "The API address must start with https:// (or http://), for example x."
    with pytest.raises(AdapterError, match="must start with https://"):
        RestAPI("router/rest", "u", "p")
    assert default_url("fd00::1") == "https://[fd00::1]" and default_url("fd00::1", "/ubus") == "https://[fd00::1]/ubus"
    config = make_config(tmp_path)
    con = db.connect(config.database)
    s = db.Settings(con, config)
    s.set("router.host", "192.0.2.1")
    monkeypatch.delenv("IPM_ROUTER_API_SECRET", raising=False)
    with pytest.raises(AdapterError, match="No password or secret for the router's API: put it in .*router-api-secret"):
        RestAPI.from_settings(s, "/rest")
    (tmp_path / "router-api-secret").write_text("from-file\n")
    api = RestAPI.from_settings(s, "/rest")
    assert (api.base, api.auth) == ("https://192.0.2.1/rest", "Basic " + base64.b64encode(b":from-file").decode())
    monkeypatch.setenv("IPM_ROUTER_API_SECRET", "from-env")
    assert RestAPI.from_settings(s, "/api").auth.endswith(base64.b64encode(b":from-env").decode())
    con.close()


def test_an_apply_over_http_tells_a_4xx_from_a_5xx(base):
    mt = MikroTikAdapter(RestAPI(base, "ipm", "pa:ss"), "home.arpa")
    with pytest.raises(AdapterError, match="failed after 0 of 2 records: .*400 Bad Request") as e:
        mt.apply(mt.read(), [Entry("reservation", "cam", "10.0.10.11", "aa:bb:cc:00:00:02")], [], dry_run=False)
    assert not e.value.changed, "the router turned the first write down"
    with pytest.raises(AdapterError, match="failed after 0 of 1 records: .*502 Bad Gateway") as e:
        mt.apply(mt.read(), [Entry("dns", "nas.home.arpa", "10.0.10.10")], [], dry_run=False)
    assert e.value.changed, "a 502 says nothing about whether the router saved it"
