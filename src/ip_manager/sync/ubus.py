"""Call the router's ubus over HTTP(S): rpcd's JSON-RPC endpoint behind uhttpd (``/ubus``).

IP Manager signs in with an rpcd login whose ACL allows only the calls the OpenWrt adapter makes,
instead of root over SSH. See docs/adapters.md for the router side.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping

from .. import http_client
from ..db import Settings
from . import AdapterError
from .api import secret

# ubus status codes (libubus), and uhttpd's JSON-RPC errors, that callers tell apart.
NOT_FOUND = 4
PERMISSION_DENIED = 6
OBJECT_NOT_FOUND = -32000
ACCESS_DENIED = -32002  # also what an expired session gets
STATUS = {
    1: "invalid command",
    2: "invalid argument",
    3: "method not found",
    4: "not found",
    5: "no data",
    6: "permission denied",
    7: "timed out",
    8: "not supported",
    9: "unknown error",
    10: "connection failed",
}
NO_SESSION = "0" * 32  # the session rpcd lets sign in


class UbusError(AdapterError):
    def __init__(self, message: str, code: int):
        super().__init__(message)
        self.code = code


EXAMPLE = "https://192.168.1.1/ubus"


def check_url(url: str) -> str | None:
    """Why ``url`` cannot be the ubus address, or None."""
    return http_client.check_url(url, "ubus", EXAMPLE)


def default_url(host: str) -> str:
    return http_client.default_url(host, "/ubus")


class UbusTransport:
    def __init__(self, url: str, user: str, password: str, verify: bool = True, ca_file: str = "", timeout: int = 10):
        problem = check_url(url)
        if problem:
            raise AdapterError(problem)
        self.url, self.user, self.password, self.timeout = url, user, password, timeout
        try:
            self.opener = http_client.opener(http_client.tls_context(verify, ca_file))
        except (OSError, ssl.SSLError) as e:
            raise AdapterError(f"ubus: cannot read the CA file {ca_file}: {e}") from e
        self.session = ""
        self._id = 0

    @classmethod
    def from_settings(cls, s: Settings, env: Mapping[str, str] | None = None) -> UbusTransport:
        what = "password for the router's ubus login"
        return cls(
            s.get("router.ubus_url") or default_url(s.get("router.host")),
            s.get("router.ubus_user"),
            secret(s, "router.ubus_password_file", "ubus-password", "IPM_ROUTER_UBUS_PASSWORD", what, env),
            s.get("router.ubus_verify_tls"),
            s.get("router.ubus_ca_file"),
            int(s.get("router.timeout")),
        )

    def _post(self, session: str, obj: str, method: str, params: dict) -> dict:
        self._id += 1
        body = {"jsonrpc": "2.0", "id": self._id, "method": "call", "params": [session, obj, method, params]}
        # check_url allows only http(s) addresses
        req = urllib.request.Request(  # noqa: S310
            self.url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
        )
        what = f"ubus {obj} {method}"
        detail = params.get("path") or params.get("command")
        if detail:
            what += f" {detail}"
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                doc = json.load(r)
        except urllib.error.HTTPError as e:
            raise AdapterError(f"{what}: {e.code} {e.reason} from {self.url}") from e
        except OSError as e:  # URLError, timeouts, TLS failures
            raise AdapterError(f"{what}: {getattr(e, 'reason', None) or e}") from e
        except ValueError as e:
            raise AdapterError(f"{what}: {self.url} did not answer with JSON. Is it the router's /ubus address?") from e
        if not isinstance(doc, dict):
            raise AdapterError(f"{what}: unexpected answer from {self.url}")
        if doc.get("error"):
            err = doc["error"] if isinstance(doc["error"], dict) else {}
            raise UbusError(f"{what}: {err.get('message', 'error')}", err.get("code", 0))
        result = doc.get("result")
        if isinstance(result, list) and result and isinstance(result[0], int):  # [status] or [status, data]
            if result[0] != 0:
                raise UbusError(f"{what}: {STATUS.get(result[0], f'status {result[0]}')}", result[0])
            data = result[1] if len(result) > 1 else {}
        else:
            data = result
        if not isinstance(data, dict):
            raise AdapterError(f"{what}: unexpected answer from {self.url}")
        return data

    def login(self) -> None:
        try:
            got = self._post(NO_SESSION, "session", "login", {"username": self.user, "password": self.password})
        except UbusError as e:
            if e.code in (PERMISSION_DENIED, ACCESS_DENIED):
                raise UbusError(
                    f"The router refused the ubus login {self.user!r}: check its password and that it exists in "
                    "/etc/config/rpcd (see docs/adapters.md).",
                    e.code,
                ) from e
            raise
        session = got.get("ubus_rpc_session")
        if not isinstance(session, str) or not session.isalnum():
            raise AdapterError("The router's ubus login answered without a session")
        self.session = session

    def call(self, obj: str, method: str, params: dict | None = None) -> dict:
        """Call ``obj method`` with ``params`` and return its answer. Raises UbusError or AdapterError."""
        params = params or {}
        if not self.session:
            self.login()
        try:
            return self._post(self.session, obj, method, params)
        except UbusError as e:
            if e.code == PERMISSION_DENIED:
                raise self._acl(e) from e
            if e.code != ACCESS_DENIED:
                raise
        self.login()  # the session expired, or rpcd restarted
        try:
            return self._post(self.session, obj, method, params)
        except UbusError as e:
            if e.code in (ACCESS_DENIED, PERMISSION_DENIED):
                raise self._acl(e) from e
            raise

    def _acl(self, e: UbusError) -> UbusError:
        return UbusError(f"{e} for {self.user!r}: the router's ACL does not allow it. See docs/adapters.md.", e.code)
