"""Tailscale: the devices of a tailnet, read with an API access token.

Each device is one device in the inbox, with its tailnet IPv4 and IPv6 addresses and its machine
name (the first label of its MagicDNS name). Devices shared in from other tailnets are skipped.
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any

from .. import http_client
from ..db import Settings
from . import Device, Report, Source, SourceError, secret

API = "https://api.tailscale.com/api/v2"
TAILNET = re.compile(r"-|[A-Za-z0-9._@-]{1,100}")


def check_tailnet(name: str) -> str | None:
    """Why ``name`` cannot be a tailnet name, or None."""
    if not TAILNET.fullmatch(name):
        return "Tailnet: its name as the admin console shows it (such as example.com), or - for the key's own."
    return None


class TailscaleAPI:
    def __init__(self, key: str, tailnet: str = "-", timeout: int = 10, base: str = API):
        self.url = f"{base}/tailnet/{urllib.parse.quote(tailnet, safe='')}/devices"
        self.headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
        self.timeout = timeout
        self.opener = http_client.opener()

    def devices(self) -> list[dict]:
        """GET the tailnet's devices. Raises SourceError."""
        # base is https://api.tailscale.com (the tests use a local http server)
        req = urllib.request.Request(self.url, headers=self.headers)  # noqa: S310
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return json.load(r)["devices"]
        except urllib.error.HTTPError as e:
            hint = " (check the API key and the tailnet name)" if e.code in (401, 403, 404) else ""
            raise SourceError(f"tailscale: {e.code} {e.reason}{hint}") from e
        except OSError as e:  # URLError, timeouts, TLS failures
            raise SourceError(f"tailscale: {getattr(e, 'reason', None) or e}") from e
        except (ValueError, KeyError, TypeError) as e:
            raise SourceError("tailscale: unexpected answer from the API") from e


def _device(d: Mapping[str, Any]) -> Device | None:
    if d.get("isExternal"):
        return None  # shared in from another tailnet: not ours to name
    addrs = [ipaddress.ip_address(a) for a in d.get("addresses") or []]
    name = str(d.get("name") or "").split(".")[0] or str(d.get("hostname") or "")
    label = " · ".join(
        x for x in ("Tailscale", str(d.get("os") or ""), not d.get("authorized", True) and "not authorized") if x
    )
    return Device(
        str(d.get("nodeId") or d["id"]),
        ip=next((str(a) for a in addrs if a.version == 4), ""),
        name=name,
        label=label,
        ipv6=next((str(a) for a in addrs if a.version == 6), ""),
    )


class TailscaleSource(Source):
    def __init__(self, api):
        self.api = api

    @classmethod
    def from_settings(cls, s: Settings, env: Mapping[str, str] | None = None) -> TailscaleSource:
        tailnet = s.get("tailscale.tailnet")
        problem = check_tailnet(tailnet)
        if problem:
            raise SourceError(problem)
        key, path = secret(s, "tailscale.api_key_file", "tailscale-api-key", "IPM_TAILSCALE_API_KEY", env)
        if not key:
            raise SourceError(
                f"No Tailscale API key: put it in {path} (readable by the service only) or set IPM_TAILSCALE_API_KEY."
            )
        return cls(TailscaleAPI(key, tailnet, s.get("tailscale.timeout")))

    def scan(self) -> Report:
        got = self.api.devices()
        try:
            return Report([d for x in got if (d := _device(x))])
        except (AttributeError, KeyError, TypeError, ValueError) as e:
            raise SourceError(f"tailscale: unexpected answer from the API ({type(e).__name__}: {e})") from e
