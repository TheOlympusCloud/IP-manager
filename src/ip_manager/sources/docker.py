"""Docker, Podman or Portainer: containers with an address of their own on the network.

A container on a macvlan or ipvlan network has its own address on the LAN, so it is one device per
such network: its name, its address (the one it has, or the one it is set to get while it is
stopped) and the ports it offers. A container on a bridge network is reached through ports
published on the Docker host's address, so it is not a device of its own; see
docs/import-sources.md. The API is only read: ``GET /networks`` and ``GET /containers/json``.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import urllib.parse
from collections.abc import Mapping
from typing import Any

from ..db import Settings
from . import Device, Report, Source, SourceError, secret

DRIVERS = ("macvlan", "ipvlan")
MAX_BODY = 16 * 1024 * 1024  # thousands of containers fit; a runaway answer does not


def check_url(url: str) -> str | None:
    """Why the address cannot be used, or None."""
    p = urllib.parse.urlsplit(url)
    if p.scheme == "unix" and not p.netloc and p.path.startswith("/"):
        return None
    if p.scheme in ("http", "https") and p.hostname and not (p.username or p.query or p.fragment):
        return None
    return (
        "The Docker address starts with unix://, http:// or https://, for example unix:///var/run/docker.sock "
        "or https://portainer.example.org:9443/api/endpoints/1/docker."
    )


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class DockerAPI:
    """GET requests to the Docker Engine API (or Podman's, or Portainer's proxy for one environment).
    http.client never follows a redirect, so the API key cannot be sent anywhere else."""

    def __init__(self, url: str, token: str = "", verify: bool = True, ca_file: str = "", timeout: int = 10):
        p = urllib.parse.urlsplit(url)
        self.prefix = "" if p.scheme == "unix" else p.path.rstrip("/")
        self.headers = {"Accept": "application/json", **({"X-API-Key": token} if token else {})}
        if p.scheme == "unix":
            self._connect = lambda: _UnixConnection(p.path, timeout)
        elif p.scheme == "https":
            try:
                ctx = ssl.create_default_context(cafile=ca_file or None)
            except (OSError, ssl.SSLError) as e:
                raise SourceError(f"docker: cannot read the CA file {ca_file}: {e}") from e
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self._connect = lambda: http.client.HTTPSConnection(p.hostname, p.port, timeout=timeout, context=ctx)
        else:
            self._connect = lambda: http.client.HTTPConnection(p.hostname, p.port, timeout=timeout)

    def get(self, path: str) -> Any:
        """GET <prefix><path> and parse its JSON. Raises SourceError."""
        where = path.split("?")[0]
        c = self._connect()
        try:
            c.request("GET", self.prefix + path, headers=self.headers)
            r = c.getresponse()
            body = r.read(MAX_BODY + 1)
            if r.status != 200:
                raise SourceError(f"docker: {r.status} {r.reason} ({where})")
            if len(body) > MAX_BODY:
                raise SourceError(f"docker: the answer from {where} is too large")
            return json.loads(body)
        except (OSError, http.client.HTTPException) as e:
            raise SourceError(f"docker: {e}") from e
        except ValueError as e:
            raise SourceError(f"docker: unexpected answer from {where}") from e
        finally:
            c.close()


def ports(container: Mapping) -> str:
    """The ports a container offers, such as "80/tcp, 443/tcp"."""
    found = sorted({(p["PrivatePort"], p.get("Type") or "tcp") for p in container.get("Ports") or []})
    shown = ", ".join(f"{n}/{t}" for n, t in found[:6])
    return shown + (f" and {len(found) - 6} more" if len(found) > 6 else "")


def _address(value: Any, version: int) -> str:
    if not value:
        return ""
    ip = ipaddress.ip_address(str(value))  # ValueError: not an address
    if ip.version != version:
        raise ValueError(f"{value} is not an IPv{version} address")
    return str(ip)


class DockerSource(Source):
    def __init__(self, api):
        self.api = api

    @classmethod
    def from_settings(cls, s: Settings, env: Mapping[str, str] | None = None) -> DockerSource:
        url = s.get("docker.url")
        problem = check_url(url)
        if problem:
            raise SourceError(problem)
        token, _ = secret(s, "docker.token_file", "docker-token", "IPM_DOCKER_TOKEN", env)
        if token and url.startswith("http:"):
            raise SourceError("An API key is only sent over https://. Use Portainer's https:// address.")
        return cls(DockerAPI(url, token, s.get("docker.verify_tls"), s.get("docker.ca_file"), s.get("docker.timeout")))

    def scan(self) -> Report:
        networks = self.api.get("/networks")
        containers = self.api.get("/containers/json?all=1")  # stopped ones too, so their hosts are not flagged
        try:
            drivers = {n["Id"]: n.get("Driver") for n in networks} | {n["Name"]: n.get("Driver") for n in networks}
            out = []
            for c in containers:
                name = str((c.get("Names") or [""])[0]).lstrip("/") or str(c["Id"])[:12]
                for net, n in ((c.get("NetworkSettings") or {}).get("Networks") or {}).items():
                    if (drivers.get(n.get("NetworkID")) or drivers.get(net)) not in DRIVERS:
                        continue
                    ipam = n.get("IPAMConfig") or {}
                    out.append(
                        Device(
                            f"{name}/{net}",
                            ip=_address(n.get("IPAddress") or ipam.get("IPv4Address"), 4),
                            name=name,
                            label=" · ".join(x for x in (f"Container on {net}", ports(c)) if x),
                            ipv6=_address(n.get("GlobalIPv6Address") or ipam.get("IPv6Address"), 6),
                        )
                    )
            return Report(out)
        except (AttributeError, KeyError, TypeError, ValueError) as e:
            raise SourceError(f"docker: unexpected answer from the API ({type(e).__name__}: {e})") from e
