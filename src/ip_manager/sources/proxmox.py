"""Proxmox VE: VMs and containers, read with a read-only API token.

Each guest is one device: its name, the MAC address of its first network device
(the lowest netN), and its IPv4 address from the QEMU guest agent or from the
container's static IP setting. Templates are skipped.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..db import Settings
from ..validation import normalize_mac
from . import Device, Report, Source, SourceError

TOKEN_ID = re.compile(r"[^\s@!=]+@[^\s@!=]+![A-Za-z0-9_.-]+")
SECRET = re.compile(r"[A-Za-z0-9-]+")
NIC = re.compile(r"net(\d+)")


def check_settings(url: str, token_id: str) -> str | None:
    """Why the address or token ID cannot be used, or None."""
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https" or not p.hostname or p.username:
        return "The Proxmox address must start with https://, for example https://pve.example.org:8006."
    if not TOKEN_ID.fullmatch(token_id):
        return "The token ID has the form user@realm!name, for example ipmanager@pve!scan."
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect would send the token to another address; fail instead


class ProxmoxAPI:
    def __init__(self, url: str, token_id: str, secret: str, verify: bool = True, ca_file: str = "", timeout=10):
        self.base = url.rstrip("/") + "/api2/json"
        self.auth = f"PVEAPIToken={token_id}={secret}"
        self.timeout = timeout
        try:
            ctx = ssl.create_default_context(cafile=ca_file or None)
        except (OSError, ssl.SSLError) as e:
            raise SourceError(f"proxmox: cannot read the CA file {ca_file}: {e}") from e
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    def get(self, path: str) -> Any:
        """GET /api2/json<path> and return its ``data``. Raises SourceError."""
        where = path.split("?")[0]
        # check_settings allows only https:// addresses (the tests use a local http server)
        req = urllib.request.Request(  # noqa: S310
            self.base + path, headers={"Authorization": self.auth, "Accept": "application/json"}
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return json.load(r)["data"]
        except urllib.error.HTTPError as e:
            raise SourceError(f"proxmox: {e.code} {e.reason} ({where})") from e
        except OSError as e:  # URLError, timeouts, TLS failures
            raise SourceError(f"proxmox: {getattr(e, 'reason', None) or e}") from e
        except (ValueError, KeyError, TypeError) as e:
            raise SourceError(f"proxmox: unexpected answer from {where}") from e


def first_nic(config: Mapping) -> dict[str, str]:
    """The lowest netN of a guest config as a dict: 'virtio=AA:..,bridge=vmbr0' -> {'virtio': 'AA:..', ...}."""
    nets = sorted((int(m.group(1)), k) for k in config if (m := NIC.fullmatch(k)))
    if not nets:
        return {}
    return dict(item.partition("=")[::2] for item in str(config[nets[0][1]]).split(","))


def nic_mac(nic: Mapping) -> str:
    # The MAC sits under the model name for VMs (virtio=..., or macaddr=...) and under hwaddr for containers;
    # no other option value is 12 hex digits.
    return next((m for v in nic.values() if (m := normalize_mac(v))), "")


def agent_ip(data: Any, mac: str) -> str:
    """The first usable IPv4 address the guest agent reports for the interface with ``mac``."""
    for iface in (data or {}).get("result", []):
        if normalize_mac(iface.get("hardware-address", "")) != mac:
            continue
        for a in iface.get("ip-addresses", []):
            try:
                ip = ipaddress.IPv4Address(a.get("ip-address", ""))
            except ValueError:
                continue
            if not (ip.is_loopback or ip.is_link_local):
                return str(ip)
    return ""


def _agent_on(value: Any) -> bool:
    return str(value or "0").split(",")[0] in ("1", "enabled=1")


class ProxmoxSource(Source):
    def __init__(self, api):
        self.api = api

    @classmethod
    def from_settings(cls, s: Settings, env: Mapping[str, str] | None = None) -> ProxmoxSource:
        env = os.environ if env is None else env
        url, token_id = s.get("proxmox.url"), s.get("proxmox.token_id")
        problem = check_settings(url, token_id)
        if problem:
            raise SourceError(problem)
        secret = env.get("IPM_PROXMOX_TOKEN_SECRET", "").strip()
        if not secret:
            path = Path(s.get("proxmox.token_secret_file") or Path(s.get("data_dir")) / "proxmox-token")
            try:
                secret = path.read_text().strip()
            except OSError as e:
                raise SourceError(
                    f"No Proxmox token secret: put it in {path} (readable by the service only) "
                    "or set IPM_PROXMOX_TOKEN_SECRET."
                ) from e
        if not SECRET.fullmatch(secret):
            raise SourceError("The Proxmox token secret has unexpected characters.")
        return cls(
            ProxmoxAPI(
                url, token_id, secret, s.get("proxmox.verify_tls"), s.get("proxmox.ca_file"), s.get("proxmox.timeout")
            )
        )

    def scan(self) -> Report:
        guests = self.api.get("/cluster/resources?type=vm")
        try:
            return Report(
                [self._guest(g) for g in guests if g.get("type") in ("qemu", "lxc") and not g.get("template")]
            )
        except (AttributeError, KeyError, TypeError, ValueError) as e:
            raise SourceError(f"proxmox: unexpected answer from the API ({type(e).__name__}: {e})") from e

    def _guest(self, g: Mapping) -> Device:
        kind, vmid, node = g["type"], int(g["vmid"]), str(g["node"])
        ref, name = f"{kind}/{vmid}", str(g.get("name") or "")
        label = f"{'VM' if kind == 'qemu' else 'LXC'} {vmid} on {node}"
        path = f"/nodes/{urllib.parse.quote(node, safe='')}/{kind}/{vmid}"
        try:
            config = self.api.get(path + "/config")
        except SourceError:
            return Device(ref, name=name, label=label)  # its node is down: still there, details unknown
        nic = first_nic(config)
        mac, ip, dhcp = nic_mac(nic), "", False
        if kind == "lxc":
            setting = nic.get("ip", "")
            ip, dhcp = setting.split("/")[0] if "/" in setting else "", setting == "dhcp"
        elif mac and g.get("status") == "running" and _agent_on(config.get("agent")):
            try:
                ip = agent_ip(self.api.get(path + "/agent/network-get-interfaces"), mac)
            except (SourceError, AttributeError, KeyError, TypeError, ValueError):
                pass  # the agent is not running, or the guest answered something unexpected
        return Device(ref, mac, ip, name, label, dhcp)
