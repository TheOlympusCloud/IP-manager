"""Configuration.

Every key has a built-in default. A YAML config file overrides it, and an
environment variable (IPM_ plus the key in capitals, dots as underscores, so
``router.host`` is ``IPM_ROUTER_HOST``) overrides the file.

Keys marked ``ui`` can also be changed on the Settings page; the page stores
them in the database. A value from the file or the environment wins and is
shown locked. Secrets never come from the file or the page, only from the
environment or from a file path.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATH = "/etc/ip-manager/config.yaml"


@dataclass(frozen=True)
class Field:
    default: Any
    type: type
    ui: bool = False
    help: str = ""


FIELDS: dict[str, Field] = {
    # Server
    "listen": Field("127.0.0.1:8080", str, help="Address and port to listen on"),
    "data_dir": Field("/var/lib/ip-manager", str, help="Database, backups, SSH known_hosts, secret key"),
    "database": Field("", str, help="SQLite file; default <data_dir>/ip-manager.db"),
    "secret_key_file": Field("", str, help="File with the session signing key; default <data_dir>/secret_key"),
    "trusted_proxies": Field([], list, help="IPs or CIDRs of reverse proxies whose X-Forwarded-* headers are trusted"),
    "cookie_secure": Field(True, bool, help="Send the session cookie over HTTPS only"),
    "session_hours": Field(12, int, help="Sign users out after this many hours without use"),
    # App settings, editable on the Settings page unless set here
    "domain": Field("", str, ui=True, help="Home domain appended to hostnames, e.g. home.arpa"),
    "instance_name": Field("Home network", str, ui=True, help="Name shown on the sign-in page"),
    "router.adapter": Field("openwrt", str, ui=True, help="Router adapter"),
    "router.name": Field("router", str, ui=True, help="Label for the router"),
    "router.host": Field("", str, ui=True, help="Router address; empty means no router"),
    "router.port": Field(22, int, ui=True, help="SSH port"),
    "router.user": Field("root", str, ui=True, help="SSH user"),
    "router.key_file": Field("", str, help="SSH private key file; default <data_dir>/ssh/id_ed25519"),
    "router.known_hosts": Field("", str, help="SSH known_hosts file; default <data_dir>/ssh/known_hosts"),
    "router.timeout": Field(10, int, help="SSH or ubus connect timeout in seconds"),
    "router.transport": Field("ssh", str, ui=True, help="How the OpenWrt adapter reaches the router: ssh or ubus"),
    "router.ubus_url": Field("", str, ui=True, help="ubus JSON-RPC address; default https://<router.host>/ubus"),
    "router.ubus_user": Field("ip-manager", str, ui=True, help="rpcd login for the ubus transport"),
    "router.ubus_password_file": Field(
        "", str, help="File with the rpcd login's password; default <data_dir>/ubus-password"
    ),
    "router.ubus_verify_tls": Field(True, bool, ui=True, help="Check the router's TLS certificate (ubus over https)"),
    "router.ubus_ca_file": Field("", str, help="CA or certificate to check the router's TLS certificate with"),
    "router.api_url": Field("", str, ui=True, help="OPNsense or MikroTik API address; default https://<router.host>"),
    "router.api_user": Field("", str, ui=True, help="MikroTik API user, or the OPNsense API key"),
    "router.api_secret_file": Field(
        "",
        str,
        help="File with the MikroTik user's password or the OPNsense API secret; default <data_dir>/router-api-secret",
    ),
    "router.api_verify_tls": Field(True, bool, ui=True, help="Check the router API's TLS certificate (https)"),
    "router.api_ca_file": Field("", str, help="CA or certificate to check the router API's TLS certificate with"),
    "router.opnsense_dhcp": Field("dnsmasq", str, ui=True, help="OPNsense DHCP server: dnsmasq, or kea with Unbound"),
    "dns.url": Field(
        "", str, ui=True, help="Pi-hole or AdGuard Home address for the DNS names, e.g. http://10.0.10.53; empty: none"
    ),
    "dns.adapter": Field("pihole", str, ui=True, help="DNS server type: pihole (v6) or adguard"),
    "dns.name": Field("", str, ui=True, help="Label for the DNS server; default its type"),
    "dns.user": Field("", str, ui=True, help="AdGuard Home user; Pi-hole has none"),
    "dns.secret_file": Field(
        "", str, help="File with the Pi-hole (app) password or the AdGuard Home password; default <data_dir>/dns-secret"
    ),
    "dns.verify_tls": Field(True, bool, ui=True, help="Check the DNS server's TLS certificate (https)"),
    "dns.ca_file": Field("", str, help="CA or certificate to check the DNS server's TLS certificate with"),
    "dns.timeout": Field(10, int, help="DNS server API request timeout in seconds"),
    "dns.querylog": Field(False, bool, ui=True, help="Read the DNS server's query log for last seen and client names"),
    "dns.interval": Field(5, int, ui=True, help="Minutes between query log scans; 0 scans only on demand"),
    "offline_after": Field(15, int, ui=True, help="Minutes without contact before a host shows as offline"),
    "leases.enabled": Field(True, bool, ui=True, help="Read the router's DHCP leases and neighbour table"),
    "leases.interval": Field(5, int, ui=True, help="Minutes between router lease scans; 0 scans only on demand"),
    "leases.ipv6": Field(
        False, bool, ui=True, help="Also read DHCPv6 leases, the IPv6 neighbour table and the router's IPv6 prefixes"
    ),
    "wifi.enabled": Field(False, bool, ui=True, help="Read the router's Wi-Fi clients at each lease scan"),
    "wol.enabled": Field(False, bool, ui=True, help="Wake-on-LAN buttons for hosts, sent through the router"),
    "wol.local": Field(
        True,
        bool,
        ui=True,
        help="When the router cannot send it, send the magic packet from this server if on the host's subnet",
    ),
    "labels.url": Field(
        "",
        str,
        ui=True,
        help="Address QR codes on labels open, e.g. https://ipam.home.arpa; empty: the address the page is opened at",
    ),
    "labels.size": Field("62x29", str, ui=True, help="Label size the labels page starts with"),
    "docker.url": Field(
        "",
        str,
        ui=True,
        help="Docker, Podman or Portainer API address, e.g. unix:///var/run/docker.sock; empty means off",
    ),
    "docker.token_file": Field("", str, help="File with an API key for Portainer; default <data_dir>/docker-token"),
    "docker.verify_tls": Field(True, bool, ui=True, help="Check the API's TLS certificate (https:// addresses)"),
    "docker.ca_file": Field("", str, help="CA certificate to check the Docker or Portainer API with"),
    "docker.interval": Field(15, int, ui=True, help="Minutes between Docker scans; 0 scans only on demand"),
    "docker.timeout": Field(10, int, help="Docker API request timeout in seconds"),
    "tailscale.enabled": Field(False, bool, ui=True, help="List the devices of a Tailscale tailnet in the inbox"),
    "tailscale.tailnet": Field("-", str, ui=True, help="Tailnet name, or - for the API key's own tailnet"),
    "tailscale.api_key_file": Field(
        "", str, help="File with the Tailscale API access token; default <data_dir>/tailscale-api-key"
    ),
    "tailscale.interval": Field(15, int, ui=True, help="Minutes between Tailscale scans; 0 scans only on demand"),
    "tailscale.timeout": Field(10, int, help="Tailscale API request timeout in seconds"),
    "wireguard.enabled": Field(False, bool, ui=True, help="List the router's WireGuard peers in the inbox"),
    "wireguard.interval": Field(60, int, ui=True, help="Minutes between WireGuard peer scans; 0 scans only on demand"),
    "discovery.enabled": Field(
        False, bool, ui=True, help="Listen for mDNS and SSDP announcements for names and models of devices"
    ),
    "discovery.interval": Field(15, int, ui=True, help="Minutes between mDNS/SSDP inbox scans; 0 scans only on demand"),
    "proxmox.url": Field(
        "", str, ui=True, help="Proxmox API address, e.g. https://pve.example.org:8006; empty means off"
    ),
    "proxmox.token_id": Field("", str, ui=True, help="API token ID, user@realm!name"),
    "proxmox.token_secret_file": Field(
        "", str, help="File with the API token secret; default <data_dir>/proxmox-token"
    ),
    "proxmox.verify_tls": Field(True, bool, ui=True, help="Check the API's TLS certificate"),
    "proxmox.ca_file": Field("", str, help="CA certificate for the API, e.g. a copy of /etc/pve/pve-root-ca.pem"),
    "proxmox.interval": Field(15, int, ui=True, help="Minutes between Proxmox scans; 0 scans only on demand"),
    "proxmox.timeout": Field(10, int, help="API request timeout in seconds"),
    "telemetry.enabled": Field(False, bool, ui=True, help="Read per-host traffic from the router"),
    "telemetry.interval": Field(60, int, ui=True, help="Seconds between traffic readings"),
    "telemetry.wan_interface": Field("wan", str, ui=True, help="The router's name for its internet interface"),
    "telemetry.minute_days": Field(2, int, ui=True, help="Days to keep per-minute traffic"),
    "telemetry.hourly_days": Field(30, int, ui=True, help="Days to keep hourly traffic totals"),
    "telemetry.daily_days": Field(365, int, ui=True, help="Days to keep daily traffic totals"),
    "uptime.interval": Field(60, int, ui=True, help="Seconds between uptime checks, at least 10; 0 turns them off"),
    "uptime.timeout": Field(2, int, ui=True, help="Seconds to wait for a ping or a TCP port to answer"),
    "uptime.flap_threshold": Field(
        3, int, ui=True, help="Checks in a row that must agree before a host counts as down or back up"
    ),
    "uptime.concurrency": Field(16, int, ui=True, help="Hosts checked at the same time, at most"),
    "uptime.minute_days": Field(2, int, ui=True, help="Days to keep per-minute check results"),
    "uptime.hourly_days": Field(31, int, ui=True, help="Days to keep hourly check results"),
    "oui_file": Field("", str, help="MAC vendor list from ip-manager update-oui; default <data_dir>/oui.tsv"),
    "api_token_file": Field(
        "", str, help="Deprecated: file with a shared token for the traffic API; or IPM_API_TOKEN. Use API tokens"
    ),
    "notify.cooldown": Field(
        60, int, ui=True, help="Minutes before the same event about the same thing goes out again on a channel"
    ),
    "notify.max_per_hour": Field(20, int, ui=True, help="Most messages one channel sends in an hour"),
    "notify.quiet_start": Field("", str, ui=True, help="Start of quiet hours, HH:MM server time; empty means none"),
    "notify.quiet_end": Field("", str, ui=True, help="End of quiet hours, HH:MM server time"),
    "notify.watch_tag": Field(
        "", str, ui=True, help="Offline and back-online alerts only for hosts with this tag; empty means every host"
    ),
    "notify.spike_mbps": Field(
        100, int, ui=True, help="A host moving more than this many Mbit/s (down plus up) is a spike; 0 turns it off"
    ),
    "notify.spike_factor": Field(
        0, int, ui=True, help="A spike must also be this many times the host's usual rate; 0 ignores the usual rate"
    ),
    "notify.history_days": Field(30, int, ui=True, help="Days to keep the notification history"),
    "notify.timeout": Field(10, int, help="Seconds to wait for a channel to answer"),
    "notify.secret_dir": Field("", str, help="Folder with one secret file per channel name; default <data_dir>/notify"),
    "audit.days": Field(365, int, ui=True, help="Days to keep the audit log"),
    "backup.dir": Field("", str, ui=True, help="Folder for scheduled backups; default <data_dir>/app-backups"),
    "backup.interval": Field(0, int, ui=True, help="Hours between scheduled backups; 0 turns them off"),
    "backup.keep": Field(7, int, ui=True, help="Scheduled backups to keep; older ones are deleted"),
    "backup.secrets": Field(False, bool, ui=True, help="Put the keys and secrets in scheduled backups, encrypted"),
    "backup.passphrase_file": Field(
        "", str, help="File with the passphrase for the keys and secrets; default <data_dir>/backup-passphrase"
    ),
    "git_export.enabled": Field(False, bool, ui=True, help="Commit a YAML export after every change"),
    "git_export.path": Field("", str, ui=True, help="Local git repository; default <data_dir>/export"),
    "git_export.branch": Field("main", str, ui=True, help="Branch to commit to"),
    "git_export.remote": Field("", str, ui=True, help="Remote name or URL to push to; empty means no push"),
    "git_export.author": Field("IP Manager <ip-manager@localhost>", str, ui=True, help="Commit author"),
}


def write_private(path: Path, data: str | bytes) -> None:
    """Create ``path`` readable by its owner only, from the first byte (no chmod afterwards)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)


def env_name(key: str) -> str:
    return "IPM_" + key.replace(".", "_").upper()


def _flatten(data: dict, prefix: str = "") -> dict[str, Any]:
    out = {}
    for k, v in data.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(_flatten(v, key + "."))
        else:
            out[key] = v
    return out


def coerce(key: str, value: Any) -> Any:
    """Convert a file, env or form value to the field's type. Raises ValueError."""
    t = FIELDS[key].type
    if t is bool:
        if isinstance(value, bool):
            return value
        s = str(value).strip().lower()
        if s in ("1", "true", "yes", "on"):
            return True
        if s in ("0", "false", "no", "off", ""):
            return False
        raise ValueError(f"{key}: expected true or false, got {value!r}")
    if t is int:
        return int(value)
    if t is list:
        if isinstance(value, list):
            return [str(x).strip() for x in value if str(x).strip()]
        return [x.strip() for x in str(value).split(",") if x.strip()]
    return "" if value is None else str(value).strip()


class Config:
    """Values from the config file and the environment. ``locked`` keys win over the database."""

    def __init__(self, values: dict[str, Any], locked: set[str], source: str):
        self._values = values
        self.locked = locked
        self.source = source

    @classmethod
    def load(cls, path: str | None = None, env: dict[str, str] | None = None) -> Config:
        env = os.environ if env is None else env
        path = path or env.get("IPM_CONFIG") or DEFAULT_CONFIG_PATH
        raw: dict[str, Any] = {}
        source = ""
        p = Path(path)
        if p.is_file():
            raw = _flatten(yaml.safe_load(p.read_text()) or {})
            source = str(p)
            unknown = sorted(set(raw) - set(FIELDS))
            if unknown:
                raise ValueError(f"{p}: unknown keys: {', '.join(unknown)}")
        elif path != DEFAULT_CONFIG_PATH:
            raise FileNotFoundError(f"config file not found: {path}")
        for key in FIELDS:
            if env_name(key) in env:
                raw[key] = env[env_name(key)]
        values = {k: coerce(k, v) for k, v in raw.items()}
        return cls(values, set(values), source)

    def get(self, key: str) -> Any:
        if key in self._values:
            return self._values[key]
        return FIELDS[key].default

    def data_path(self, key: str, default_name: str) -> Path:
        """A path setting that defaults to a file inside data_dir."""
        return Path(self.get(key) or Path(self.get("data_dir")) / default_name)

    def secret(self, key: str, default_name: str, env_name: str, env: dict[str, str] | None = None) -> tuple[str, Path]:
        """A secret from the environment variable ``env_name``, else from the file the setting ``key``
        names (default <data_dir>/<default_name>); "" when neither has one. Also returns the file's path.
        Raises OSError when the file is there but cannot be read."""
        env = os.environ if env is None else env
        path = self.data_path(key, default_name)
        value = env.get(env_name, "").strip()
        if not value:
            try:
                value = path.read_text().strip()
            except FileNotFoundError:
                pass
        return value, path

    @property
    def database(self) -> Path:
        return self.data_path("database", "ip-manager.db")

    def api_token(self, env: dict[str, str] | None = None) -> str:
        """IPM_API_TOKEN, else the contents of api_token_file; "" turns token access to the traffic API off."""
        env = os.environ if env is None else env
        path = self.get("api_token_file")
        token = env.get("IPM_API_TOKEN") or (Path(path).read_text().strip() if path else "")
        if token and len(token) < 16:
            raise ValueError("The API token must be at least 16 characters long")
        return token

    def secret_key(self, env: dict[str, str] | None = None) -> str:
        """IPM_SECRET_KEY, else the key file, created with a random key on first start."""
        env = os.environ if env is None else env
        if env.get("IPM_SECRET_KEY"):
            return env["IPM_SECRET_KEY"]
        path = self.data_path("secret_key_file", "secret_key")
        if not path.exists():
            write_private(path, secrets.token_urlsafe(48))
        return path.read_text().strip()
