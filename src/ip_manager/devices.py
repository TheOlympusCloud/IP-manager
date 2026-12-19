"""What a MAC address and a name say about a device: who made it, from the IEEE registry that
ships with the app, and a guess at what kind of device it is. Nothing here touches the network
except ``update``, which ``ip-manager update-oui`` runs by hand.
"""

from __future__ import annotations

import csv
import io
import os
import re
import urllib.request
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from . import __version__
from .config import Config
from .validation import is_random_mac, normalize_mac

BUNDLED = Path(__file__).parent / "data" / "oui.tsv"
IEEE_CSV = (
    "https://standards-oui.ieee.org/oui/oui.csv",  # MA-L: 24-bit blocks
    "https://standards-oui.ieee.org/oui28/mam.csv",  # MA-M: 28-bit blocks
    "https://standards-oui.ieee.org/oui36/oui36.csv",  # MA-S: 36-bit blocks
)
# Owners that say nothing about the device: unlisted ones, and the IEEE itself, which holds the
# 24-bit blocks that MA-M and MA-S split up.
SKIP = {"private", "ieee registration authority"}
_PREFIX = re.compile(r"[0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9}")

TYPES = {
    "vm": "Virtual machine",
    "lxc": "LXC container",
    "phone": "Phone",
    "tablet": "Tablet",
    "computer": "Computer",
    "camera": "Camera",
    "printer": "Printer",
    "media": "TV or speaker",
    "console": "Game console",
    "nas": "NAS",
    "iot": "IoT device",
    "network": "Network gear",
    "container": "Container",
    "vpn": "VPN peer",
}
# Sources that know what their devices are.
SOURCE_TYPES = {"docker": "container", "tailscale": "vpn", "wireguard": "vpn"}
# Tried in order on the device's name (lower case, "_" read as "-"), then on its vendor. First match wins.
NAME_RULES = [
    ("tablet", r"ipad|galaxy-?tab|kindle|fire-?hd"),
    ("phone", r"iphone|android|pixel-?\d|galaxy|oneplus|redmi|\bphone"),
    ("computer", r"macbook|imac|mac-?mini|mac-?studio|laptop|desktop|thinkpad|surface|\bpc\b|^win-"),
    ("camera", r"\bcam|camera|doorbell|reolink|hikvision|dahua|wyze"),
    ("printer", r"print|epson|\bbrother|laserjet|officejet|deskjet|\bcanon"),
    ("media", r"\btv\b|chromecast|roku|fire-?tv|apple-?tv|shield|bravia|webos|sonos|homepod|\becho\b|nest-?(hub|mini)"),
    ("console", r"playstation|\bps[345]\b|xbox|nintendo"),
    ("nas", r"\bnas\b|synology|diskstation|truenas|qnap|unraid"),
    (
        "iot",
        r"\besp|tasmota|shelly|sonoff|tuya|wled|zigbee|\bhue\b|plug|wemo|kasa|meross|switchbot|nuki|roborock|"
        r"roomba|vacuum|thermostat|ecobee|tado",
    ),
    ("network", r"\bap\b|access-?point|unifi|switch|router|openwrt|mikrotik|repeater|extender"),
]
VENDOR_RULES = [
    ("vm", r"proxmox server solutions|vmware|xensource"),
    ("iot", r"espressif|tuya|shelly|allterco|itead|signify|philips lighting|lifx|belkin|silicon lab"),
    ("camera", r"hikvision|dahua|reolink|amcrest|axis communications|hanwha"),
    ("printer", r"\bbrother\b|seiko epson|\bcanon\b|lexmark|kyocera|xerox|ricoh"),
    ("media", r"\broku\b|sonos|vizio"),
    ("console", r"nintendo|sony interactive"),
    ("nas", r"synology|qnap"),
    ("network", r"ubiquiti|mikrotik|routerboard"),
    ("computer", r"raspberry pi|intel corporate|\bdell\b|lenovo|asustek|micro-star|gigabyte"),
]
_NAME = [(kind, re.compile(rule)) for kind, rule in NAME_RULES]
_VENDOR = [(kind, re.compile(rule)) for kind, rule in VENDOR_RULES]


def oui_path(config: Config) -> Path:
    """The vendor list in use: ``oui_file`` (default <data_dir>/oui.tsv) once it exists, else the bundled one."""
    path = config.data_path("oui_file", "oui.tsv")
    return path if path.is_file() else BUNDLED


@lru_cache(maxsize=2)  # the bundled list and a refreshed one
def _table(path: str, mtime_ns: int) -> dict[str, str]:
    """Keyed on the file's mtime too, so a refresh is picked up without a restart."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            prefix, tab, name = line.rstrip("\n").partition("\t")
            if tab and not prefix.startswith("#"):
                out[prefix] = name
    return out


def vendor(mac: str | None, path: Path) -> str:
    """The organisation the MAC's block is registered to, or "" (no MAC, private or unlisted).
    ``path`` is the list in use, ``oui_path(config)``."""
    mac = normalize_mac(mac or "")
    if not mac:
        return ""
    try:
        table = _table(str(path), path.stat().st_mtime_ns)
    except OSError:
        return ""
    digits = mac.replace(":", "").upper()
    return next((table[digits[:n]] for n in (9, 7, 6) if digits[:n] in table), "")


def private(mac: str | None, source: str = "") -> bool:
    """A made-up (locally administered) MAC worth a warning: not one Proxmox gave a guest, which stays put."""
    return bool(mac) and source != "proxmox" and is_random_mac(mac)


def guess(name: str, vendor: str = "", source: str = "", ref: str = "") -> str:
    """A key of TYPES for a device, or "" when nothing points to one. Proxmox knows; otherwise the
    name is a better hint than the vendor (an Apple or Samsung MAC can be a phone, a laptop or a TV)."""
    if source == "proxmox":
        return "lxc" if ref.startswith("lxc/") else "vm"
    if source in SOURCE_TYPES:
        return SOURCE_TYPES[source]
    name = name.lower().replace("_", "-")
    for kind, rule in _NAME:
        if rule.search(name):
            return kind
    return next((kind for kind, rule in _VENDOR if rule.search(vendor.lower())), "")


def parse_ieee(text: str) -> dict[str, str]:
    """{prefix: organisation} from one IEEE registry CSV (Registry, Assignment, Organization Name, ...)."""
    out = {}
    for row in csv.DictReader(io.StringIO(text)):
        prefix = (row.get("Assignment") or "").strip().upper()
        name = " ".join((row.get("Organization Name") or "").split())
        if _PREFIX.fullmatch(prefix) and name and name.lower() not in SKIP:
            out[prefix] = name
    return out


def _read(source: str) -> str:
    if source.startswith(("https://", "http://")):
        req = urllib.request.Request(source, headers={"User-Agent": f"ip-manager/{__version__}"})  # noqa: S310
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
            return r.read().decode("utf-8-sig", errors="replace")
    return Path(source).read_text(encoding="utf-8-sig")


def update(sources: list[str], path: Path) -> int:
    """Rebuild the vendor list at ``path`` from IEEE registry CSVs (files or URLs). Returns the number
    of prefixes. Raises OSError or ValueError, and then leaves the old file as it was."""
    table: dict[str, str] = {}
    for source in sources:
        rows = parse_ieee(_read(source))
        if not rows:
            raise ValueError(f"{source} is not an IEEE registry CSV")
        table.update(rows)
    lines = [
        "# MAC address blocks and the organisation each is registered to (IEEE MA-L, MA-M, MA-S).",
        f"# From {', '.join(sources)} on {datetime.now(UTC):%Y-%m-%d}. Refresh: ip-manager update-oui",
        *(f"{prefix}\t{name}" for prefix, name in sorted(table.items())),
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, path)  # the server never reads half a file
    finally:
        tmp.unlink(missing_ok=True)
    return len(table)
