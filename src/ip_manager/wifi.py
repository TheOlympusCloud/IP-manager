"""The router's Wi-Fi clients, read at each lease scan while ``wifi.enabled`` is on (see docs/wifi.md).

The last read is kept in the settings state ``wifi``, so the hosts table, the host page and the Wi-Fi
page show where each device is connected without asking the router. A failed read keeps the last
good one and says why.
"""

from __future__ import annotations

from dataclasses import asdict

from .db import Settings, now
from .sync import Station

GOOD, FAIR = -60, -70  # dBm: at or above GOOD is a good signal, below FAIR a weak one


def save(settings: Settings, stations: list[Station] | None, error: str = "", at: str | None = None) -> None:
    at = at or now()
    if error:
        settings.set_state("wifi", {**(settings.state("wifi") or {}), "ok": False, "error": error, "failed_at": at})
    else:
        settings.set_state("wifi", {"ok": True, "at": at, "clients": [asdict(s) for s in stations or []]})


def snapshot(settings: Settings) -> dict | None:
    """The last read while the Wi-Fi view is on, else None: ``clients`` by MAC, ``at`` (the last good
    read, None before the first), and ``ok``, ``error`` and ``failed_at`` about the latest attempt."""
    if not settings.get("wifi.enabled"):
        return None
    st = settings.state("wifi") or {}
    return {
        "clients": {c["mac"]: c for c in st.get("clients", [])},
        "at": st.get("at"),
        "ok": st.get("ok", True),
        "error": st.get("error", ""),
        "failed_at": st.get("failed_at"),
    }


def level(dbm: int | None) -> str:
    """good, fair or weak; "" when unknown."""
    if dbm is None:
        return ""
    return "good" if dbm >= GOOD else "fair" if dbm >= FAIR else "weak"


UNITS = (("d", 86400), ("h", 3600), ("min", 60), ("s", 1))


def duration(seconds: int | None) -> str:
    """How long a device has been connected, in its two largest units: 3 h 12 min, 40 s."""
    if seconds is None:
        return ""
    for i, (unit, size) in enumerate(UNITS):
        if seconds >= size or size == 1:
            if size == 1:
                return f"{seconds} s"
            small, step = UNITS[i + 1]
            return f"{seconds // size} {unit} {seconds % size // step} {small}"
    return ""


def groups(clients: list[dict]) -> list[dict]:
    """One row per access point interface: its SSID, band, channel and radio, and how many devices
    are on it, how many of them with a weak signal. By band, then SSID."""
    out: dict[str, dict] = {}
    for c in clients:
        g = out.setdefault(
            c["ifname"],
            {k: c[k] for k in ("ifname", "radio", "ssid", "band", "channel")} | {"count": 0, "weak": 0},
        )
        g["count"] += 1
        g["weak"] += level(c["signal"]) == "weak"
    return sorted(out.values(), key=lambda g: (g["band"] or "~", g["ssid"], g["ifname"]))
