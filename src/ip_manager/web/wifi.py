"""The Wi-Fi page: every device on the router's access points at the last lease scan."""

from __future__ import annotations

from flask import Blueprint, render_template

from .. import wifi
from ..inbox import Inbox
from .common import con, inv, settings

bp = Blueprint("wifi", __name__)


def rows(snap: dict) -> list[dict]:
    """The clients with the host or pending inbox device that has their MAC, by band, SSID, then strongest."""
    hosts = {h["mac"]: h for h in inv().hosts() if h["mac"]}
    pending = {d["mac"]: d for d in Inbox(con()).grouped("pending") if d["mac"]}
    out = [{**c, "host": hosts.get(mac), "discovery": pending.get(mac)} for mac, c in snap["clients"].items()]
    return sorted(out, key=lambda r: (r["band"] or "~", r["ssid"], -(r["signal"] if r["signal"] is not None else -999)))


@bp.get("/wifi")
def page():
    snap = wifi.snapshot(settings())
    clients = rows(snap) if snap else []
    return render_template(
        "wifi.html", snap=snap, clients=clients, groups=wifi.groups(clients), router=settings().get("router.name")
    )
