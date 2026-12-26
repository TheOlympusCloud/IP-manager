"""The network map page (see docs/topology.md)."""

from __future__ import annotations

import time

from flask import Blueprint, render_template, request

from .. import sources, topology, uptime, wifi
from .. import telemetry as tm
from .common import con, inv, mark_online, settings
from .traffic import day_totals

bp = Blueprint("topology", __name__)


@bp.get("/map")
def page():
    i, s = inv(), settings()
    hosts, subnets = mark_online(i.hosts()), i.subnets()
    traffic = day_totals(hosts, subnets)
    runs_on = {f"{n}:{ref}": node for n in sources.SOURCES for ref, node in (s.state(f"runs_on.{n}") or {}).items()}
    snap = wifi.snapshot(s)
    m = topology.build(
        (s.get("router.name"), s.get("router.host")),
        subnets,
        hosts,
        uptime.states(con()),
        snap["clients"] if snap else {},
        runs_on,
        traffic or {},
        tm.rates(s, hosts, time.time()) if traffic is not None else {},
    )
    color = "traffic" if traffic is not None and request.args.get("color") == "traffic" else "state"
    return render_template(
        "topology.html",
        map=m,
        color=color,
        telemetry=traffic is not None,
        states=topology.STATES,
        snap=snap,
        refresh=max(s.get("telemetry.interval"), tm.MIN_INTERVAL) if traffic is not None else 0,
    )
