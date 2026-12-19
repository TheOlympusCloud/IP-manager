"""Traffic: number formats and the chart for the templates, and the read-only JSON API.

The API is part of the REST API (``/api/v1/traffic``, see web/api.py and docs/api.md) and
keeps its first address, ``/api/traffic``. Both answer to a signed-in session, a personal
API token with the read scope, or the deprecated shared token from ``api_token_file``.
"""

from __future__ import annotations

import math
import time
from datetime import UTC, datetime

from flask import Blueprint, abort, jsonify, request

from .. import telemetry as tm
from .common import con, inv, settings

bp = Blueprint("traffic", __name__)
TOKEN_ENDPOINTS = {"traffic.api_totals", "traffic.api_host", "traffic.api_wan"}
_RATE_UNITS = ((1e9, "Gbit/s"), (1e6, "Mbit/s"), (1e3, "kbit/s"), (1, "bit/s"))
_AVERAGES = {60: "1-minute", 900: "15-minute", 3600: "hourly", 86400: "daily"}
RANGE_LABELS = [("1h", "1 h"), ("24h", "24 h"), ("7d", "7 d"), ("30d", "30 d"), ("1y", "1 y")]


def enabled() -> bool:
    return tm.enabled(settings())


def day_totals(hosts: list[dict], subnets: list[dict]) -> dict[int, int] | None:
    """Bytes down plus up per host id over the last 24 hours; None while telemetry is off."""
    if not enabled():
        return None
    totals = tm.summary(con(), hosts, subnets, "24h", time.time())["hosts"]
    return {host_id: rx + tx for host_id, (rx, tx) in totals.items()}


def fmt_bytes(n: float) -> str:
    """Decimal units, as network tools count: 1.6 GB."""
    for size, unit in ((1e12, "TB"), (1e9, "GB"), (1e6, "MB"), (1e3, "kB")):
        if n >= size:
            return f"{n / size:.1f} {unit}"
    return f"{int(n)} B"


def _rate_unit(bps: float) -> tuple[float, str]:
    return next((size, unit) for size, unit in _RATE_UNITS if bps >= size or size == 1)


def fmt_rate(bps: float) -> str:
    if not bps:
        return "0 bit/s"
    size, unit = _rate_unit(bps)
    return f"{bps / size:.1f} {unit}"


def _nice(v: float) -> float:
    """The smallest of 1, 2, 2.5, 5 times a power of ten that is at least ``v``: a round top for the y axis."""
    if v <= 0:
        return 1
    e = 10 ** math.floor(math.log10(v))
    return next(m * e for m in (1, 2, 2.5, 5, 10) if v <= m * e)


def _local(t: float, fmt: str) -> str:
    return datetime.fromtimestamp(t, UTC).astimezone().strftime(fmt)


def range_arg() -> str:
    r = request.args.get("range", "24h")
    return r if r in tm.RANGES else "24h"


def chart_view(chart: tm.Chart) -> dict:
    """What the chart macro draws: SVG paths in a 100 x 100 box, axis labels, and one readout per point."""
    rates = chart.rates()
    highest = max((max(rx, tx) for _, rx, tx in rates), default=0)
    size, unit = _rate_unit(highest)
    top = _nice(highest / size)
    last = max(len(rates) - 1, 1)

    def y(bps: float) -> float:
        return round(100 - bps / size / top * 100, 2)

    def path(i: int) -> str:
        return " ".join(f"{'L' if k else 'M'}{k * 100 / last:.2f} {y(p[i]):.2f}" for k, p in enumerate(rates))

    def when(t: float, fmt: str = "%d %b, %H:%M") -> str:
        if chart.bucket >= 86400:  # daily rows are UTC days: name the day, not a local hour
            return datetime.fromtimestamp(t, UTC).strftime("%d %b")
        return _local(t, fmt)

    span = chart.now - chart.points[0][0]
    tick = "%H:%M" if span <= 86400 else "%a %H:%M" if span <= 8 * 86400 else "%d %b"
    peak, peak_at = chart.peak()
    return {
        "down": path(1),
        "up": path(2),
        "y": [f"{top:g}", f"{top / 2:g}", "0"],
        "x": [when(chart.points[round(last * k / 4)][0], tick) for k in range(4)] + ["Now"],
        "unit": unit,
        "averages": _AVERAGES.get(chart.bucket, f"{chart.bucket}-second"),
        "points": [[when(t), fmt_rate(rx), fmt_rate(tx), y(rx), y(tx)] for t, rx, tx in rates],
        "rx": chart.rx,
        "tx": chart.tx,
        "peak": fmt_rate(peak) if peak else "",
        "peak_at": when(peak_at) if peak else "",
    }


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).isoformat(timespec="seconds")


def _series_json(chart: tm.Chart, range_: str) -> dict:
    return {
        "range": range_,
        "step": chart.bucket,
        "points": [
            {"t": _iso(t), "rx": rx, "tx": tx, "rx_bps": round(rx_bps, 1), "tx_bps": round(tx_bps, 1)}
            for (t, rx, tx), (_, rx_bps, tx_bps) in zip(chart.points, chart.rates(), strict=True)
        ],
    }


@bp.get("/api/traffic")
@bp.get("/api/v1/traffic")
def api_totals():
    """Bytes per host, unknown device, subnet and for the internet link over ``range`` (1h, 24h, 7d, 30d)."""
    range_, now, i = range_arg(), time.time(), inv()
    subnets = i.subnets()
    s = tm.summary(con(), i.hosts(), subnets, range_, now)
    return jsonify(
        enabled=enabled(),
        range=range_,
        since=_iso(now - tm.RANGES[range_].span),
        until=_iso(now),
        wan={"rx": s["wan"][0], "tx": s["wan"][1]} if s["wan"] else None,
        hosts=[
            {
                "id": e["host"]["id"],
                "hostname": e["host"]["hostname"],
                "ip": e["host"]["ip"],
                "mac": e["host"]["mac"],
                "subnet": e["host"]["subnet_name"],
                "rx": e["rx"],
                "tx": e["tx"],
            }
            for e in s["top"]
            if e["host"]
        ],
        unknown=[
            {"device": e["dev"], "ip": e["ip"], "rx": e["rx"], "tx": e["tx"], "in_inbox": bool(e["discovery"])}
            for e in s["top"]
            if not e["host"]
        ],
        subnets=[
            {
                "id": n["subnet"]["id"],
                "name": n["subnet"]["name"],
                "cidr": n["subnet"]["cidr"],
                "vlan": n["subnet"]["vlan"],
                "rx": n["rx"],
                "tx": n["tx"],
            }
            for n in s["subnets"]
        ],
    )


@bp.get("/api/traffic/hosts/<int:host_id>")
@bp.get("/api/v1/traffic/hosts/<int:host_id>")
def api_host(host_id: int):
    host = inv().host(host_id) or abort(404, "No such host.")
    range_ = range_arg()
    chart = tm.series(con(), range_, time.time(), host, inv().hosts())
    return jsonify(host={"id": host["id"], "hostname": host["hostname"]}, **_series_json(chart, range_))


@bp.get("/api/traffic/wan")
@bp.get("/api/v1/traffic/wan")
def api_wan():
    range_ = range_arg()
    return jsonify(_series_json(tm.series(con(), range_, time.time()), range_))
