"""The audit log page: every change, newest first, with filters."""

from __future__ import annotations

from flask import Blueprint, abort, render_template, request

from .. import audit
from .common import con, settings

bp = Blueprint("audit", __name__)
PAGE = 100


@bp.get("/settings/audit")
def page():
    f = {k: request.args.get(k, "").strip() for k in ("area", "actor", "q", "since", "until")}
    try:
        rows = audit.entries(con(), **f, before_id=request.args.get("before", type=int), limit=PAGE + 1)
    except ValueError:
        abort(400, "Give dates as YYYY-MM-DD.")
    return render_template(
        "audit.html",
        rows=rows[:PAGE],
        more=len(rows) > PAGE,
        f=f,
        areas=audit.AREAS,
        actors=audit.actors(con()),
        days=settings().get("audit.days"),
    )
