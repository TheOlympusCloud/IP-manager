"""The Sync page: compare with the router, or the DNS server (``?target=dns``), dry run, apply, history."""

from __future__ import annotations

import json

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from ..sync import AdapterError, Entry
from .common import con, settings, syncer

bp = Blueprint("sync", __name__)
SET_UP = {"router": "router.host", "dns": "dns.url"}  # the setting that is empty while a target is not set up


def _target() -> str:
    target = request.values.get("target") or "router"
    return target if target in SET_UP else abort(404)


@bp.get("/sync")
def page():
    target = _target()
    sy = syncer(target)
    s = settings()
    connected = bool(s.get(SET_UP[target]))
    preview, error = None, None
    if connected:
        try:
            preview = sy.preview()
        except AdapterError as e:
            error = str(e)
    runs = [
        dict(r) for r in con().execute("SELECT * FROM sync_runs WHERE target = ? ORDER BY id DESC LIMIT 20", (target,))
    ]
    run = next((r for r in runs if str(r["id"]) == request.args.get("run")), None)
    return render_template(
        "sync.html",
        target=target,
        has_dns=bool(s.get("dns.url")),
        preview=preview,
        error=error,
        pending=sy.pending(),
        runs=runs,
        run=run,
        run_steps=json.loads(run["steps"]) if run else [],
        last_ok=sy.last_run(("applied", "no_changes")),
        router=sy.router_name() if target == "dns" else s.get("router.name") or s.get("router.host"),
        connected=connected,
        config_path=sy.adapter.config_path if preview and sy.adapter else "",
    )


@bp.post("/sync")
def run():
    action = request.form.get("action")
    if action not in ("apply", "dry_run"):
        abort(400)
    target = _target()
    try:
        run_id = syncer(target).run(
            g.user["username"],
            dry_run=action == "dry_run",
            adopt=bool(request.form.get("adopt")),
            expect=request.form.get("fingerprint") or None,
        )
    except AdapterError as e:
        flash(str(e), "error")
        run_id = None
    return redirect(url_for("sync.page", run=run_id, target=None if target == "router" else target))


@bp.get("/sync/runs/<int:run_id>")
def run_detail(run_id: int):
    row = con().execute("SELECT * FROM sync_runs WHERE id = ?", (run_id,)).fetchone() or abort(404)
    run = dict(row)

    def entry(e):
        return Entry(**e) if e else None

    summary = [{"op": c["op"], "old": entry(c["old"]), "new": entry(c["new"])} for c in json.loads(run["summary"])]
    return render_template(
        "sync_run.html", run=run, summary=summary, steps=json.loads(run["steps"]), diff=json.loads(run["diff"])
    )
