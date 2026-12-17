"""The Sync page: compare with the router, dry run, apply, history."""

from __future__ import annotations

import json

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from ..sync import AdapterError, Entry
from .common import con, settings, syncer

bp = Blueprint("sync", __name__)


@bp.get("/sync")
def page():
    sy = syncer()
    preview, error = None, None
    try:
        preview = sy.preview()
    except AdapterError as e:
        error = str(e)
    runs = [dict(r) for r in con().execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 20")]
    run = next((r for r in runs if str(r["id"]) == request.args.get("run")), None)
    s = settings()
    return render_template(
        "sync.html",
        preview=preview,
        error=error,
        pending=sy.pending(),
        runs=runs,
        run=run,
        run_steps=json.loads(run["steps"]) if run else [],
        last_ok=sy.last_run(("applied", "no_changes")),
        router=s.get("router.name") or s.get("router.host"),
        has_router=bool(s.get("router.host")),
        config_path=sy.adapter.config_path if preview and sy.adapter else "",
    )


@bp.post("/sync")
def run():
    action = request.form.get("action")
    if action not in ("apply", "dry_run"):
        abort(400)
    try:
        run_id = syncer().run(
            g.user["username"],
            dry_run=action == "dry_run",
            adopt=bool(request.form.get("adopt")),
            expect=request.form.get("fingerprint") or None,
        )
    except AdapterError as e:
        flash(str(e), "error")
        return redirect(url_for("sync.page"))
    return redirect(url_for("sync.page", run=run_id))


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
