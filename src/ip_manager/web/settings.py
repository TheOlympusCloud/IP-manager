"""The Settings page: general, router, git export, users."""

from __future__ import annotations

import re
from pathlib import Path

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import auth, db, export
from ..config import FIELDS, coerce
from ..sync import ADAPTERS, AdapterError
from ..sync.ssh import check_target
from .common import changed, con, config, settings, syncer

bp = Blueprint("settings", __name__)
DOMAIN_RE = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")


def _back(section: str):
    return redirect(url_for("settings.page") + "#" + section)


def _save(keys: list[str], form) -> list[str]:
    """Store the unlocked keys from the form. Returns error messages."""
    s, errs = settings(), []
    for key in keys:
        if s.locked(key):
            continue
        raw = bool(form.get(key)) if FIELDS[key].type is bool else form.get(key, "")
        try:
            s.set(key, coerce(key, raw))
        except ValueError:
            errs.append(f"{key}: not a valid value")
    return errs


def _flash_saved(errs: list[str]) -> None:
    flash(errs[0] if errs else "Saved", "error" if errs else "message")


@bp.get("/settings")
def page():
    s = settings()
    return render_template(
        "settings.html",
        s=s,
        adapters=ADAPTERS,
        users=auth.Users(con()).all(),
        router_status=s.state("router.last_test"),
        git_last=s.state("git_export.last"),
        key_path=s.get("router.key_file") or str(Path(s.get("data_dir")) / "ssh" / "id_ed25519"),
        config_source=config().source,
    )


@bp.post("/settings/general")
def general():
    dom = request.form.get("domain", "").strip().lower().strip(".")
    if dom and not DOMAIN_RE.fullmatch(dom):
        flash("The home domain must be a DNS name such as home.arpa.", "error")
        return _back("general")
    errs = _save(["instance_name"], request.form)
    if not settings().locked("domain"):
        settings().set("domain", dom)
    _flash_saved(errs)
    changed("Update general settings")
    return _back("general")


@bp.post("/settings/router")
def router():
    form, s = request.form, settings()

    def value(key):  # a locked field is not editable, so check the value that will be used
        return s.get(key) if s.locked(key) else form.get(key, "").strip()

    host = value("router.host")
    problem = check_target(host, value("router.user")) if host else None
    if value("router.adapter") not in ADAPTERS:
        problem = "Unknown router type."
    if problem:
        flash(problem, "error")
    else:
        _flash_saved(_save(["router.adapter", "router.name", "router.host", "router.port", "router.user"], form))
    return _back("routers")


@bp.post("/settings/router/test")
def router_test():
    try:
        adapter = syncer().adapter
        if adapter is None:
            raise AdapterError("No router address is set.")
        result = {"ok": True, "message": adapter.test(), "at": db.now()}
    except AdapterError as e:
        result = {"ok": False, "message": str(e), "at": db.now()}
    settings().set_state("router.last_test", result)
    return _back("routers")


@bp.post("/settings/git")
def git():
    problem = export.check_target(
        request.form.get("git_export.remote", "").strip(), request.form.get("git_export.branch", "").strip()
    )
    if problem:
        flash(problem, "error")
        return _back("git")
    keys = ["git_export.enabled", "git_export.path", "git_export.branch", "git_export.remote", "git_export.author"]
    _flash_saved(_save(keys, request.form))
    changed("Update git export settings")
    return _back("git")


@bp.post("/settings/users")
def user_add():
    try:
        form = request.form
        u = auth.Users(con()).add(form.get("username", ""), form.get("password", ""), form.get("role", "viewer"))
        flash(f"Added {u['username']}")
    except auth.UserError as e:
        flash(str(e), "error")
    return _back("users")


@bp.post("/settings/users/<int:user_id>")
def user_edit(user_id: int):
    users = auth.Users(con())
    user = users.get(user_id) or abort(404)
    try:
        if request.form.get("role"):
            users.set_role(user_id, request.form["role"])
        if request.form.get("password"):
            users.set_password(user_id, request.form["password"])
        flash(f"Saved {user['username']}")
        if user_id == g.user["id"]:
            auth.login_user(users.get(user_id))  # their own change bumped the session version
    except auth.UserError as e:
        flash(str(e), "error")
    return _back("users")


@bp.post("/settings/users/<int:user_id>/delete")
def user_delete(user_id: int):
    users = auth.Users(con())
    user = users.get(user_id) or abort(404)
    try:
        users.delete(user_id)
        flash(f"Deleted {user['username']}")
    except auth.UserError as e:
        flash(str(e), "error")
    return _back("users")
