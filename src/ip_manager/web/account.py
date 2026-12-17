"""Sign-in, first-run setup, sign-out and the user's own password."""

from __future__ import annotations

import secrets

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from .. import auth
from .common import con, ensure_setup_code, ext, setup_code_path

bp = Blueprint("account", __name__)


def _safe_next(nxt: str) -> str:
    """Only same-site paths; '//host' and '/\\host' are other sites to a browser."""
    return nxt if nxt.startswith("/") and not nxt.startswith(("//", "/\\")) else url_for("inventory.overview")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("inventory.overview"))
    throttle = ext()["throttle"]
    error = None
    if request.method == "POST":
        key = request.remote_addr or "?"
        if throttle.blocked(key):
            error = "Too many failed attempts. Wait 15 minutes and try again."
        else:
            user = auth.Users(con()).authenticate(request.form.get("username", ""), request.form.get("password", ""))
            if user:
                throttle.reset(key)
                auth.login_user(user)
                return redirect(_safe_next(request.args.get("next") or ""))
            throttle.fail(key)
            error = "Wrong username or password."
    return render_template("login.html", error=error, providers=auth.LOGIN_PROVIDERS), 401 if error else 200


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    users = auth.Users(con())
    if users.count():
        return redirect(url_for("account.login"))
    throttle = ext()["throttle"]
    path = setup_code_path()
    error = None
    if request.method == "POST":
        key = request.remote_addr or "?"
        if throttle.blocked(key):
            error = "Too many failed attempts. Wait 15 minutes and try again."
        elif not secrets.compare_digest(request.form.get("code", "").strip(), ensure_setup_code()):
            throttle.fail(key)
            error = f"That setup code is wrong. It is in {path} on the server."
        else:
            try:
                pw = request.form.get("password", "")
                users.check_new_password(pw, request.form.get("password2", ""))
                user = users.add(request.form.get("username", ""), pw, "admin")
                path.unlink(missing_ok=True)
                auth.login_user(user)
                return redirect(url_for("inventory.overview"))
            except auth.UserError as e:
                error = str(e)
    return render_template("login.html", setup=True, error=error, code_path=path, providers=[])


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("account.login"))


@bp.route("/account", methods=["GET", "POST"])
def page():
    if request.method == "POST":
        users = auth.Users(con())
        if not auth.check_password(request.form.get("current", ""), g.user["password_hash"]):
            flash("The current password is wrong.", "error")
        else:
            try:
                users.check_new_password(request.form.get("password", ""), request.form.get("password2", ""))
                users.set_password(g.user["id"], request.form["password"])
                auth.login_user(users.get(g.user["id"]))
                flash("Password changed. Other sessions were signed out.")
                return redirect(url_for("account.page"))
            except auth.UserError as e:
                flash(str(e), "error")
    return render_template("account.html")
