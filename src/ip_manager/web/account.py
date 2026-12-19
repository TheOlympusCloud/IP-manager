"""Sign-in, first-run setup, sign-out, and the user's own password and API tokens."""

from __future__ import annotations

import re
import secrets
from urllib.parse import urlsplit

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from .. import audit, auth, tokens
from .common import con, ensure_setup_code, ext, setup_code_path

bp = Blueprint("account", __name__)


def _safe_next(nxt: str) -> str:
    """A same-site path, or the overview. Browsers drop tabs and newlines and read a backslash as '/',
    so '/<tab>/host' would reach another site: any control character or backslash rules the value out."""
    parts = urlsplit(nxt)
    ok = (
        nxt.startswith("/")
        and not nxt.startswith("//")
        and not re.search(r"[\x00-\x1f\x7f\\]", nxt)
        and not parts.scheme
        and not parts.netloc
    )
    return nxt if ok else url_for("inventory.overview")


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
                audit.ACTOR.set("setup")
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
    return _render()


def _render(new_token: str = "", form=None, error: str = "", status: int = 200):
    """``new_token`` is shown once, on the page that answers the form that made it."""
    page = render_template(
        "account.html",
        tokens=tokens.Tokens(con()).of(g.user["id"]),
        scopes=tokens.SCOPES,
        expiry=tokens.EXPIRY,
        new_token=new_token,
        form=form or {"scopes": ["read"], "days": "90"},
        error=error,
        legacy=bool(ext()["api_token"]) and g.user["role"] == "admin",
    )
    return page, status


@bp.post("/account/tokens")
def token_new():
    form = request.form
    try:
        _, secret = tokens.Tokens(con()).create(
            g.user, form.get("name", ""), form.getlist("scopes"), form.get("days", type=int, default=-1)
        )
    except tokens.TokenError as e:
        values = {"name": form.get("name", ""), "scopes": form.getlist("scopes"), "days": form.get("days")}
        return _render(form=values, error=str(e), status=422)
    return _render(new_token=secret)


@bp.post("/account/tokens/<int:token_id>/revoke")
def token_revoke(token_id: int):
    """Your own token; an admin can revoke anyone's, from Settings."""
    store = tokens.Tokens(con())
    token = store.get(token_id)
    if token is None or (token["user_id"] != g.user["id"] and g.user["role"] != "admin"):
        abort(404)
    store.revoke(token_id)
    flash(f"Revoked {token['name']}. Anything using it gets 401 from now on.")
    if request.form.get("back") == "settings":
        return redirect(url_for("settings.page") + "#api")
    return redirect(url_for("account.page") + "#tokens")
