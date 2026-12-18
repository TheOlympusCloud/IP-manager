"""The web app: server-rendered pages, split into blueprints.

``create_app`` registers every blueprint in ``BLUEPRINTS`` plus any passed in,
so a later feature (an inbox, traffic pages, a single sign-on provider) adds
its own module instead of editing this one. A page that belongs in the top
navigation also adds itself to ``NAV`` as (endpoint, label, icon).
"""

from __future__ import annotations

import hmac
import ipaddress
import logging
from datetime import UTC, datetime, timedelta

from flask import (
    Blueprint,
    Flask,
    Response,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

from .. import auth, devices
from .. import validation as val
from ..audit import ACTOR
from ..backup import MAX_UPLOAD
from ..config import Config
from ..inbox import Inbox
from . import account, audit, backup, inbox, inventory, settings, sync, traffic
from .common import con, ensure_setup_code, ext, syncer
from .common import settings as current_settings

log = logging.getLogger(__name__)
BLUEPRINTS: list[Blueprint] = [
    account.bp,
    inventory.bp,
    inbox.bp,
    sync.bp,
    settings.bp,
    traffic.bp,
    audit.bp,
    backup.bp,
]
NAV: list[tuple[str, str, str]] = [
    ("inventory.overview", "Overview", "overview"),
    ("inventory.subnets", "Subnets", "subnets"),
    ("inventory.hosts", "Hosts", "hosts"),
    ("inbox.page", "Inbox", "inbox"),
    ("sync.page", "Sync", "sync"),
]
PUBLIC = {"account.login", "account.setup", "static", "healthz"}
READ_ONLY_MAY_POST = {"account.logout", "account.page"}  # signing out and changing one's own password


class TrustedProxies:
    """Honour X-Forwarded-For/Proto/Host/Prefix only when the direct peer is a trusted proxy."""

    def __init__(self, app, proxies: list[str]):
        self.app = app
        self.fixed = ProxyFix(app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
        self.nets = [ipaddress.ip_network(p, strict=False) for p in proxies]
        self.warned = False

    def __call__(self, environ, start_response):
        try:
            peer = ipaddress.ip_address(environ.get("REMOTE_ADDR", ""))
        except ValueError:
            peer = None
        trusted = peer is not None and any(peer in n for n in self.nets)
        if not trusted and environ.get("HTTP_X_FORWARDED_FOR") and not self.warned:
            self.warned = True
            log.warning(
                "Ignoring X-Forwarded-For from %s, which is not in trusted_proxies. Behind a reverse proxy, add its "
                "address there; otherwise every client shares the proxy's address, including for sign-in throttling.",
                peer,
            )
        return (self.fixed if trusted else self.app)(environ, start_response)


def create_app(
    config: Config | None = None, adapter=None, background: bool = True, blueprints: list[Blueprint] = ()
) -> Flask:
    """``adapter`` replaces the router adapter from the settings (tests use a fake router).
    ``background=False`` runs the git export inside the request."""
    config = config or Config.load()
    app = Flask(__name__.split(".")[0])
    app.config.update(
        SECRET_KEY=config.secret_key(),
        SESSION_COOKIE_NAME="ipm_session",
        SESSION_COOKIE_SECURE=config.get("cookie_secure"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=config.get("session_hours")),
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    )
    app.wsgi_app = TrustedProxies(app.wsgi_app, config.get("trusted_proxies"))
    app.extensions["ipm"] = {
        "config": config,
        "adapter": adapter,
        "background": background,
        "throttle": auth.Throttle(),
        "api_token": config.api_token(),
    }
    app.jinja_env.globals["csrf_token"] = auth.csrf_token  # global so imported macros see it
    app.add_template_filter(val.pool_label, "pool_label")
    app.add_template_filter(_ago, "ago")
    app.add_template_filter(_when, "when")
    app.add_template_filter(traffic.fmt_bytes, "bytes")
    app.add_template_filter(lambda mac: devices.vendor(mac, devices.oui_path(config)), "vendor")
    app.jinja_env.globals["private_mac"] = devices.private
    for bp in [*BLUEPRINTS, *blueprints]:
        app.register_blueprint(bp)

    app.teardown_appcontext(_close_db)
    app.teardown_request(_forget_actor)
    app.before_request(_gate)
    app.after_request(_headers)
    app.context_processor(_globals)
    for code in (400, 403, 404, 413):
        app.register_error_handler(code, lambda e: (render_template("error.html", error=e), e.code))

    @app.get("/healthz")
    def healthz():
        con().execute("SELECT 1")
        return {"ok": True}

    with app.app_context():
        if auth.Users(con()).count() == 0:
            ensure_setup_code(config)
    return app


def _close_db(_exc):
    c = g.pop("db", None)
    if c is not None:
        c.close()


def _gate():
    """Sign-in, CSRF and role checks for every request."""
    g.user = None
    if request.endpoint in ("static", "healthz"):
        return None
    g.actor = ACTOR.set("anonymous")
    users = auth.Users(con())
    if users.count() == 0:
        ensure_setup_code()
        if request.endpoint != "account.setup":
            return redirect(url_for("account.setup"))
    uid = session.get("uid")
    if uid:
        user = users.get(uid)
        if user and user["session_version"] == session.get("ver"):
            g.user = user
            ACTOR.set(user["username"])
            users.touch(user)
        else:
            session.clear()
    if request.endpoint == "backup.restore_check" and g.user and g.user["role"] == "admin":
        request.max_content_length = MAX_UPLOAD  # before the CSRF check below reads the form
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        if not auth.csrf_ok(request.form.get("_csrf") or request.headers.get("X-CSRF-Token")):
            hint = ""
            if current_app.config["SESSION_COOKIE_SECURE"] and not request.is_secure:
                hint = " The session cookie is HTTPS-only: use HTTPS, or set cookie_secure: false to test over HTTP."
            abort(400, "The form expired. Reload the page and try again." + hint)
    if request.endpoint in PUBLIC:
        return None
    if g.user is None:
        if request.path.startswith("/api/"):
            if request.method == "GET" and request.endpoint in traffic.TOKEN_ENDPOINTS and _token_ok():
                return None
            abort(401)
        return redirect(url_for("account.login", next=request.full_path if request.method == "GET" else None))
    if (
        request.method not in ("GET", "HEAD")
        and g.user["role"] != "admin"
        and request.endpoint not in READ_ONLY_MAY_POST
    ):
        abort(403, "Your account is read only.")
    return None


def _forget_actor(_exc):
    """Waitress reuses its threads: the next request must not inherit this one's user."""
    token = g.pop("actor", None)
    if token is not None:
        ACTOR.reset(token)


def _token_ok() -> bool:
    token = ext()["api_token"]
    given = request.headers.get("Authorization", "")
    return bool(token) and hmac.compare_digest(given.encode(), f"Bearer {token}".encode())


def _headers(resp: Response):
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    )
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    if g.get("user"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def _globals() -> dict:
    s = current_settings()
    user = g.get("user")
    out = {
        "user": user,
        "can_edit": bool(user and user["role"] == "admin"),
        "domain": s.get("domain"),
        "instance_name": s.get("instance_name"),
        "nav": NAV,
        "roles": auth.ROLES,
    }
    if user:
        out["pill"] = _sync_pill(s)
        out["inbox_count"] = Inbox(con()).pending_count()
    return out


def _sync_pill(s) -> dict:
    """The router sync state shown in the top bar on every page. Does not contact the router."""
    if not s.get("router.host"):
        return {"kind": "off", "label": "No router"}
    sy = syncer()
    last = sy.last_run()
    if last and last["result"] == "failed":
        return {"kind": "error", "label": "Sync failed"}
    n = len(sy.pending())
    if n:
        return {"kind": "pending", "label": f"{n} change{'s' if n != 1 else ''}", "long": " to apply"}
    return {"kind": "ok", "label": "In sync"}


def _ago(ts: str | None) -> str:
    if not ts:
        return "never"
    secs = (datetime.now(UTC) - datetime.fromisoformat(ts)).total_seconds()
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if secs >= size:
            n = int(secs // size)
            return f"{n} {unit}{'s' if n != 1 else ''} ago"
    return "just now"


def _when(ts: str | None) -> str:
    return datetime.fromisoformat(ts).astimezone().strftime("%d %b, %H:%M") if ts else ""
