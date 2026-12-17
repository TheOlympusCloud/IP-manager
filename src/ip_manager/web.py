"""The web app: server-rendered pages, plus two small JSON endpoints for the host form."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import re
import secrets
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

from . import auth, db, export, netbox
from . import validation as val
from .config import Config
from .inventory import SOURCES, Inventory
from .sync import ADAPTERS, AdapterError, Entry, Syncer

log = logging.getLogger(__name__)
PUBLIC = {"login", "setup", "static", "healthz"}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
NAV = [
    ("overview", "Overview", "overview"),
    ("subnets", "Subnets", "subnets"),
    ("hosts", "Hosts", "hosts"),
    ("sync_page", "Sync", "sync"),
]


class TrustedProxies:
    """Honour X-Forwarded-For/Proto/Host/Prefix only when the direct peer is a trusted proxy."""

    def __init__(self, app, proxies: list[str]):
        self.app = app
        self.fixed = ProxyFix(app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
        self.nets = [ipaddress.ip_network(p, strict=False) for p in proxies]

    def __call__(self, environ, start_response):
        try:
            peer = ipaddress.ip_address(environ.get("REMOTE_ADDR", ""))
        except ValueError:
            peer = None
        trusted = peer is not None and any(peer in n for n in self.nets)
        return (self.fixed if trusted else self.app)(environ, start_response)


def create_app(config: Config | None = None, adapter=None, background: bool = True) -> Flask:
    config = config or Config.load()
    app = Flask(__name__)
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
    app.jinja_env.globals["csrf_token"] = auth.csrf_token  # global so imported macros see it
    throttle = auth.Throttle()
    setup_code_path = Path(config.get("data_dir")) / "setup-code"

    # ------------------------------------------------------------ plumbing
    def con():
        if "db" not in g:
            g.db = db.connect(config.database)
        return g.db

    def settings() -> db.Settings:
        return db.Settings(con(), config)

    def inv() -> Inventory:
        return Inventory(con())

    def syncer() -> Syncer:
        return Syncer(con(), settings(), adapter)

    @app.teardown_appcontext
    def close_db(_exc):
        c = g.pop("db", None)
        if c is not None:
            c.close()

    def changed(message: str) -> None:
        """Run the git export for a change, in the background unless testing."""
        if not settings().get("git_export.enabled"):
            return
        actor = g.user["username"] if g.get("user") else "system"

        def job():
            c = db.connect(config.database)
            try:
                export.export_now(c, db.Settings(c, config), f"{message} ({actor})")
            finally:
                c.close()

        if background:
            threading.Thread(target=job, daemon=True).start()
        else:
            job()

    def ensure_setup_code() -> str:
        """First run: a one-time code in the data dir proves the person creating the admin owns the server."""
        if not setup_code_path.exists():
            setup_code_path.parent.mkdir(parents=True, exist_ok=True)
            setup_code_path.write_text(secrets.token_hex(4) + "\n")
            setup_code_path.chmod(0o600)
            log.warning("No users yet. The setup code is in %s", setup_code_path)
        return setup_code_path.read_text().strip()

    with app.app_context():
        if auth.Users(con()).count() == 0:
            ensure_setup_code()

    @app.before_request
    def gate():
        g.user = None
        if request.endpoint in ("static", "healthz"):
            return None
        users = auth.Users(con())
        if users.count() == 0:
            ensure_setup_code()
            if request.endpoint != "setup":
                return redirect(url_for("setup"))
        uid = session.get("uid")
        if uid:
            user = users.get(uid)
            if user and user["session_version"] == session.get("ver"):
                g.user = user
                users.touch(user)
            else:
                session.clear()
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            token = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
            if not auth.csrf_ok(token):
                hint = ""
                if app.config["SESSION_COOKIE_SECURE"] and not request.is_secure:
                    hint = (
                        " The session cookie is HTTPS-only: use HTTPS, or set cookie_secure: false to test over HTTP."
                    )
                abort(400, "The form expired. Reload the page and try again." + hint)
        if request.endpoint in PUBLIC:
            return None
        if g.user is None:
            if request.path.startswith("/api/"):
                abort(401)
            return redirect(url_for("login", next=request.full_path if request.method == "GET" else None))
        if (
            request.method not in ("GET", "HEAD")
            and g.user["role"] != "admin"
            and request.endpoint
            not in (
                "logout",
                "account",
            )
        ):
            abort(403, "Your account is read only.")
        return None

    @app.after_request
    def headers(resp: Response):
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

    @app.context_processor
    def globals_():
        s = settings()
        out = {
            "user": g.get("user"),
            "can_edit": bool(g.get("user") and g.user["role"] == "admin"),
            "domain": s.get("domain"),
            "instance_name": s.get("instance_name"),
            "nav": NAV,
            "roles": auth.ROLES,
        }
        if g.get("user"):
            out["pill"] = sync_pill()
        return out

    def sync_pill() -> dict:
        sy = syncer()
        if not settings().get("router.host"):
            return {"kind": "off", "label": "No router"}
        last = sy.last_run()
        if last and last["result"] == "failed":
            return {"kind": "error", "label": "Sync failed"}
        n = len(sy.pending())
        if n:
            return {"kind": "pending", "label": f"{n} change{'s' if n != 1 else ''}", "long": " to apply"}
        return {"kind": "ok", "label": "In sync"}

    app.add_template_filter(val.pool_label, "pool_label")

    @app.template_filter("ago")
    def ago(ts: str | None) -> str:
        if not ts:
            return "never"
        secs = (datetime.now(UTC) - datetime.fromisoformat(ts)).total_seconds()
        for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
            if secs >= size:
                n = int(secs // size)
                return f"{n} {unit}{'s' if n != 1 else ''} ago"
        return "just now"

    @app.template_filter("when")
    def when(ts: str | None) -> str:
        return datetime.fromisoformat(ts).astimezone().strftime("%d %b, %H:%M") if ts else ""

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    def error_page(e):
        return render_template("error.html", error=e), e.code

    # ------------------------------------------------------------ auth pages
    @app.get("/healthz")
    def healthz():
        con().execute("SELECT 1")
        return {"ok": True}

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("overview"))
        error = None
        if request.method == "POST":
            key = request.remote_addr or "?"
            if throttle.blocked(key):
                error = "Too many failed attempts. Wait 15 minutes and try again."
            else:
                user = auth.Users(con()).authenticate(
                    request.form.get("username", ""), request.form.get("password", "")
                )
                if user:
                    throttle.reset(key)
                    auth.login_user(user)
                    nxt = request.args.get("next") or ""
                    return redirect(
                        nxt if nxt.startswith("/") and not nxt.startswith(("//", "/\\")) else url_for("overview")
                    )
                throttle.fail(key)
                error = "Wrong username or password."
        return render_template("login.html", error=error, providers=auth.LOGIN_PROVIDERS), 401 if error else 200

    @app.route("/setup", methods=["GET", "POST"])
    def setup():
        users = auth.Users(con())
        if users.count():
            return redirect(url_for("login"))
        error = None
        if request.method == "POST":
            key = request.remote_addr or "?"
            code = request.form.get("code", "").strip()
            if throttle.blocked(key):
                error = "Too many failed attempts. Wait 15 minutes and try again."
            elif not secrets.compare_digest(code, ensure_setup_code()):
                throttle.fail(key)
                error = f"That setup code is wrong. It is in {setup_code_path} on the server."
            else:
                try:
                    pw = request.form.get("password", "")
                    users.check_new_password(pw, request.form.get("password2", ""))
                    user = users.add(request.form.get("username", ""), pw, "admin")
                    setup_code_path.unlink(missing_ok=True)
                    auth.login_user(user)
                    return redirect(url_for("overview"))
                except auth.UserError as e:
                    error = str(e)
        return render_template("login.html", setup=True, error=error, code_path=setup_code_path, providers=[])

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/account", methods=["GET", "POST"])
    def account():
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
                    return redirect(url_for("account"))
                except auth.UserError as e:
                    flash(str(e), "error")
        return render_template("account.html")

    # ------------------------------------------------------------ overview
    @app.get("/")
    def overview():
        i = inv()
        subnets = i.subnets()
        hosts = i.hosts()
        rows = [(s, i.usage(s, [h for h in hosts if h["subnet_id"] == s["id"]])) for s in subnets]
        sy = syncer()
        return render_template(
            "overview.html",
            rows=rows,
            hosts=hosts,
            last=sy.last_run(),
            last_ok=sy.last_run(("applied", "no_changes")),
            pending=len(sy.pending()),
            router=settings().get("router.host"),
            total=sum(u["size"] for _, u in rows),
            used=sum(u["used"] for _, u in rows),
        )

    # ------------------------------------------------------------ subnets
    @app.get("/subnets")
    def subnets():
        return render_subnets()

    def render_subnets(drawer=None, form=None, problems=()):
        i = inv()
        hosts = i.hosts()
        rows = [(s, i.usage(s, [h for h in hosts if h["subnet_id"] == s["id"]])) for s in i.subnets()]
        return render_template(
            "subnets.html", rows=rows, drawer=drawer, form=form or {}, problems=by_field(problems)
        ), (422 if problems else 200)

    @app.route("/subnets/new", methods=["GET", "POST"])
    def subnet_new():
        if request.method == "POST":
            subnet, problems = inv().save_subnet(request.form)
            if subnet:
                changed(f"Add subnet {subnet['name']}")
                flash(f"Added {subnet['name']}")
                return redirect(url_for("subnet_detail", subnet_id=subnet["id"]))
            return render_subnets("subnet", request.form, problems)
        return render_subnets("subnet")

    @app.get("/subnets/<int:subnet_id>")
    def subnet_detail(subnet_id: int):
        return render_subnet(subnet_id)

    def render_subnet(subnet_id, drawer=None, form=None, problems=()):
        i = inv()
        subnet = i.subnet(subnet_id) or abort(404)
        hosts = i.hosts(subnet_id)
        net = val.network(subnet)
        blocks = max(1, net.num_addresses // 256)
        block = min(max(request.args.get("block", 0, type=int), 0), blocks - 1)
        selected = request.args.get("ip")
        cells = i.cells(subnet, hosts, block)
        sel = next((c for c in cells if c["ip"] == selected), None)
        if sel is None and selected:
            try:
                n = int(ipaddress.IPv4Address(selected)) - int(net.network_address)
                if 0 <= n < net.num_addresses:
                    return redirect(url_for("subnet_detail", subnet_id=subnet_id, block=n // 256, ip=selected))
            except ValueError:
                pass
        return render_template(
            "subnet.html",
            subnet=subnet,
            usage=i.usage(subnet, hosts),
            cells=cells,
            sel=sel,
            block=block,
            block_labels=[f"{ipaddress.IPv4Address(int(net.network_address) + b * 256)}/24" for b in range(blocks)],
            pool_label=val.pool_label(subnet),
            in_pool=sel and sel["in_pool"],
            drawer=drawer,
            form=form or subnet,
            problems=by_field(problems),
        ), (422 if problems else 200)

    @app.route("/subnets/<int:subnet_id>/edit", methods=["GET", "POST"])
    def subnet_edit(subnet_id: int):
        old = inv().subnet(subnet_id) or abort(404)
        if request.method == "POST":
            subnet, problems = inv().save_subnet(request.form, subnet_id)
            if subnet:
                changed(f"Update subnet {subnet['name']}")
                flash(f"Saved {subnet['name']}")
                return redirect(url_for("subnet_detail", subnet_id=subnet_id))
            return render_subnet(subnet_id, "subnet", {**request.form, "id": subnet_id}, problems)
        return render_subnet(subnet_id, "subnet", old)

    @app.post("/subnets/<int:subnet_id>/delete")
    def subnet_delete(subnet_id: int):
        subnet = inv().subnet(subnet_id) or abort(404)
        err = inv().delete_subnet(subnet_id)
        if err:
            flash(f"Can't delete {subnet['name']}. {err}", "error")
            return redirect(url_for("subnet_detail", subnet_id=subnet_id))
        changed(f"Delete subnet {subnet['name']}")
        flash(f"Deleted {subnet['name']}")
        return redirect(url_for("subnets"))

    # ------------------------------------------------------------ hosts
    def filtered_hosts():
        i = inv()
        hosts = i.hosts()
        q = request.args.get("q", "").strip().lower()
        f = {k: request.args.get(k, "") for k in ("subnet", "type", "source")}
        if q:
            hosts = [
                h
                for h in hosts
                if q in h["hostname"]
                or q in h["ip"]
                or q in (h["mac"] or "")
                or q in h["tags"]
                or q in h["notes"].lower()
            ]
        if f["subnet"]:
            hosts = [h for h in hosts if str(h["subnet_id"]) == f["subnet"]]
        if f["type"]:
            hosts = [h for h in hosts if h["type"] == f["type"]]
        if f["source"]:
            hosts = [h for h in hosts if h["source"] == f["source"]]
        if request.args.get("sort") == "ip":
            hosts.sort(key=lambda h: ipaddress.IPv4Address(h["ip"]))
        return hosts, q, f

    def render_hosts(drawer=None, form=None, problems=(), host=None):
        hosts, q, f = filtered_hosts()
        i = inv()
        subnets = i.subnets()
        return render_template(
            "hosts.html",
            hosts=hosts,
            total=len(i.hosts()),
            subnets=subnets,
            q=q,
            f=f,
            sort=request.args.get("sort", "hostname"),
            sources=SOURCES,
            drawer=drawer,
            form=form or {},
            host=host,
            problems=by_field(problems),
        ), (422 if problems and any(not p.warning for p in problems) else 200)

    @app.get("/hosts")
    def hosts():
        return render_hosts()

    @app.route("/hosts/new", methods=["GET", "POST"])
    def host_new():
        if request.method == "POST":
            host, problems = inv().save_host(request.form)
            if host:
                changed(f"Add host {host['hostname']}")
                flash(f"Added {host['hostname']}. It waits on the Sync page until you apply.")
                return redirect(url_for("hosts"))
            return render_hosts("host", request.form, problems)
        form = {
            "type": "static",
            "subnet_id": request.args.get("subnet", type=int),
            "ip": request.args.get("ip", ""),
        }
        if form["subnet_id"] and not form["ip"]:
            subnet = inv().subnet(form["subnet_id"])
            if subnet:
                form["ip"] = val.next_free(subnet, [h["ip"] for h in inv().hosts()]) or ""
        return render_hosts("host", form)

    @app.route("/hosts/<int:host_id>/edit", methods=["GET", "POST"])
    def host_edit(host_id: int):
        old = inv().host(host_id) or abort(404)
        if request.method == "POST":
            host, problems = inv().save_host(request.form, host_id)
            if host:
                changed(f"Update host {host['hostname']}")
                flash(f"Saved {host['hostname']}")
                return redirect(url_for("hosts"))
            return render_hosts("host", request.form, problems, old)
        return render_hosts("host", old, host=old)

    @app.post("/hosts/<int:host_id>/delete")
    def host_delete(host_id: int):
        names = inv().delete_hosts([host_id])
        if names:
            changed(f"Delete host {names[0]}")
            flash(f"Deleted {names[0]}. The router keeps it until you apply.")
        return redirect(url_for("hosts"))

    @app.post("/hosts/delete")
    def hosts_delete():
        ids = [int(x) for x in request.form.getlist("ids") if x.isdigit()]
        names = inv().delete_hosts(ids)
        if names:
            changed(f"Delete {len(names)} hosts: {', '.join(names[:10])}")
            flash(f"Deleted {len(names)} host(s). The router keeps them until you apply.")
        return redirect(url_for("hosts"))

    @app.get("/hosts/export.csv")
    def hosts_export():
        hosts, _, _ = filtered_hosts()
        buf = io.StringIO()
        w = csv.writer(buf)
        dom = settings().get("domain")
        w.writerow(["hostname", "fqdn", "ip", "mac", "subnet", "type", "source", "tags", "notes"])
        for h in hosts:
            w.writerow(
                [
                    h["hostname"],
                    f"{h['hostname']}.{dom}" if dom else "",
                    h["ip"],
                    h["mac"] or "",
                    h["subnet_name"],
                    h["type"],
                    h["source"],
                    h["tags"],
                    # A leading = + - @ would make spreadsheets run the cell as a formula.
                    "'" + h["notes"] if h["notes"][:1] in ("=", "+", "-", "@") else h["notes"],
                ]
            )
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=hosts.csv"},
        )

    @app.route("/hosts/import", methods=["GET", "POST"])
    def hosts_import():
        report = None
        dry = True
        if request.method == "POST":
            dry = bool(request.form.get("dry_run"))

            def read(name):
                f = request.files.get(name)
                return f.read().decode("utf-8-sig", errors="replace") if f and f.filename else ""

            texts = {k: read(k) for k in ("prefixes", "ranges", "addresses")}
            if not any(texts.values()):
                flash("Choose at least one CSV file.", "error")
            else:
                report = netbox.run(con(), dry_run=dry, **texts)
                if not dry:
                    n = sum(len(r.created) for r in report.values())
                    if n:
                        changed(f"Import {n} records from NetBox CSV")
        return render_template("import.html", report=report, dry=dry)

    @app.post("/api/hosts/check")
    def api_host_check():
        host_id = request.form.get("id", type=int)
        values, problems = inv().check_host(request.form, host_id)
        return jsonify(problems=[p.as_dict() for p in problems])

    @app.get("/api/subnets/<int:subnet_id>/next-free")
    def api_next_free(subnet_id: int):
        subnet = inv().subnet(subnet_id) or abort(404)
        exclude = request.args.get("exclude", type=int)
        used = [h["ip"] for h in inv().hosts() if h["id"] != exclude]
        return jsonify(ip=val.next_free(subnet, used, request.args.get("after")), pool=val.pool_label(subnet))

    # ------------------------------------------------------------ sync
    @app.get("/sync")
    def sync_page():
        sy = syncer()
        preview, error = None, None
        if request.args.get("compare", "1") == "1":
            try:
                preview = sy.preview()
            except AdapterError as e:
                error = str(e)
        runs = [dict(r) for r in con().execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 20")]
        run = next((r for r in runs if str(r["id"]) == request.args.get("run")), None)
        return render_template(
            "sync.html",
            preview=preview,
            error=error,
            pending=sy.pending(),
            runs=runs,
            run=run,
            run_steps=json.loads(run["steps"]) if run else [],
            last_ok=sy.last_run(("applied", "no_changes")),
            router=settings().get("router.name") or settings().get("router.host"),
            has_router=bool(settings().get("router.host")),
            config_path=sy.adapter.config_path if preview and sy.adapter else "",
        )

    @app.post("/sync")
    def sync_run():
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
            return redirect(url_for("sync_page"))
        return redirect(url_for("sync_page", run=run_id))

    @app.get("/sync/runs/<int:run_id>")
    def sync_run_detail(run_id: int):
        row = con().execute("SELECT * FROM sync_runs WHERE id = ?", (run_id,)).fetchone() or abort(404)
        run = dict(row)
        summary = [
            {
                "op": c["op"],
                "old": Entry(**c["old"]) if c["old"] else None,
                "new": Entry(**c["new"]) if c["new"] else None,
            }
            for c in json.loads(run["summary"])
        ]
        return render_template(
            "sync_run.html",
            run=run,
            summary=summary,
            steps=json.loads(run["steps"]),
            diff=json.loads(run["diff"]),
        )

    # ------------------------------------------------------------ settings
    @app.get("/settings")
    def settings_page():
        s = settings()
        router_status = s.state("router.last_test")
        return render_template(
            "settings.html",
            s=s,
            adapters=ADAPTERS,
            users=auth.Users(con()).all(),
            router_status=router_status,
            git_last=s.state("git_export.last"),
            key_path=s.get("router.key_file") or str(Path(s.get("data_dir")) / "ssh" / "id_ed25519"),
            config_source=config.source,
        )

    def save_settings(keys: list[str], form) -> list[str]:
        """Store unlocked keys from the form. Returns error messages."""
        from .config import FIELDS, coerce

        s, errs = settings(), []
        for key in keys:
            if s.locked(key):
                continue
            raw = form.get(key, "") if FIELDS[key].type is not bool else bool(form.get(key))
            try:
                s.set(key, coerce(key, raw))
            except ValueError:
                errs.append(f"{key}: not a valid value")
        return errs

    @app.post("/settings/general")
    def settings_general():
        dom = request.form.get("domain", "").strip().lower().strip(".")
        if dom and not DOMAIN_RE.fullmatch(dom):
            flash("The home domain must be a DNS name such as home.arpa.", "error")
            return redirect(url_for("settings_page") + "#general")
        errs = save_settings(["instance_name"], request.form)
        if not settings().locked("domain"):
            settings().set("domain", dom)
        flash(errs[0] if errs else "Saved", "error" if errs else "message")
        changed("Update general settings")
        return redirect(url_for("settings_page") + "#general")

    @app.post("/settings/router")
    def settings_router():
        form = request.form
        host = form.get("router.host", "").strip()
        if host and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", host):
            flash("The router address must be a hostname or an IP address.", "error")
        elif form.get("router.adapter") not in ADAPTERS:
            flash("Unknown router type.", "error")
        elif not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", form.get("router.user", "")):
            flash("The SSH user name has characters SSH does not accept.", "error")
        else:
            errs = save_settings(["router.adapter", "router.name", "router.host", "router.port", "router.user"], form)
            flash(errs[0] if errs else "Saved", "error" if errs else "message")
        return redirect(url_for("settings_page") + "#routers")

    @app.post("/settings/router/test")
    def settings_router_test():
        s = settings()
        try:
            ad = syncer().adapter
            if ad is None:
                raise AdapterError("No router address is set.")
            result = {"ok": True, "message": ad.test(), "at": db.now()}
        except AdapterError as e:
            result = {"ok": False, "message": str(e), "at": db.now()}
        s.set_state("router.last_test", result)
        return redirect(url_for("settings_page") + "#routers")

    @app.post("/settings/git")
    def settings_git():
        remote = request.form.get("git_export.remote", "").strip()
        branch = request.form.get("git_export.branch", "").strip()
        if remote.startswith("-") or branch.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._/-]*", branch):
            flash(
                "Remote and branch must not start with “-”, and the branch name uses letters, digits, . _ / -",
                "error",
            )
            return redirect(url_for("settings_page") + "#git")
        keys = [
            "git_export.enabled",
            "git_export.path",
            "git_export.branch",
            "git_export.remote",
            "git_export.author",
        ]
        errs = save_settings(keys, request.form)
        flash(errs[0] if errs else "Saved", "error" if errs else "message")
        changed("Update git export settings")
        return redirect(url_for("settings_page") + "#git")

    @app.post("/settings/users")
    def settings_user_add():
        try:
            u = auth.Users(con()).add(
                request.form.get("username", ""),
                request.form.get("password", ""),
                request.form.get("role", "viewer"),
            )
            flash(f"Added {u['username']}")
        except auth.UserError as e:
            flash(str(e), "error")
        return redirect(url_for("settings_page") + "#users")

    @app.post("/settings/users/<int:user_id>")
    def settings_user_edit(user_id: int):
        users = auth.Users(con())
        user = users.get(user_id) or abort(404)
        try:
            if request.form.get("role"):
                users.set_role(user_id, request.form["role"])
            if request.form.get("password"):
                users.set_password(user_id, request.form["password"])
            flash(f"Saved {user['username']}")
            if user_id == g.user["id"] and users.get(user_id):
                auth.login_user(users.get(user_id))
        except auth.UserError as e:
            flash(str(e), "error")
        return redirect(url_for("settings_page") + "#users")

    @app.post("/settings/users/<int:user_id>/delete")
    def settings_user_delete(user_id: int):
        users = auth.Users(con())
        user = users.get(user_id) or abort(404)
        try:
            users.delete(user_id)
            flash(f"Deleted {user['username']}")
        except auth.UserError as e:
            flash(str(e), "error")
        return redirect(url_for("settings_page") + "#users")

    return app


def by_field(problems) -> dict[str, list]:
    out: dict[str, list] = {}
    for p in problems:
        out.setdefault(p.field, []).append(p)
    return out
