"""The Settings page: general, router, DNS server, import sources, telemetry, uptime checks, notifications,
git export, backup, audit log, API tokens, users; and the notification history."""

from __future__ import annotations

import logging
import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import auth, backup, db, export, http_client, labels, notify, sources, tokens, uptime
from .. import telemetry as tm
from .. import validation as val
from ..config import FIELDS, coerce
from ..sources import SourceError
from ..sources.docker import check_url as check_docker
from ..sources.proxmox import check_settings
from ..sources.tailscale import check_tailnet
from ..sync import ADAPTERS, AdapterError
from ..sync import api as router_api
from ..sync.dns import DNS_ADAPTERS, server_name
from ..sync.openwrt import WAN_NAME
from ..sync.opnsense import BACKENDS
from ..sync.ssh import check_target
from ..sync.ubus import check_url, default_url
from .common import by_field, changed, con, config, ext, settings, syncer
from .inbox import set_up

log = logging.getLogger(__name__)
bp = Blueprint("settings", __name__)
INTERVALS = [(30, "30 seconds"), (60, "1 minute"), (120, "2 minutes"), (300, "5 minutes"), (600, "10 minutes")]
TELEMETRY_DAYS = {
    "telemetry.minute_days": "Keep per-minute samples for",
    "telemetry.hourly_days": "Keep hourly totals for",
    "telemetry.daily_days": "Keep daily totals for",
}
UPTIME_FIELDS = {
    "uptime.timeout": "Wait for an answer for",
    "uptime.flap_threshold": "Down or back up after",
    "uptime.concurrency": "Hosts checked at once",
    "uptime.minute_days": "Keep per-minute results for",
    "uptime.hourly_days": "Keep hourly results for",
}
SOURCE_INTERVALS = {
    "docker.interval": "Scan Docker every",
    "tailscale.interval": "Scan Tailscale every",
    "wireguard.interval": "Scan WireGuard peers every",
    "discovery.interval": "Scan mDNS and SSDP every",
}
SOURCE_KEYS = [
    "docker.url",
    "docker.verify_tls",
    "tailscale.enabled",
    "tailscale.tailnet",
    "wireguard.enabled",
    "discovery.enabled",
    *SOURCE_INTERVALS,
]
TRANSPORTS = [("ssh", "SSH, as root with a key"), ("ubus", "ubus, with a limited rpcd login")]
DNS_KEYS = ["dns.adapter", "dns.name", "dns.url", "dns.user", "dns.verify_tls", "dns.querylog", "dns.interval"]
DNS_EXAMPLE = "http://10.0.10.53"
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


def _whole_numbers(form, fields: dict[str, str], least: int) -> str | None:
    """An error message unless every unlocked field (key: label) is a whole number of at least ``least``."""
    for key, label in fields.items():
        v = form.get(key, "").strip()
        if not settings().locked(key) and not (v.isdigit() and int(v) >= least):
            return f"{label}: enter a whole number{f', {least} or more' if least else ''}."
    return None


def _flash_saved(errs: list[str]) -> None:
    flash(errs[0] if errs else "Saved", "error" if errs else "message")


@bp.get("/settings")
def page():
    return render()


def render(channel_form: dict | None = None, problems=(), status: int = 200):
    """The Settings page, with the notification channel form from the query (?add=kind, ?channel=id)
    or, after a failed save, with what was entered and its ``problems``."""
    s = settings()
    channels = _channels(s)
    html = render_template(
        "settings.html",
        s=s,
        sources=sources.SOURCES,
        scans={name: s.state(f"scan.{name}") for name in sources.SOURCES},
        set_up=set_up(),
        secret_path=config().data_path("proxmox.token_secret_file", "proxmox-token"),
        docker_token_path=config().data_path("docker.token_file", "docker-token"),
        tailscale_key_path=config().data_path("tailscale.api_key_file", "tailscale-api-key"),
        listener=s.state("discovery.listener"),
        adapters=ADAPTERS,
        users=auth.Users(con()).all(),
        all_tokens=tokens.Tokens(con()).all(),
        legacy=bool(ext()["api_token"]),
        router_status=s.state("router.last_test"),
        git_last=s.state("git_export.last"),
        key_path=s.get("router.key_file") or str(Path(s.get("data_dir")) / "ssh" / "id_ed25519"),
        transports=TRANSPORTS,
        ubus_default=default_url(s.get("router.host") or "192.168.1.1"),
        ubus_url=s.get("router.ubus_url") or default_url(s.get("router.host")),
        ubus_password_path=config().data_path("router.ubus_password_file", "ubus-password"),
        opnsense_dhcp=BACKENDS,
        api_default=http_client.default_url(s.get("router.host") or "192.168.1.1"),
        api_url=s.get("router.api_url") or http_client.default_url(s.get("router.host")),
        api_secret_path=config().data_path("router.api_secret_file", "router-api-secret"),
        dns_adapters=DNS_ADAPTERS,
        dns_name=server_name(s),
        dns_status=s.state("dns.last_test"),
        dns_example=DNS_EXAMPLE,
        dns_secret_path=config().data_path("dns.secret_file", "dns-secret"),
        config_source=config().source,
        intervals=_intervals(s.get("telemetry.interval")),
        telemetry_status=s.state("telemetry.status"),
        uptime_status=s.state("uptime.status"),
        gid=os.getgid(),
        uptime_intervals=[
            (0, "Off"),
            *(_intervals(s.get("uptime.interval")) if s.get("uptime.interval") else INTERVALS),
        ],
        traffic_rows=con().execute("SELECT COUNT(*) FROM traffic").fetchone()[0],
        db_size=sum(p.stat().st_size for p in config().database.parent.glob(config().database.name + "*")),
        channels=channels,
        kinds=notify.KINDS,
        events=notify.EVENTS,
        channel_form=channel_form or _channel_form(channels),
        problems=by_field(problems),
        secret_dir=notify.secret_path(s, "<name>").parent,
        backup_last=s.state("backup.last"),
        backup_dir=backup.backup_dir(s),
        backup_phrase=backup.passphrase(config())[1],
        backup_phrase_path=backup.passphrase_path(config()),
        label_sizes=labels.SIZES,
    )
    return html, status


def _channels(s) -> list[dict]:
    last = notify.last_results(con())
    out = []
    for c in notify.channels(con()):
        kind = notify.KINDS.get(c["kind"])  # None for a type this version does not have: shown, deletable
        try:
            _, found = notify.secret(s, c["name"])
        except notify.NotifyError as e:
            found = str(e)
        out.append(
            {
                **c,
                "type": kind,
                "target": kind(c["params"]).target() if kind else f"Unknown type {c['kind']}",
                "secret_at": found,
                "last": last.get(c["id"]),
            }
        )
    return out


def _channel_form(channels: list[dict]) -> dict | None:
    edit, add = request.args.get("channel", type=int), request.args.get("add", "")
    c = next((c for c in channels if c["id"] == edit and c["type"]), None)
    if c:
        return {
            "id": c["id"],
            "kind": c["kind"],
            "fields": {**c["params"], "name": c["name"]},
            "events": c["events"],
            "enabled": c["enabled"],
        }
    if add in notify.KINDS:
        kind = notify.KINDS[add]
        values = {"name": add, **{p.name: p.default for p in kind.params}}
        return {"id": None, "kind": add, "fields": values, "events": list(notify.EVENTS), "enabled": True}
    return None


def _intervals(current: int) -> list[tuple[int, str]]:
    known = dict(INTERVALS)
    return INTERVALS if current in known else sorted([*INTERVALS, (current, f"{current} seconds")])


@bp.post("/settings/general")
def general():
    dom = request.form.get("domain", "").strip().lower().strip(".")
    if dom and not DOMAIN_RE.fullmatch(dom):
        flash("The home domain must be a DNS name such as home.arpa.", "error")
        return _back("general")
    problem = _whole_numbers(request.form, {"offline_after": "Offline after"}, 1)
    if problem:
        flash(problem, "error")
        return _back("general")
    errs = _save(["instance_name", "offline_after"], request.form)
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
    keys = ["router.adapter", "router.name", "router.host", "router.port", "router.user"]
    if "router.transport" in form:  # a form without it (an older page) leaves the transport settings alone
        keys += ["router.transport", "router.ubus_url", "router.ubus_user", "router.ubus_verify_tls"]
        if value("router.transport") not in dict(TRANSPORTS):
            problem = "Connect over SSH or ubus."
        elif value("router.transport") == "ubus" and not value("router.ubus_user"):
            problem = "ubus login: enter the rpcd login made for IP Manager on the router."
        elif value("router.ubus_url"):
            problem = problem or check_url(value("router.ubus_url"))
    if "router.api_user" in form:  # the same for the API fields
        keys += ["router.api_url", "router.api_user", "router.api_verify_tls", "router.opnsense_dhcp"]
        if value("router.opnsense_dhcp") not in BACKENDS:
            problem = "DHCP server: choose dnsmasq or Kea."
        elif value("router.adapter") != "openwrt" and not value("router.api_user"):
            problem = "API user or key: enter the login made for IP Manager on the router."
        elif value("router.api_url"):
            problem = problem or http_client.check_url(value("router.api_url"), "API", router_api.EXAMPLE)
    if problem:
        flash(problem, "error")
    else:
        _flash_saved(_save(keys, form))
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


@bp.post("/settings/dns")
def dns():
    form, s = request.form, settings()

    def value(key):  # a locked field is not editable, so check the value that will be used
        return s.get(key) if s.locked(key) else form.get(key, "").strip()

    url, kind = value("dns.url"), value("dns.adapter")
    problem = None if kind in DNS_ADAPTERS else "Unknown DNS server type."
    if url and not problem:
        problem = http_client.check_url(url, "DNS server", DNS_EXAMPLE)
        if not problem and kind == "adguard" and not value("dns.user"):
            problem = "AdGuard Home user: enter the user IP Manager signs in as."
    problem = problem or _whole_numbers(form, {"dns.interval": "Scan the query log every"}, 0)
    if problem:
        flash(problem, "error")
    else:
        _flash_saved(_save(DNS_KEYS, form))
    return _back("dns")


@bp.post("/settings/dns/test")
def dns_test():
    try:
        adapter = syncer("dns").adapter
        if adapter is None:
            raise AdapterError("No DNS server address is set.")
        result = {"ok": True, "message": adapter.test(), "at": db.now()}
    except AdapterError as e:
        result = {"ok": False, "message": str(e), "at": db.now()}
    settings().set_state("dns.last_test", result)
    return _back("dns")


@bp.post("/settings/wol")
def wol_settings():
    _flash_saved(_save(["wol.enabled", "wol.local"], request.form))
    return _back("wol")


@bp.post("/settings/labels")
def labels_settings():
    url = request.form.get("labels.url", "").strip().rstrip("/")
    p = urlsplit(url)
    if url and not (p.scheme in ("http", "https") and p.hostname and not (p.username or p.query or p.fragment)):
        flash("The QR code address must be like https://ipam.home.arpa, without a query.", "error")
        return _back("labels")
    if request.form.get("labels.size") not in labels.SIZES and not settings().locked("labels.size"):
        flash("Choose one of the label sizes.", "error")
        return _back("labels")
    errs = _save(["labels.size"], request.form)
    if not settings().locked("labels.url"):
        settings().set("labels.url", url)
    _flash_saved(errs)
    return _back("labels")


@bp.post("/settings/sources")
def import_sources():
    form, s = request.form, settings()

    def value(key):  # a locked field is not editable, so check the value that will be used
        return s.get(key) if s.locked(key) else form.get(key, "").strip()

    url, token_id = value("proxmox.url"), value("proxmox.token_id")
    problem = check_settings(url, token_id) if url else None  # an empty address turns Proxmox off
    problem = problem or _whole_numbers(
        form, {"proxmox.interval": "Scan Proxmox every", "leases.interval": "Scan leases every"}, 0
    )

    def on(key):  # a switch: the locked value, or whether the form ticked it
        return s.get(key) if s.locked(key) else bool(form.get(key))

    # Only when the form turns Wi-Fi on: a config file that locks both is for its owner to fix.
    if not problem and not s.locked("wifi.enabled") and form.get("wifi.enabled") and not on("leases.enabled"):
        problem = "Read Wi-Fi clients needs router leases on: the clients are read at each lease scan."
    keys = ["proxmox.url", "proxmox.token_id", "proxmox.verify_tls", "proxmox.interval"]
    keys += ["leases.enabled", "leases.interval", "leases.ipv6", "wifi.enabled"]
    if "docker.url" in form:  # a form without them (an older page) leaves the newer sources alone
        docker = value("docker.url")
        problem = problem or (check_docker(docker) if docker else None)  # an empty address turns Docker off
        problem = problem or check_tailnet(value("tailscale.tailnet"))
        problem = problem or _whole_numbers(form, SOURCE_INTERVALS, 0)
        keys += SOURCE_KEYS
    if problem:
        flash(problem, "error")
        return _back("import")
    _flash_saved(_save(keys, form))
    return _back("import")


@bp.post("/settings/sources/test")
def source_test():
    """Scan one source without recording anything: does it answer, and how many devices does it list?"""
    kind = sources.SOURCES.get(request.form.get("source", "")) or abort(404)
    if not kind.enabled(settings()):
        flash(f"{kind.label} is not set up. Save its settings first.", "error")
        return _back("import")
    try:
        found = len(kind.make(settings(), ext()["adapter"]).scan().devices)
    except (SourceError, AdapterError) as e:
        flash(f"{kind.label}: {e}", "error")
    except Exception as e:  # a bug in a source must not break the page
        log.exception("Testing %s failed", kind.label)
        flash(f"{kind.label}: unexpected error: {e}", "error")
    else:
        flash(f"{kind.label} works: it lists {found} device{'s' if found != 1 else ''}. The inbox was not changed.")
    return _back("import")


@bp.post("/settings/telemetry")
def telemetry_settings():
    form, s = request.form, settings()
    problem = _whole_numbers(form, {"telemetry.interval": "Read every"}, tm.MIN_INTERVAL)
    problem = problem or _whole_numbers(form, TELEMETRY_DAYS, 1)
    wan = form.get("telemetry.wan_interface", "").strip()
    if not problem and not s.locked("telemetry.wan_interface") and not WAN_NAME.fullmatch(wan):
        problem = "Internet interface: use its name under Network › Interfaces on the router, such as wan."
    if problem:
        flash(problem, "error")
        return _back("telemetry")
    _flash_saved(_save(["telemetry.enabled", "telemetry.interval", "telemetry.wan_interface", *TELEMETRY_DAYS], form))
    return _back("telemetry")


@bp.post("/settings/telemetry/check")
def telemetry_check():
    try:
        status = tm.poll(con(), settings(), ext()["adapter"])
    except AdapterError as e:
        flash(str(e), "error")
    else:
        if status["ok"]:
            flash(f"The router reported traffic for {status['devices']} addresses.")
    return _back("telemetry")  # a failed reading is shown in the section


@bp.post("/settings/telemetry/delete")
def telemetry_delete():
    tm.delete_all(con(), settings())
    try:
        con().execute("VACUUM")
    except sqlite3.OperationalError:
        pass  # busy: the freed space is reused by new rows anyway
    flash("Deleted the collected traffic.")
    return _back("telemetry")


@bp.post("/settings/uptime")
def uptime_settings():
    form, s = request.form, settings()
    problem = _whole_numbers(form, {"uptime.interval": "Check every"}, 0) or _whole_numbers(form, UPTIME_FIELDS, 1)
    if not problem and not s.locked("uptime.interval") and 0 < int(form["uptime.interval"]) < uptime.MIN_INTERVAL:
        problem = f"Check every: {uptime.MIN_INTERVAL} seconds or more, or off."
    if problem:
        flash(problem, "error")
    else:
        _flash_saved(_save(["uptime.interval", *UPTIME_FIELDS], form))
    return _back("uptime")


@bp.post("/settings/notify")
def notify_rules():
    form, s = request.form, settings()
    problem = _whole_numbers(
        form,
        {
            "notify.cooldown": "Same message again after",
            "notify.spike_mbps": "Spike above",
            "notify.spike_factor": "And above",
        },
        0,
    ) or _whole_numbers(form, {"notify.max_per_hour": "At most", "notify.history_days": "Keep the history for"}, 1)
    quiet = [form.get(k, "").strip() for k in ("notify.quiet_start", "notify.quiet_end")]
    if not problem and not (s.locked("notify.quiet_start") or s.locked("notify.quiet_end")):
        if any(quiet) and not all(notify.TIME_RE.fullmatch(t) for t in quiet):
            problem = "Quiet hours: give both times, such as 22:00 and 07:30, or neither."
    tag = val.clean_tags(form.get("notify.watch_tag", ""))
    if not problem and "," in tag:
        problem = "Offline alerts for hosts tagged: one tag only."
    if problem:
        flash(problem, "error")
        return _back("notifications")
    keys = [
        "notify.cooldown",
        "notify.max_per_hour",
        "notify.quiet_start",
        "notify.quiet_end",
        "notify.spike_mbps",
        "notify.spike_factor",
        "notify.history_days",
    ]
    errs = _save(keys, form)
    if not s.locked("notify.watch_tag"):
        s.set("notify.watch_tag", tag)
    _flash_saved(errs)
    return _back("notifications")


@bp.post("/settings/notify/channels", defaults={"channel_id": None})
@bp.post("/settings/notify/channels/<int:channel_id>")
def notify_save(channel_id: int | None):
    events = request.form.getlist("events")
    saved, problems = notify.save_channel(con(), request.form, events, channel_id)
    if saved:
        flash(f"Saved {saved['name']}. Send a test to check it.")
        return _back("notifications")
    if problems[0].field == "id":
        abort(404)
    if problems[0].field == "kind":
        abort(400, problems[0].message)
    flash("Check the channel form.", "error")
    form = {
        "id": channel_id,
        "kind": notify.channel(con(), channel_id)["kind"] if channel_id else request.form["kind"],  # checked above
        "fields": request.form.to_dict(),
        "events": events,
        "enabled": bool(request.form.get("enabled")),
    }
    return render(form, problems, 422)


@bp.post("/settings/notify/channels/<int:channel_id>/test")
def notify_test(channel_id: int):
    c = notify.channel(con(), channel_id) or abort(404)
    error = notify.send_test(con(), settings(), c)
    if error:
        flash(f"{c['name']}: {error}", "error")
    else:
        flash(f"Sent a test message to {c['name']}.")
    return _back("notifications")


@bp.post("/settings/notify/channels/<int:channel_id>/delete")
def notify_delete(channel_id: int):
    c = notify.channel(con(), channel_id) or abort(404)
    notify.delete_channel(con(), channel_id)
    flash(f"Deleted {c['name']}. Its history is kept.")
    return _back("notifications")


@bp.get("/settings/notifications")
def notify_history():
    return render_template(
        "notifications.html",
        rows=notify.history(con()),
        events=notify.EVENTS,
        days=settings().get("notify.history_days"),
    )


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


@bp.post("/settings/backup")
def backup_schedule():
    form, s = request.form, settings()
    problem = _whole_numbers(form, {"backup.interval": "Back up every"}, 0)
    problem = problem or _whole_numbers(form, {"backup.keep": "Keep"}, 1)
    folder = form.get("backup.dir", "").strip()
    if not problem and not s.locked("backup.dir") and folder and not Path(folder).is_absolute():
        problem = "Folder: give a full path, such as /mnt/backup/ip-manager."
    secrets = s.get("backup.secrets") if s.locked("backup.secrets") else bool(form.get("backup.secrets"))
    if not problem and secrets and not backup.passphrase(config())[0]:
        problem = f"Put the passphrase in {backup.passphrase_path(config())} or set {backup.PASSPHRASE_ENV} first."
    if problem:
        flash(problem, "error")
        return _back("backup")
    _flash_saved(_save(["backup.interval", "backup.keep", "backup.dir", "backup.secrets"], form))
    return _back("backup")


@bp.post("/settings/audit")
def audit_settings():
    problem = _whole_numbers(request.form, {"audit.days": "Keep the audit log for"}, 1)
    if problem:
        flash(problem, "error")
    else:
        _flash_saved(_save(["audit.days"], request.form))
    return _back("audit")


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
