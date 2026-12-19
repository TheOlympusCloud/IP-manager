"""The REST API, version 1: subnets, hosts, aliases, inbox actions and sync, as JSON under /api/v1.

Writes go through the same validation as the pages. Requests carry a personal API token
(``Authorization: Bearer ipm_…``, see ip_manager.tokens) or the browser session. With a token,
a GET needs the ``read`` scope, a change the ``write`` scope, and anything that contacts the
router the ``sync`` scope. The OpenAPI description is in ``data/openapi.yaml``, served at
/api/v1/openapi.json; docs/api.md has examples.
"""

from __future__ import annotations

import hmac
import json
from dataclasses import asdict
from functools import cache
from importlib.resources import files

import yaml
from flask import Blueprint, abort, current_app, g, jsonify, request, url_for

from .. import auth, devices, uptime, wol
from .. import inbox as ib
from .. import validation as val
from ..audit import ACTOR
from ..sync import AdapterError
from ..tokens import Tokens
from . import traffic
from .common import changed, con, config, ext, inv, mark_online, settings, syncer

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")
SUBNET_FIELDS = (
    "name",
    "cidr",
    "vlan",
    "gateway",
    "dhcp_start",
    "dhcp_end",
    "notes",
    "ipv6_mode",
    "ipv6_prefix",
    "ipv6_iface",
    *val.DHCP_FIELDS,
)
HOST_FIELDS = (
    "hostname",
    "subnet_id",
    "ip",
    "ipv6",
    "mac",
    "type",
    "tags",
    "aliases",
    "notes",
    "check_ping",
    "check_ports",
    *val.DHCP_FIELDS,
)
APPROVE_FIELDS = ("hostname", "subnet_id", "ip", "ipv6", "type", "tags")
SYNC_FIELDS = ("replace_clashing", "fingerprint")
BOOLEANS = {"replace_clashing", "check_ping"}
LINES = {"dhcp_options"}  # lists whose items may hold commas: one per line


def scope(name: str):
    """The token scope a view needs, when it is not "read" for GET and "write" otherwise."""

    def mark(view):
        view.scope = name
        return view

    return mark


def required_scope() -> str | None:
    """The scope this request needs with a token, or None where tokens do not work."""
    if request.endpoint in traffic.TOKEN_ENDPOINTS:
        return "read"
    if not (request.endpoint or "").startswith("api_v1."):
        return None
    default = "read" if request.method in ("GET", "HEAD") else "write"
    return getattr(current_app.view_functions[request.endpoint], "scope", default)


def fail(status: int, message: str, headers: dict | None = None, **extra):
    return jsonify(error=message, **extra), status, headers or {}


def authenticate():
    """Sign a request in with its bearer token: the gate calls this for every /api/ request that has one.
    Returns an error response, or None to go on."""
    key = request.remote_addr or "?"
    throttle = ext()["api_throttle"]
    secret = request.headers["Authorization"][7:].strip()
    store = Tokens(con())
    token = store.check(secret)
    if token is None:
        # A personal token is 256 random bits, so it passes a block; anything else, the shared token too, does not.
        if throttle.blocked(key):
            return fail(
                429,
                "Too many requests with a bad token from this address. Try again in 15 minutes.",
                {"Retry-After": str(throttle.window)},
            )
        legacy = ext()["api_token"]
        if legacy and hmac.compare_digest(secret.encode(), legacy.encode()):
            if request.method == "GET" and request.endpoint in traffic.TOKEN_ENDPOINTS:
                return None
            return fail(
                403,
                "The shared traffic API token opens the traffic API only. Make a personal token on the Account page.",
            )
        throttle.fail(key)
        return fail(401, "Unknown, expired or revoked API token.", {"WWW-Authenticate": 'Bearer error="invalid_token"'})
    if request.routing_exception is not None:
        return None  # a valid token on an unknown path or method: answer 404 or 405
    need = required_scope()
    if need is None:
        return fail(403, "API tokens work for /api/v1 and the traffic API only.")
    if need not in token["scopes"]:
        return fail(403, f"This token does not have the {need} scope.")
    if need != "read" and token["role"] != "admin":
        return fail(403, f"{token['username']} is read only, so the token can only read.")
    g.user = auth.Users(con()).get(token["user_id"])
    ACTOR.set(f"{token['username']} (token {token['name']})")
    store.touch(token)
    return None


def _body(fields: tuple[str, ...]) -> dict:
    """The JSON object sent, with lists joined by commas and null as empty, as the validation expects."""
    data = request.get_json(silent=True) if request.get_data() else {}  # get_data: a chunked body has no length
    if not isinstance(data, dict):
        abort(400, "Send a JSON object, with Content-Type: application/json.")
    unknown = sorted(set(data) - set(fields))
    if unknown:
        abort(400, f"Unknown field {', '.join(unknown)}. Known fields: {', '.join(fields)}.")
    out = {}
    for k, v in data.items():
        if isinstance(v, dict) or (isinstance(v, list) and any(isinstance(x, dict | list) for x in v)):
            abort(400, f"{k}: expected a value or a list of values.")
        if isinstance(v, bool) != (k in BOOLEANS):
            abort(400, f"{k}: expected true or false." if k in BOOLEANS else f"{k}: expected text or a number.")
        out[k] = ("\n" if k in LINES else ",").join(map(str, v)) if isinstance(v, list) else "" if v is None else v
    return out


def _problems(problems: list[val.Problem]):
    return fail(422, "Not saved: fix the problems and try again.", problems=[p.as_dict() for p in val.errors(problems)])


def _warnings(problems: list[val.Problem]) -> list[dict]:
    return [p.as_dict() for p in problems if p.warning]


def _hosts(rows: list[dict]) -> list[dict]:
    """``rows`` as the API shows them, with ``online`` and ``up``: the uptime check answers (True), does not
    (False), or None when the host has no check, no result yet, or checks are stopped."""
    states = uptime.states(con()) if settings().get("uptime.interval") > 0 else {}
    for h in mark_online(rows):
        up = states.get(h["id"], {}).get("up") if uptime.checked(h) else None
        h["up"] = None if up is None else bool(up)
    return [_host(h) for h in rows]


def _dhcp_lists(row: dict) -> dict:
    """``row`` with its DNS servers and DHCP options as lists."""
    return {
        **row,
        "dhcp_dns": [x for x in row["dhcp_dns"].split(",") if x],
        "dhcp_options": row["dhcp_options"].split(),
    }


def _host(h: dict) -> dict:
    out = {k: h[k] for k in ("id", "hostname", "subnet_id", "ip", "ipv6", "mac", "type", "notes", "source")}
    return {
        **out,
        "ipv6_address": h["ipv6_address"] or None,
        "subnet": h["subnet_name"],
        "tags": [t for t in h["tags"].split(",") if t],
        "aliases": val.split_aliases(h["aliases"]),
        "check_ping": bool(h["check_ping"]),
        "check_ports": [int(p) for p in h["check_ports"].split(",") if p],
        **_dhcp_lists({k: h[k] for k in val.DHCP_FIELDS}),
        "online": h.get("online", False),
        "up": h.get("up"),
        **{k: h[k] for k in ("last_seen", "missing_since", "created_at", "updated_at")},
    }


def _host_out(h: dict) -> dict:
    return _hosts([h])[0]


@bp.get("/status")
def status():
    """What the Overview shows at a glance: hosts down, devices waiting in the inbox, and the router sync."""
    sy = syncer()
    last = sy.last_run()
    return jsonify(
        down=sum(h["up"] is False for h in _hosts(inv().hosts())),
        inbox=ib.Inbox(con()).pending_count(),
        sync={
            "router": bool(settings().get("router.host")),
            "pending": len(sy.pending()),
            "last": {k: last[k] for k in ("kind", "result", "started_at", "error")} if last else None,
        },
    )


@bp.get("/subnets")
def subnets():
    return jsonify(subnets=[_dhcp_lists(s) for s in inv().subnets()])


@bp.post("/subnets")
def subnet_create():
    subnet, problems = inv().save_subnet(_body(SUBNET_FIELDS))
    if subnet is None:
        return _problems(problems)
    changed(f"Add subnet {subnet['name']}")
    location = url_for(".subnet_get", subnet_id=subnet["id"])
    return jsonify(subnet=_dhcp_lists(subnet), warnings=_warnings(problems)), 201, {"Location": location}


@bp.get("/subnets/<int:subnet_id>")
def subnet_get(subnet_id: int):
    return jsonify(subnet=_dhcp_lists(inv().subnet(subnet_id) or abort(404, "No such subnet.")))


@bp.patch("/subnets/<int:subnet_id>")
def subnet_update(subnet_id: int):
    old = inv().subnet(subnet_id) or abort(404, "No such subnet.")
    subnet, problems = inv().save_subnet({**{k: old[k] for k in SUBNET_FIELDS}, **_body(SUBNET_FIELDS)}, subnet_id)
    if subnet is None:
        return _problems(problems)
    changed(f"Update subnet {subnet['name']}")
    return jsonify(subnet=_dhcp_lists(subnet), warnings=_warnings(problems))


@bp.delete("/subnets/<int:subnet_id>")
def subnet_delete(subnet_id: int):
    subnet = inv().subnet(subnet_id) or abort(404, "No such subnet.")
    err = inv().delete_subnet(subnet_id)
    if err:
        return fail(409, f"Can't delete {subnet['name']}. {err}")
    changed(f"Delete subnet {subnet['name']}")
    return "", 204


@bp.get("/subnets/<int:subnet_id>/next-free")
def next_free(subnet_id: int):
    subnet = inv().subnet(subnet_id) or abort(404, "No such subnet.")
    return jsonify(ip=val.next_free(subnet, [h["ip"] for h in inv().hosts()], inv().subnets()))


@bp.get("/hosts")
def hosts():
    """Every host, or those matching the exact ``hostname``, ``ip``, ``mac``, ``subnet_id`` or ``tag`` given."""
    rows = _hosts(inv().hosts())
    want = {k: request.args[k].strip().lower() for k in ("hostname", "ip", "mac", "subnet_id") if k in request.args}
    if "mac" in want:
        want["mac"] = val.normalize_mac(want["mac"]) or want["mac"]
    rows = [h for h in rows if all(str(h[k]) == v for k, v in want.items())]
    if "tag" in request.args:
        rows = [h for h in rows if request.args["tag"] in h["tags"]]
    return jsonify(hosts=rows)


def _save_host(form: dict, host_id: int | None = None):
    host, problems = inv().save_host(form, host_id)
    if host is None:
        return None, _problems(problems)
    changed(f"{'Update' if host_id else 'Add'} host {host['hostname']}")
    return host, _warnings(problems)


@bp.post("/hosts")
def host_create():
    host, out = _save_host(_body(HOST_FIELDS))
    if host is None:
        return out
    location = url_for(".host_get", host_id=host["id"])
    return jsonify(host=_host_out(host), warnings=out), 201, {"Location": location}


@bp.get("/hosts/<int:host_id>")
def host_get(host_id: int):
    return jsonify(host=_host_out(inv().host(host_id) or abort(404, "No such host.")))


def _current(host_id: int) -> dict:
    old = inv().host(host_id) or abort(404, "No such host.")
    return {k: old[k] for k in HOST_FIELDS}


@bp.patch("/hosts/<int:host_id>")
def host_update(host_id: int):
    host, out = _save_host({**_current(host_id), **_body(HOST_FIELDS)}, host_id)
    return out if host is None else jsonify(host=_host_out(host), warnings=out)


@bp.delete("/hosts/<int:host_id>")
def host_delete(host_id: int):
    names = inv().delete_hosts([host_id]) or abort(404, "No such host.")
    changed(f"Delete host {names[0]}")
    return "", 204


@bp.post("/hosts/<int:host_id>/aliases")
def alias_add(host_id: int):
    form = _current(host_id)
    name = val.split_aliases(str(_body(("name",)).get("name", "")))
    if len(name) != 1:
        abort(400, "Give one alias as name.")
    host, out = _save_host({**form, "aliases": f"{form['aliases']},{name[0]}"}, host_id)
    return out if host is None else jsonify(host=_host_out(host), warnings=out)


@bp.delete("/hosts/<int:host_id>/aliases/<name>")
def alias_delete(host_id: int, name: str):
    form = _current(host_id)
    aliases = val.split_aliases(form["aliases"])
    if name.lower() not in aliases:
        abort(404, f"{name} is not an alias of this host.")
    host, out = _save_host({**form, "aliases": ",".join(a for a in aliases if a != name.lower())}, host_id)
    return out if host is None else jsonify(host=_host_out(host), warnings=out)


@bp.post("/hosts/<int:host_id>/wake")
@scope("sync")
def host_wake(host_id: int):
    """Send the host a Wake-on-LAN magic packet, through the router or, failing that, from this server."""
    host = inv().host(host_id) or abort(404, "No such host.")
    _body(())
    try:
        return jsonify(sent=wol.wake(syncer(), host))
    except wol.WakeError as e:
        return fail(409, str(e))


def _device(d: dict) -> dict:
    out = {k: d[k] for k in ("id", "source", "mac", "ip", "ipv6", "name", "label", "first_seen", "last_seen")}
    out["ignored_at"] = d["ignored_at"]
    out["dhcp"] = bool(d["dhcp"])
    if "suggestion" in d:
        s = d["suggestion"]
        out["vendor"], out["kind"] = d["vendor"], d["kind"]
        a = d["announced"]
        out["announced"] = {k: a[k] for k in ("name", "host", "model", "via")} if a else None
        out["suggestion"] = {
            **{k: s[k] or None for k in ("hostname", "subnet_id", "ip", "ipv6", "type", "tags")},
            "ok": s["ok"],
            "problems": [p.as_dict() for p in s["problems"]],
        }
    return out


@bp.get("/inbox")
def inbox():
    """Pending devices, with a suggestion for each; ``?status=ignored`` lists the ignored ones."""
    box = ib.Inbox(con())
    if request.args.get("status", "pending") == "ignored":
        return jsonify(devices=[_device(d) for d in box.ignored()])
    return jsonify(devices=[_device(d) for d in box.pending(devices.oui_path(config()))])


def _pending(device_id: int, status: str = "pending") -> dict:
    return ib.Inbox(con()).get(device_id, status) or abort(404, f"No {status} device with this ID.")


@bp.post("/inbox/<int:device_id>/approve")
def inbox_approve(device_id: int):
    """Fields left out are taken from the suggestion, so an empty body approves it as suggested."""
    box = ib.Inbox(con())
    listed = next((d for d in box.pending(devices.oui_path(config())) if d["id"] == device_id), None)
    suggestion = listed["suggestion"] if listed else ib.suggest(_pending(device_id), inv().subnets(), inv().hosts())
    form = {**{k: suggestion[k] for k in APPROVE_FIELDS}, **_body(APPROVE_FIELDS)}
    host, problems = box.approve(device_id, form)
    if host is None:
        return _problems(problems)
    changed(f"Approve {host['hostname']} from the inbox")
    return jsonify(host=_host_out(host), warnings=_warnings(problems)), 201


@bp.post("/inbox/<int:device_id>/merge")
def inbox_merge(device_id: int):
    _pending(device_id)
    try:
        host_id = int(_body(("host_id",)).get("host_id") or 0)
    except (TypeError, ValueError):
        host_id = 0
    if not inv().host(host_id):
        abort(422, "Give the host_id of an existing host to merge the device into.")
    host, problems = ib.Inbox(con()).merge(device_id, host_id)
    if host is None:
        return _problems(problems)
    changed(f"Merge a found device into {host['hostname']}")
    return jsonify(host=_host_out(host), warnings=_warnings(problems))


@bp.post("/inbox/<int:device_id>/ignore")
def inbox_ignore(device_id: int):
    _pending(device_id)
    ib.Inbox(con()).ignore(device_id)
    return "", 204


@bp.post("/inbox/<int:device_id>/restore")
def inbox_restore(device_id: int):
    _pending(device_id, "ignored")
    ib.Inbox(con()).restore(device_id)
    return "", 204


def _change(c) -> dict:
    return {"op": c.op, "old": asdict(c.old) if c.old else None, "new": asdict(c.new) if c.new else None}


def _sync_target() -> str:
    """``?target=``: the router (the default) or the DNS server."""
    target = request.args.get("target") or "router"
    if target not in ("router", "dns"):
        abort(400, "target: router or dns.")
    return target


@bp.get("/sync/pending")
def sync_pending():
    """Changes since the last apply, without contacting the router."""
    return jsonify(changes=[_change(c) for c in syncer(_sync_target()).pending()])


@bp.get("/sync/preview")
@scope("sync")
def sync_preview():
    try:
        p = syncer(_sync_target()).preview()
    except AdapterError as e:
        return fail(409, str(e))
    return jsonify(
        changes=[_change(c) for c in p.changes],
        clashing=[{"router_id": rid, "entry": asdict(f), "clashes_with": asdict(d)} for rid, f, d in p.conflicts],
        diff=[{"kind": kind, "line": line} for kind, line in p.diff],
        fingerprint=p.fingerprint,
        uncommitted=p.uncommitted,
    )


def _sync(dry_run: bool):
    body = _body(SYNC_FIELDS)
    try:
        run_id = syncer(_sync_target()).run(
            ACTOR.get(),
            dry_run=dry_run,
            adopt=body.get("replace_clashing", False),
            expect=str(body.get("fingerprint") or "") or None,
        )
    except AdapterError as e:  # another sync is running
        return fail(409, str(e))
    run = dict(con().execute("SELECT * FROM sync_runs WHERE id = ?", (run_id,)).fetchone())
    out = {k: run[k] for k in ("id", "target", "router", "kind", "result", "actor", "started_at", "duration", "error")}
    out["changes"] = json.loads(run["summary"])
    out["steps"] = json.loads(run["steps"])
    return jsonify(run=out), 409 if run["result"] == "failed" else 200


@bp.post("/sync/dry-run")
@scope("sync")
def sync_dry_run():
    return _sync(dry_run=True)


@bp.post("/sync/apply")
@scope("sync")
def sync_apply():
    return _sync(dry_run=False)


@cache
def _spec() -> dict:
    return yaml.safe_load(files("ip_manager").joinpath("data/openapi.yaml").read_text())


@bp.get("/openapi.json")
def openapi():
    return jsonify({**_spec(), "servers": [{"url": request.script_root + bp.url_prefix}]})
