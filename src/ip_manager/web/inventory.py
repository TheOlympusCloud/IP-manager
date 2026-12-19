"""Overview, subnets, hosts, CSV import/export, and the two JSON endpoints the host form uses."""

from __future__ import annotations

import csv
import io
import ipaddress
import time

from flask import Blueprint, Response, abort, flash, jsonify, redirect, render_template, request, url_for

from .. import devices, netbox, sources, uptime, wifi, wol
from .. import telemetry as tm
from .. import validation as val
from ..inbox import Inbox
from ..sources import discovery
from ..sync import ADAPTERS, dhcp_rows
from .common import by_field, changed, con, config, inv, mark_online, settings, syncer
from .traffic import RANGE_LABELS, chart_view, day_totals, range_arg
from .traffic import enabled as telemetry_on

bp = Blueprint("inventory", __name__)


def _in(subnet, hosts):
    """Hosts anywhere in the subnet's range, including those of the subnets inside it."""
    net = val.network(subnet)
    return [h for h in hosts if ipaddress.IPv4Address(h["ip"]) in net]


def _rows(i, subnets, hosts):
    """Each subnet with its usage and ``depth``: how many subnets it sits inside (0 for a top-level one)."""
    return [({**s, "depth": len(val.around(s, subnets))}, i.usage(s, _in(s, hosts))) for s in subnets]


@bp.get("/")
def overview():
    i = inv()
    hosts = mark_online(i.hosts())
    rows = _rows(i, i.subnets(), hosts)
    sy = syncer()
    traffic = None
    if telemetry_on():
        now = time.time()
        traffic = tm.summary(con(), hosts, i.subnets(), "24h", now)
        traffic["top"] = traffic["top"][:6]
        traffic["chart"] = chart_view(tm.series(con(), "24h", now))
        traffic["status"] = settings().state("telemetry.status")
    checked = [h for h in hosts if uptime.checked(h)]
    checking = checked and settings().get("uptime.interval") > 0
    states = uptime.states(con())
    down = [(h, states[h["id"]]) for h in checked if states.get(h["id"], {}).get("up") == 0]
    unknown = sum(states.get(h["id"], {}).get("up") is None for h in checked)
    last = settings().state("uptime.status")
    found = [d["source"] for d in Inbox(con()).grouped("pending")]
    snap = wifi.snapshot(settings())
    on_wifi = list(snap["clients"].values()) if snap else []
    labels = {n: k.label for n, k in sources.SOURCES.items()}
    return render_template(
        "overview.html",
        rows=rows,
        hosts=hosts,
        online=sum(h["online"] for h in hosts),
        seen=any(h["last_seen"] for h in hosts),
        found=", ".join(f"{found.count(n)} from {labels[n]}" for n in labels if n in found),
        last=sy.last_run(),
        last_ok=sy.last_run(("applied", "no_changes")),
        pending=len(sy.pending()),
        router=settings().get("router.host"),
        total=sum(u["size"] for s, u in rows if not s["depth"]),
        used=sum(u["used"] for s, u in rows if not s["depth"]),
        traffic=traffic,
        wifi={"snap": snap, "count": len(on_wifi), "groups": wifi.groups(on_wifi)} if snap else None,
        uptime={
            "checked": len(checked),
            "down": sorted(down, key=lambda x: x[1]["since"]),
            "unknown": unknown,
            "failed": last if last and last.get("ok") is False else None,
        }
        if checking
        else None,
    )


def _render_subnets(drawer=None, form=None, problems=()):
    i = inv()
    rows = _rows(i, i.subnets(), i.hosts())
    page = render_template("subnets.html", rows=rows, drawer=drawer, form=form or {}, problems=by_field(problems))
    return page, 422 if problems else 200


@bp.get("/subnets")
def subnets():
    return _render_subnets()


@bp.route("/subnets/new", methods=["GET", "POST"])
def subnet_new():
    if request.method == "POST":
        subnet, problems = inv().save_subnet(request.form)
        if subnet:
            changed(f"Add subnet {subnet['name']}")
            flash(f"Added {subnet['name']}")
            return redirect(url_for("inventory.subnet_detail", subnet_id=subnet["id"]))
        return _render_subnets("subnet", request.form, problems)
    return _render_subnets("subnet")


def _render_subnet(subnet_id, drawer=None, form=None, problems=()):
    i = inv()
    subnet = i.subnet(subnet_id) or abort(404)
    subnets = i.subnets()
    hosts = _in(subnet, i.hosts())
    net = val.network(subnet)
    inside = val.inside(subnet, subnets)
    children = [c for c in inside if not val.around(c, inside)]
    blocks = max(1, net.num_addresses // 256)
    block = min(max(request.args.get("block", 0, type=int), 0), blocks - 1)
    selected = request.args.get("ip")
    cells = i.cells(subnet, hosts, subnets, block)
    sel = next((c for c in cells if c["ip"] == selected), None)
    if sel is None and selected:
        try:
            n = int(ipaddress.IPv4Address(selected)) - int(net.network_address)
            if 0 <= n < net.num_addresses:
                return redirect(url_for("inventory.subnet_detail", subnet_id=subnet_id, block=n // 256, ip=selected))
        except ValueError:
            pass
    page = render_template(
        "subnet.html",
        subnet=subnet,
        parents=val.around(subnet, subnets)[::-1],
        children=children,
        home=val.subnet_of(sel["ip"], subnets) if sel else None,
        usage=i.usage(subnet, hosts),
        cells=cells,
        sel=sel,
        block=block,
        block_labels=[f"{ipaddress.IPv4Address(int(net.network_address) + b * 256)}/24" for b in range(blocks)],
        pool_label=val.pool_label(subnet),
        v6=sorted((h for h in hosts if h["ipv6"]), key=lambda h: ipaddress.IPv6Address(h["ipv6"])),
        drawer=drawer,
        form=form or subnet,
        problems=by_field(problems),
    )
    return page, 422 if problems else 200


@bp.get("/subnets/<int:subnet_id>")
def subnet_detail(subnet_id: int):
    return _render_subnet(subnet_id)


@bp.route("/subnets/<int:subnet_id>/edit", methods=["GET", "POST"])
def subnet_edit(subnet_id: int):
    old = inv().subnet(subnet_id) or abort(404)
    if request.method == "POST":
        subnet, problems = inv().save_subnet(request.form, subnet_id)
        if subnet:
            changed(f"Update subnet {subnet['name']}")
            flash(f"Saved {subnet['name']}")
            return redirect(url_for("inventory.subnet_detail", subnet_id=subnet_id))
        return _render_subnet(subnet_id, "subnet", {**request.form, "id": subnet_id}, problems)
    return _render_subnet(subnet_id, "subnet", old)


@bp.post("/subnets/<int:subnet_id>/delete")
def subnet_delete(subnet_id: int):
    subnet = inv().subnet(subnet_id) or abort(404)
    err = inv().delete_subnet(subnet_id)
    if err:
        flash(f"Can't delete {subnet['name']}. {err}", "error")
        return redirect(url_for("inventory.subnet_detail", subnet_id=subnet_id))
    changed(f"Delete subnet {subnet['name']}")
    flash(f"Deleted {subnet['name']}")
    return redirect(url_for("inventory.subnets"))


def filtered_hosts():
    hosts = mark_online(inv().hosts())
    q = request.args.get("q", "").strip().lower()
    f = {k: request.args.get(k, "") for k in ("subnet", "type", "source", "online")}
    if q:
        oui = devices.oui_path(config())

        def match(h: dict) -> bool:
            fields = (h["hostname"], h["ip"], h["ipv6_address"] or h["ipv6"], h["mac"] or "", h["tags"], h["aliases"])
            fields += (h["notes"].lower(),)
            return any(q in x for x in fields) or q in devices.vendor(h["mac"], oui).lower()

        hosts = [h for h in hosts if match(h)]
    if f["subnet"]:
        subnet = inv().subnet(int(f["subnet"])) if f["subnet"].isdigit() else None
        hosts = _in(subnet, hosts) if subnet else []
    if f["type"]:
        hosts = [h for h in hosts if h["type"] == f["type"]]
    if f["source"]:
        hosts = [h for h in hosts if h["source"] == f["source"]]
    if f["online"]:
        hosts = [h for h in hosts if h["online"]]
    if request.args.get("sort") == "ip":
        hosts.sort(key=lambda h: ipaddress.IPv4Address(h["ip"]))
    return hosts, q, f


def _render_hosts(drawer=None, form=None, problems=(), host=None):
    hosts, q, f = filtered_hosts()
    i = inv()
    traffic = day_totals(i.hosts(), i.subnets())
    if traffic is not None and request.args.get("sort") == "traffic":
        hosts.sort(key=lambda h: traffic.get(h["id"], 0), reverse=True)
    page = render_template(
        "hosts.html",
        hosts=hosts,
        total=len(i.hosts()),
        subnets=i.subnets(),
        q=q,
        f=f,
        sort=request.args.get("sort", "hostname"),
        sources=("manual", "import", *sources.SOURCES),
        drawer=drawer,
        form=form or {},
        host=host,
        problems=by_field(problems),
        traffic=traffic,
        traffic_max=max((traffic or {}).values(), default=0) or 1,
        wol=settings().get("wol.enabled"),
        states=uptime.states(con()),
        wifi=wifi.snapshot(settings()),
    )
    return page, 422 if val.errors(problems) else 200


@bp.get("/hosts")
def hosts():
    return _render_hosts()


@bp.get("/hosts/<int:host_id>")
def host_detail(host_id: int):
    i = inv()
    host = i.host(host_id) or abort(404)
    range_ = range_arg()
    now = time.time()
    view = chart_view(tm.series(con(), range_, now, host, i.hosts())) if telemetry_on() else None
    check, every = None, settings().get("uptime.interval")
    if uptime.checked(host):
        check = {
            "state": uptime.states(con()).get(host_id),
            "ports": uptime.ports(host),
            "percent": {r: uptime.percent(con(), host_id, r, now) for r in uptime.RANGES},
            "spark": uptime.spark_view(uptime.spark(con(), host_id, now)),
            "interval": max(every, uptime.MIN_INTERVAL) if every > 0 else 0,
            "threshold": settings().get("uptime.flap_threshold"),
            "status": settings().state("uptime.status"),
        }
    snap = wifi.snapshot(settings())
    return render_template(
        "host.html",
        host=mark_online([host])[0],
        view=view,
        range=range_,
        ranges=RANGE_LABELS,
        status=settings().state("telemetry.status"),
        check=check,
        wifi=snap,
        station=snap["clients"].get(host["mac"]) if snap and host["mac"] else None,
        router_name=settings().get("router.name"),
        announced=discovery.announced(con(), host["ip"]),
        dhcp=dhcp_rows(host, i.subnet(host["subnet_id"])) if host["type"] == "reservation" else [],
        dhcp_unwritten=bool(settings().get("router.host"))
        and bool(ADAPTERS.get(settings().get("router.adapter"), ("", None, ()))[2]),
        wol=settings().get("wol.enabled"),
    )


@bp.route("/hosts/new", methods=["GET", "POST"])
def host_new():
    if request.method == "POST":
        host, problems = inv().save_host(request.form)
        if host:
            changed(f"Add host {host['hostname']}")
            flash(f"Added {host['hostname']}. It waits on the Sync page until you apply.")
            return redirect(url_for("inventory.hosts"))
        return _render_hosts("host", request.form, problems)
    form = {"type": "static", "subnet_id": request.args.get("subnet", type=int), "ip": request.args.get("ip", "")}
    if form["subnet_id"] and not form["ip"]:
        subnet = inv().subnet(form["subnet_id"])
        if subnet:
            form["ip"] = val.next_free(subnet, [h["ip"] for h in inv().hosts()], inv().subnets()) or ""
    return _render_hosts("host", form)


@bp.route("/hosts/<int:host_id>/edit", methods=["GET", "POST"])
def host_edit(host_id: int):
    old = inv().host(host_id) or abort(404)
    if request.method == "POST":
        host, problems = inv().save_host(request.form, host_id)
        if host:
            changed(f"Update host {host['hostname']}")
            flash(f"Saved {host['hostname']}")
            return redirect(url_for("inventory.hosts"))
        return _render_hosts("host", request.form, problems, old)
    return _render_hosts("host", old, host=old)


@bp.post("/hosts/<int:host_id>/delete")
def host_delete(host_id: int):
    names = inv().delete_hosts([host_id])
    if names:
        changed(f"Delete host {names[0]}")
        flash(f"Deleted {names[0]}. The router keeps it until you apply.")
    return redirect(url_for("inventory.hosts"))


@bp.post("/hosts/delete")
def hosts_delete():
    names = inv().delete_hosts([int(x) for x in request.form.getlist("ids") if x.isdigit()])
    if names:
        changed(f"Delete {len(names)} hosts: {', '.join(names[:10])}")
        flash(f"Deleted {len(names)} host(s). The router keeps them until you apply.")
    return redirect(url_for("inventory.hosts"))


@bp.post("/hosts/<int:host_id>/wake")
def host_wake(host_id: int):
    host = inv().host(host_id) or abort(404)
    try:
        flash(f"{host['hostname']}: {wol.wake(syncer(), host)}")
    except wol.WakeError as e:
        flash(str(e), "error")
    return redirect(url_for("inventory.host_detail", host_id=host_id))


@bp.post("/hosts/wake")
def hosts_wake():
    if not settings().get("wol.enabled"):
        flash("Wake-on-LAN is off. Turn it on in Settings.", "error")
        return redirect(url_for("inventory.hosts"))
    # shortcut: one router call per host, fine for a handful; batch the etherwake calls if people wake dozens
    sy, sent, failed = syncer(), [], []
    ids = dict.fromkeys(int(x) for x in request.form.getlist("ids") if x.isdigit())
    for host in filter(None, map(inv().host, ids)):
        try:
            wol.wake(sy, host)
            sent.append(host["hostname"])
        except wol.WakeError as e:
            failed.append(f"{host['hostname']}: {e}")
    if sent:
        flash(f"Magic packet sent to {len(sent)} host(s): {', '.join(sent[:10])}")
    if failed:
        flash(f"Not sent to {len(failed)} host(s). {' · '.join(failed[:5])}", "error")
    return redirect(url_for("inventory.hosts"))


@bp.get("/hosts/export.csv")
def hosts_export():
    hosts, _, _ = filtered_hosts()
    dom = settings().get("domain")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["hostname", "fqdn", "ip", "mac", "subnet", "type", "source", "tags", "notes", "aliases", "ipv6"])
    for h in hosts:
        notes = h["notes"]
        # A leading = + - @ would make spreadsheets run the cell as a formula.
        if notes[:1] in ("=", "+", "-", "@"):
            notes = "'" + notes
        fqdn = f"{h['hostname']}.{dom}" if dom else ""
        w.writerow(
            [
                h["hostname"],
                fqdn,
                h["ip"],
                h["mac"] or "",
                h["subnet_name"],
                h["type"],
                h["source"],
                h["tags"],
                notes,
                h["aliases"],
                h["ipv6_address"] or h["ipv6"],
            ]
        )
    return Response(
        buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=hosts.csv"}
    )


@bp.route("/hosts/import", methods=["GET", "POST"])
def hosts_import():
    report = None
    dry = True
    if request.method == "POST":
        dry = bool(request.form.get("dry_run"))
        texts = {}
        for name in ("prefixes", "ranges", "addresses"):
            f = request.files.get(name)
            texts[name] = f.read().decode("utf-8-sig", errors="replace") if f and f.filename else ""
        if not any(texts.values()):
            flash("Choose at least one CSV file.", "error")
        else:
            report = netbox.run(con(), dry_run=dry, **texts)
            n = sum(len(r.created) for r in report.values())
            if n and not dry:
                changed(f"Import {n} records from NetBox CSV")
    return render_template("import.html", report=report, dry=dry)


@bp.post("/api/hosts/check")
def api_host_check():
    _, problems = inv().check_host(request.form, request.form.get("id", type=int))
    return jsonify(problems=[p.as_dict() for p in problems])


@bp.get("/api/subnets/<int:subnet_id>/next-free")
def api_next_free(subnet_id: int):
    subnet = inv().subnet(subnet_id) or abort(404)
    exclude = request.args.get("exclude", type=int)
    used = [h["ip"] for h in inv().hosts() if h["id"] != exclude]
    ip = val.next_free(subnet, used, inv().subnets(), request.args.get("after"))
    return jsonify(ip=ip, pool=val.pool_label(subnet))
