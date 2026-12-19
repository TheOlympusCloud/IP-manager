"""Printable labels for hosts (see docs/labels.md): a preview to print, a PDF, and a PNG per page from app.js."""

from __future__ import annotations

from flask import Blueprint, Response, abort, render_template, request, url_for
from markupsafe import Markup

from .. import labels
from ..config import FIELDS
from .common import settings
from .inventory import filtered_hosts

bp = Blueprint("labels", __name__)
FILTERS = ("q", "subnet", "type", "source", "online", "sort")  # the hosts page's, read by filtered_hosts


def _chosen():
    """What the query asks for: the hosts (?ids=1,2, else the hosts page's filters), the size, the fields
    on each label, the pages, and the query that asks for the same again."""
    hosts, _, _ = filtered_hosts()
    ids = {int(x) for v in request.args.getlist("ids") for x in v.split(",") if x.isdigit()}
    if ids:
        hosts = [h for h in hosts if h["id"] in ids]
    s = settings()
    size = next(
        (k for k in (request.args.get("size"), s.get("labels.size")) if k in labels.SIZES),
        FIELDS["labels.size"].default,
    )
    shown = {k for k in labels.PARTS if request.args.get(k)} if request.args.get("set") else set(labels.PARTS)
    base, dom = s.get("labels.url").rstrip("/"), s.get("domain")
    items = []
    for h in hosts:
        lines = [(h["hostname"], True)]
        lines += [(f"{h['hostname']}.{dom}", False)] if "fqdn" in shown and dom else []
        lines += [(h["ip"], False)] if "ip" in shown else []
        lines += [(h["mac"], False)] if "mac" in shown and h["mac"] else []
        url = None
        if "qr" in shown:
            url = (
                f"{base}/hosts/{h['id']}" if base else url_for("inventory.host_detail", host_id=h["id"], _external=True)
            )
        items.append((h["hostname"], lines, url))
    query = {k: request.args[k] for k in FILTERS if request.args.get(k)}
    if ids:
        query["ids"] = ",".join(map(str, sorted(ids)))
    query |= {"size": size, "set": "1"} | {k: "1" for k in sorted(shown)}
    return hosts, size, shown, labels.pages(labels.SIZES[size], items), query


@bp.get("/labels")
def page():
    hosts, size, shown, pages, query = _chosen()
    sz = labels.SIZES[size]
    return render_template(
        "labels.html",
        hosts=hosts,
        size=size,
        sz=sz,
        sizes=labels.SIZES,
        fields=labels.PARTS,
        shown=shown,
        pages=[(p, Markup(labels.svg(p, sz))) for p in pages],  # noqa: S704 - built from escaped text only
        query=query,
    )


@bp.get("/labels.pdf")
def pdf():
    hosts, size, _, pages, _ = _chosen()
    if not pages:
        abort(404, "No hosts to label.")
    name = hosts[0]["hostname"] if len(hosts) == 1 else "labels"  # hostnames are letters, digits and hyphens
    return Response(
        labels.pdf(pages),
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{name}-{size}.pdf"'},
    )
