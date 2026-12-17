"""The inbox page: devices found by the import sources, approved, merged or ignored one by one."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, url_for

from .. import sources
from ..inbox import Inbox, scan
from ..sources import SourceError
from ..sync import AdapterError
from .common import by_field, changed, con, ext, inv, settings

bp = Blueprint("inbox", __name__)


def set_up() -> list[str]:
    """Names of the sources that are configured (a source whose settings are broken counts)."""
    out = []
    for name, kind in sources.SOURCES.items():
        try:
            if kind.make(settings(), ext()["adapter"]) is None:
                continue
        except (SourceError, AdapterError):
            pass
        out.append(name)
    return out


def _render(edit: int | None = None, form=None, problems=(), status: int = 200):
    ib, s = Inbox(con()), settings()
    view = "ignored" if request.args.get("view") == "ignored" else "pending"
    active = set_up()
    scans = {name: s.state(f"scan.{name}") for name in active}
    page = render_template(
        "inbox.html",
        view=view,
        rows=ib.pending() if view == "pending" else ib.ignored(),
        counts=ib.counts(),
        edit=edit if edit is not None else request.args.get("edit", type=int),
        merge=request.args.get("merge", type=int),
        form=form,
        problems=by_field(problems),
        failed={n: r for n, r in scans.items() if r and not r["ok"]},
        last_scan=max((r["at"] for r in scans.values() if r), default=None),
        set_up=active,
        labels={n: k.label for n, k in sources.SOURCES.items()},
        subnets=inv().subnets(),
        hosts=inv().hosts(),
    )
    return page, status


@bp.get("/inbox")
def page():
    return _render()


@bp.post("/inbox/scan")
def scan_now():
    back = (
        redirect(url_for("settings.page") + "#import")
        if request.form.get("back") == "settings"
        else redirect(url_for("inbox.page"))
    )
    try:
        results = scan(con(), settings(), ext()["adapter"], only=request.form.get("source") or None)
    except SourceError as e:
        flash(str(e), "error")
        return back
    if not results:
        flash("No import source is set up. Connect a router or Proxmox in Settings.", "error")
    elif all(r["ok"] for r in results.values()):
        new = sum(r["new"] for r in results.values())
        flash(f"Found {new} new device{'s' if new != 1 else ''}." if new else "Scanned. Nothing new.")
    return back  # a failed source is shown in a banner


@bp.post("/inbox/<int:discovery_id>/approve")
def approve(discovery_id: int):
    ib = Inbox(con())
    host, problems = ib.approve(discovery_id, request.form)
    if host:
        changed(f"Approve {host['hostname']} from the inbox")
        flash(f"Approved {host['hostname']} · {host['ip']}. It waits on the Sync page until you apply.")
        return redirect(url_for("inbox.page"))
    if ib.get(discovery_id) is None:
        flash(problems[0].message, "error")
        return redirect(url_for("inbox.page"))
    return _render(discovery_id, request.form, problems, 422)


@bp.post("/inbox/<int:discovery_id>/merge")
def merge(discovery_id: int):
    host, problems = Inbox(con()).merge(discovery_id, request.form.get("host_id", type=int) or 0)
    if host:
        changed(f"Merge a found device into {host['hostname']}")
        flash(f"Merged into {host['hostname']}. It waits on the Sync page until you apply.")
    else:
        flash(next(p.message for p in problems if not p.warning), "error")
    return redirect(url_for("inbox.page"))


@bp.post("/inbox/<int:discovery_id>/ignore")
def ignore(discovery_id: int):
    Inbox(con()).ignore(discovery_id)
    flash("Ignored. It stays out of the inbox if it shows up again.")
    return redirect(url_for("inbox.page"))


@bp.post("/inbox/<int:discovery_id>/restore")
def restore(discovery_id: int):
    Inbox(con()).restore(discovery_id)
    flash("Back in the inbox.")
    return redirect(url_for("inbox.page", view="ignored"))
