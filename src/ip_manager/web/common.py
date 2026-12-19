"""Per-request helpers shared by the blueprints."""

from __future__ import annotations

import logging
import secrets
import threading
from pathlib import Path

from flask import current_app, g

from .. import db, export, inbox
from ..config import Config, write_private
from ..inventory import Inventory
from ..sync import DnsSyncer, Syncer

log = logging.getLogger(__name__)


def ext() -> dict:
    """What create_app stored for this app: config, adapter, dns_adapter, background, throttle."""
    return current_app.extensions["ipm"]


def config() -> Config:
    return ext()["config"]


def con():
    if "db" not in g:
        g.db = db.connect(config().database)
    return g.db


def settings() -> db.Settings:
    return db.Settings(con(), config())


def inv() -> Inventory:
    return Inventory(con())


def syncer(target: str = "router") -> Syncer:
    """The sync of the router, or of the DNS server with ``target="dns"``."""
    if target == "dns":
        return DnsSyncer(con(), settings(), ext()["dns_adapter"])
    return Syncer(con(), settings(), ext()["adapter"])


def mark_online(hosts: list[dict]) -> list[dict]:
    """Set ``online`` on each host: heard from within the last ``offline_after`` minutes."""
    return inbox.mark_online(hosts, settings().get("offline_after"))


def changed(message: str) -> None:
    """Run the git export for a change, in the background unless the app was built with background=False."""
    if not settings().get("git_export.enabled"):
        return
    cfg = config()
    actor = g.user["username"] if g.get("user") else "system"

    def job():
        c = db.connect(cfg.database)
        try:
            export.export_now(c, db.Settings(c, cfg), f"{message} ({actor})")
        finally:
            c.close()

    if ext()["background"]:
        threading.Thread(target=job, daemon=True).start()
    else:
        job()


def setup_code_path(cfg: Config | None = None) -> Path:
    return Path((cfg or config()).get("data_dir")) / "setup-code"


def ensure_setup_code(cfg: Config | None = None) -> str:
    """First run: a one-time code in the data dir proves the person creating the admin owns the server."""
    path = setup_code_path(cfg)
    if not path.exists():
        write_private(path, secrets.token_hex(4) + "\n")
        log.warning("No users yet. The setup code is in %s", path)
    return path.read_text().strip()


def by_field(problems) -> dict[str, list]:
    out: dict[str, list] = {}
    for p in problems:
        out.setdefault(p.field, []).append(p)
    return out
