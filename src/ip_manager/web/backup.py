"""Settings › Backup: download a backup, the schedule, and restoring one: check, then apply."""

from __future__ import annotations

import hashlib
import time
from datetime import datetime
from pathlib import Path

from flask import Blueprint, Response, flash, redirect, render_template, request, session, url_for

from .. import audit, backup
from ..config import write_private
from .common import con, config, settings

bp = Blueprint("backup", __name__)


def _back():
    return redirect(url_for("settings.page") + "#backup")


def _staged() -> Path:
    """The uploaded backup between its check and the restore (one at a time)."""
    return Path(config().get("data_dir")) / "restore-upload.tar.gz"


@bp.post("/settings/backup/download")
def download():
    phrase = request.form.get("passphrase", "") if request.form.get("secrets") else ""
    try:
        if request.form.get("secrets"):
            backup.check_passphrase(phrase)
            if phrase != request.form.get("passphrase2"):
                raise backup.BackupError("The two passphrases are different.")
        data = backup.create(con(), config(), phrase)
    except (backup.BackupError, OSError) as e:
        flash(f"No backup was made. {e}", "error")
        return _back()
    audit.record(
        con(), "backup", "download", "", "Downloaded a backup" + (" with the keys and secrets" if phrase else "")
    )
    name = f"ip-manager-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz"
    return Response(data, mimetype="application/gzip", headers={"Content-Disposition": f"attachment; filename={name}"})


@bp.post("/settings/backup/restore")
def restore_check():
    f = request.files.get("archive")
    if not f or not f.filename:
        flash("Choose a backup file.", "error")
        return _back()
    data = f.read()
    phrase = request.form.get("passphrase", "")
    try:
        archive = backup.read(data)
        summary = backup.check(archive, con(), config(), phrase)
    except (backup.BackupError, OSError) as e:
        flash(str(e), "error")
        return _back()
    write_private(_staged(), data)
    return render_template(
        "restore.html",
        s=summary,
        sha256=hashlib.sha256(data).hexdigest(),
        ask_passphrase=bool(summary["secret_files"]),
        folder=backup.backup_dir(settings()),
    )


@bp.post("/settings/backup/restore/cancel")
def restore_cancel():
    _staged().unlink(missing_ok=True)
    return _back()


@bp.post("/settings/backup/restore/apply")
def restore_apply():
    path = _staged()
    data = path.read_bytes() if path.is_file() else b""
    if hashlib.sha256(data).hexdigest() != request.form.get("sha256"):
        flash("This backup is no longer waiting to be restored. Upload it again.", "error")
        return _back()
    try:
        done = backup.restore(backup.read(data), con(), settings(), request.form.get("passphrase", ""))
    except (backup.BackupError, OSError) as e:
        flash(f"Nothing was restored. {e}", "error")
        return _back()
    path.unlink(missing_ok=True)
    session.clear()  # the restore signed every user out; this drops the stale cookie
    restart = " Restart the service to use the restored keys." if done["written"] else ""
    if done["failed"]:
        restart += " These keys could not be written: " + "; ".join(done["failed"]) + "."
    made = datetime.fromisoformat(done["created_at"]).astimezone().strftime("%d %b, %H:%M")
    flash(f"Restored the backup from {made}. Sign in again.{restart}")
    return redirect(url_for("account.login"))
