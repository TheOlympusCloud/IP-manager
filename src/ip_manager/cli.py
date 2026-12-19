"""Command line: run the server, manage users, import from NetBox, sync and scan from cron."""

from __future__ import annotations

import argparse
import contextvars
import getpass
import logging
import sys
from pathlib import Path

from . import __version__, audit, auth, backup, db, devices, export, inbox, netbox, sources, telemetry, uptime
from .config import Config, write_private
from .inventory import Inventory
from .sources import SourceError, discovery
from .sync import AdapterError, DnsSyncer, Syncer


def _password(args) -> str:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    pw = getpass.getpass("Password: ")
    if pw != getpass.getpass("Repeat password: "):
        raise SystemExit("The two passwords are different.")
    return pw


def _restore(args, con, settings) -> int:
    try:
        archive = backup.read(args.archive.read_bytes())
    except OSError as e:
        raise SystemExit(f"Cannot read {args.archive}: {e.strerror}") from e
    except backup.BackupError as e:
        raise SystemExit(str(e)) from e
    phrase = ""
    if archive.secrets and args.passphrase_stdin:
        phrase = sys.stdin.readline().rstrip("\n")
    elif archive.secrets and sys.stdin.isatty():
        phrase = getpass.getpass("Passphrase for the keys and secrets (Enter leaves the current ones): ")
    try:
        s = backup.check(archive, con, settings.config, phrase)
    except backup.BackupError as e:
        raise SystemExit(str(e)) from e
    print(f"Backup from {s['created_at']}, IP Manager {s['version']} (database version {s['schema']})")
    print(f"{'':26}{'now':>8}{'backup':>8}")
    for label, now, then in s["counts"]:
        print(f"{label:26}{now:>8}{then:>8}")
    for label, names in (
        ("Hosts that go away", s["hosts_removed"]),
        ("Hosts that come back", s["hosts_back"]),
        ("Settings that change", s["settings_changed"]),
    ):
        if names:
            print(f"{label}: {', '.join(names)}")
    print("Users afterwards: " + (", ".join(f"{u} ({role})" for u, role in s["users"]) or "none"))
    print("Everyone signs in again afterwards, and every API token is revoked.")
    if s["config"] == "different":
        print(f"Config file: the backup's copy of {s['config_file']} differs from the current one. It is not restored.")
    if s["secret_files"]:
        print(
            "Keys and secrets go to: "
            + ", ".join(p or f"{n} (no place for it here)" for n, p in s["secret_files"].items())
        )
    elif s["secrets_included"]:
        print("Keys and secrets: in the backup, but left as they are (no passphrase).")
    if args.dry_run:
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit("Nothing was changed. Add --yes to restore without being asked.")
        if input("Replace the current data with this backup? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing was changed.")
            return 1
    try:
        done = backup.restore(archive, con, settings, phrase)
    except (backup.BackupError, OSError) as e:
        raise SystemExit(f"Not restored: {e}") from e
    print(f"Restored. The data from before is in {done['safety']}.")
    for line in done["failed"]:
        print(f"Not written: {line}")
    if done["written"]:
        print("Restart the service to use the restored keys: systemctl restart ip-manager")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Changes made here show as "cli" in the audit log."""
    ctx = contextvars.copy_context()
    ctx.run(audit.ACTOR.set, "cli")
    return ctx.run(_main, argv)


def _main(argv: list[str] | None) -> int:
    ap = argparse.ArgumentParser(prog="ip-manager", description=__doc__)
    ap.add_argument("--config", help="config file (default $IPM_CONFIG or /etc/ip-manager/config.yaml)")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("serve", help="run the web server")

    u = sub.add_parser("user", help="manage users").add_subparsers(dest="action", required=True)
    for name in ("add", "reset"):
        p = u.add_parser(name, help="add a user" if name == "add" else "set a new password")
        p.add_argument("username")
        p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
        if name == "add":
            p.add_argument("--role", choices=sorted(auth.ROLES), default="admin")
    u.add_parser("list", help="list users")
    p = u.add_parser("delete", help="delete a user")
    p.add_argument("username")

    p = sub.add_parser("import-netbox", help="import NetBox CSV exports")
    p.add_argument("--prefixes", type=Path, help="prefixes CSV (becomes subnets)")
    p.add_argument("--ranges", type=Path, help="IP ranges CSV (becomes DHCP pools)")
    p.add_argument("--addresses", type=Path, help="IP addresses CSV (becomes hosts)")
    p.add_argument("--dry-run", action="store_true", help="report what would happen, change nothing")

    p = sub.add_parser("sync", help="compare with the router, dry-run or apply")
    p.add_argument("action", choices=["preview", "dry-run", "apply"])
    p.add_argument("--replace-clashing", action="store_true", help="delete unmanaged router entries that clash")
    p.add_argument("--dns", action="store_true", help="the DNS server (Pi-hole, AdGuard Home) instead of the router")

    p = sub.add_parser("scan", help="look for new devices now (every import source that is set up)")
    p.add_argument("--source", choices=sorted(sources.SOURCES), help="only this source")

    sub.add_parser("export", help="print the YAML export")

    p = sub.add_parser("update-oui", help="refresh the MAC vendor list from the IEEE registry")
    p.add_argument("sources", nargs="*", help="IEEE registry CSV files or URLs (default: MA-L, MA-M and MA-S)")
    p.add_argument("--output", type=Path, help="file to write (default: oui_file, which is <data_dir>/oui.tsv)")

    p = sub.add_parser("backup", help="write a backup now, as the schedule does (backup.dir, backup.keep)")
    p.add_argument("--output", type=Path, help="write the archive to this file instead, keeping every other backup")

    p = sub.add_parser("restore", help="restore a backup, after showing what it changes")
    p.add_argument("archive", type=Path, help="the .tar.gz file")
    p.add_argument("--dry-run", action="store_true", help="only show what it changes")
    p.add_argument("--yes", action="store_true", help="do not ask before replacing the data")
    p.add_argument("--passphrase-stdin", action="store_true", help="read the passphrase for the keys and secrets")

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    config = Config.load(args.config)

    if args.cmd == "serve":
        from waitress import serve

        from .web import create_app

        host, _, port = config.get("listen").rpartition(":")
        inbox.start_scheduler(config)
        telemetry.start_poller(config)
        uptime.start_checker(config)
        backup.start_scheduler(config)
        discovery.start_listener(config)
        serve(
            create_app(config),
            host=host.strip("[]") or "127.0.0.1",
            port=int(port),
            threads=8,
            ident="ip-manager",
        )
        return 0

    if args.cmd == "update-oui":
        out = args.output or config.data_path("oui_file", "oui.tsv")
        try:
            n = devices.update(args.sources or list(devices.IEEE_CSV), out)
        except (OSError, ValueError) as e:
            raise SystemExit(f"The vendor list was not updated: {e}") from e
        print(f"Wrote {n} vendor prefixes to {out}")
        return 0

    con = db.connect(config.database)
    settings = db.Settings(con, config)

    if args.cmd == "user":
        users = auth.Users(con)
        try:
            if args.action == "add":
                users.add(args.username, _password(args), args.role)
                (Path(config.get("data_dir")) / "setup-code").unlink(missing_ok=True)
            elif args.action == "reset":
                user = users.by_name(args.username) or sys.exit(f"No user {args.username}")
                users.set_password(user["id"], _password(args))
            elif args.action == "delete":
                user = users.by_name(args.username) or sys.exit(f"No user {args.username}")
                users.delete(user["id"])
            else:
                for x in users.all():
                    print(f"{x['username']}\t{auth.ROLES[x['role']]}\tlast active {x['last_active'] or 'never'}")
        except auth.UserError as e:
            raise SystemExit(str(e)) from e
        return 0

    if args.cmd == "import-netbox":
        texts = {
            k: getattr(args, k).read_text(encoding="utf-8-sig") if getattr(args, k) else ""
            for k in ("prefixes", "ranges", "addresses")
        }
        if not any(texts.values()):
            raise SystemExit("Give at least one of --prefixes, --ranges, --addresses")
        report = netbox.run(con, dry_run=args.dry_run, **texts)
        for label, rep in report.items():
            print(
                f"{label}: {len(rep.created)} {'would be ' if args.dry_run else ''}imported, {len(rep.skipped)} skipped"
            )
            for line in rep.skipped:
                print(f"  skipped {line}")
        if not args.dry_run:
            export.export_now(con, settings, "Import from NetBox CSV (cli)")
        return 0

    if args.cmd == "sync":
        sy = (DnsSyncer if args.dns else Syncer)(con, settings)
        try:
            if args.action == "preview":
                pv = sy.preview()
                for c in pv.changes:
                    e = c.entry
                    sign = {"add": "+", "remove": "-", "change": "~"}[c.op]
                    print(f"{sign} {e.kind:<11} {e.name} {e.ip or e.target} {e.mac}")
                for rid, f, _ in pv.conflicts:
                    print(f"! clashing unmanaged entry {rid}: {f.name} {f.ip or f.target} {f.mac}")
                print(f"{len(pv.changes)} change(s)")
                return 0
            run_id = sy.run("cli", dry_run=args.action == "dry-run", adopt=args.replace_clashing)
        except AdapterError as e:
            raise SystemExit(str(e)) from e
        run = dict(con.execute("SELECT * FROM sync_runs WHERE id = ?", (run_id,)).fetchone())
        print(f"{run['result']}: {run['changes']} change(s) {run['error']}".rstrip())
        return 1 if run["result"] == "failed" else 0

    if args.cmd == "scan":
        try:
            results = inbox.scan(con, settings, only=args.source)
        except SourceError as e:
            raise SystemExit(str(e)) from e
        if not results:
            print("No import source is set up. Connect a router or another source in Settings › Import sources.")
        for name, r in results.items():
            print(f"{name}: {r['found']} found, {r['new']} new" if r["ok"] else f"{name}: failed: {r['error']}")
        return 0 if all(r["ok"] for r in results.values()) else 1

    if args.cmd == "backup":
        if args.output:
            try:
                write_private(args.output, backup.create(con, config, backup.scheduled_passphrase(settings)))
            except (backup.BackupError, OSError) as e:
                raise SystemExit(f"No backup was written: {e}") from e
            print(f"Wrote {args.output}")
            return 0
        result = backup.run(con, settings)
        print(f"Wrote {result['file']}" if result["ok"] else f"No backup was written: {result['error']}")
        return 0 if result["ok"] else 1

    if args.cmd == "restore":
        return _restore(args, con, settings)

    if args.cmd == "export":
        print(export.inventory_yaml(Inventory(con), settings.get("domain")), end="")
        return 0
    return 2
