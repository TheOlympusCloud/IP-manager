"""YAML export of the inventory, committed to a git repository after every change."""

from __future__ import annotations

import logging
import os
import re
import subprocess
import threading
from pathlib import Path

import yaml

from . import validation as val
from .db import Settings, now
from .inventory import Inventory

log = logging.getLogger(__name__)
_lock = threading.Lock()
HEADER = "# Inventory exported by IP Manager after every change. Edits to this file are not read back.\n"


def _dhcp(x) -> dict:
    """A host's or subnet's DHCP options that are set, with the other options as a list."""
    return {k: x[k].split() if k == "dhcp_options" else x[k] for k in val.DHCP_FIELDS if x[k]}


def inventory_yaml(inv: Inventory, domain: str) -> str:
    subnets = inv.subnets()
    names = {s["id"]: s["name"] for s in subnets}
    data = {
        "domain": domain,
        "subnets": [
            {
                k: v
                for k, v in {
                    "name": s["name"],
                    "cidr": s["cidr"],
                    "vlan": s["vlan"],
                    "gateway": s["gateway"],
                    "dhcp_pool": f"{s['dhcp_start']}-{s['dhcp_end']}" if s["dhcp_start"] else "",
                    "ipv6": s["ipv6_mode"],
                    # A tracked prefix comes from the router and is left out, so an ISP change makes no commit.
                    "ipv6_prefix": s["ipv6_prefix"] if s["ipv6_mode"] != "tracked" else "",
                    "ipv6_interface": s["ipv6_iface"],
                    **_dhcp(s),
                    "notes": s["notes"],
                }.items()
                if v not in ("", None)
            }
            for s in subnets
        ],
        "hosts": [
            {
                k: v
                for k, v in {
                    "hostname": h["hostname"],
                    "aliases": h["aliases"].split(",") if h["aliases"] else [],
                    "subnet": names[h["subnet_id"]],
                    "ip": h["ip"],
                    "ipv6": h["ipv6"],
                    "mac": h["mac"],
                    "type": h["type"],
                    "tags": h["tags"].split(",") if h["tags"] else [],
                    **_dhcp(h),
                    "notes": h["notes"],
                    "source": h["source"],
                }.items()
                if v not in ("", None, [])
            }
            for h in inv.hosts()
        ],
    }
    return HEADER + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=120)


def _author(value: str) -> tuple[str, str]:
    m = re.match(r"^\s*(.+?)\s*<([^<>\s]+)>\s*$", value or "")
    return (m.group(1), m.group(2)) if m else ("IP Manager", "ip-manager@localhost")


def _git(path: Path, env: dict, *args: str) -> str:
    p = subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True, env=env, timeout=120)
    if p.returncode != 0:
        raise RuntimeError(f"git {args[0]}: {(p.stderr or p.stdout).strip()[-300:]}")
    return p.stdout.strip()


def check_target(remote: str, branch: str) -> str | None:
    """Why ``remote`` or ``branch`` cannot be given to git, or None. A leading '-' would be read as an option."""
    if remote.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._][A-Za-z0-9._/-]*", branch):
        return "The remote must not start with “-”, and the branch name uses letters, digits and . _ / -"
    return None


def commit(settings: Settings, text: str, message: str) -> str | None:
    """Write inventory.yaml, commit it and push if a remote is set. Returns the new commit, or None if unchanged."""
    path = Path(settings.get("git_export.path") or Path(settings.get("data_dir")) / "export")
    branch = settings.get("git_export.branch") or "main"
    remote = settings.get("git_export.remote")
    problem = check_target(remote, branch)
    if problem:
        raise RuntimeError(f"git export: {problem}")
    name, email = _author(settings.get("git_export.author"))
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": name,
        "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": name,
        "GIT_COMMITTER_EMAIL": email,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "file:git:http:https:ssh",
    }
    path.mkdir(parents=True, exist_ok=True)
    if not (path / ".git").exists():
        _git(path, env, "init", "-q", "-b", branch)
    (path / "inventory.yaml").write_text(text)
    _git(path, env, "add", "inventory.yaml")
    if subprocess.run(["git", "-C", str(path), "diff", "--cached", "--quiet"], env=env).returncode == 0:
        return None
    _git(path, env, "commit", "-q", "-m", message)
    sha = _git(path, env, "rev-parse", "--short", "HEAD")
    if remote:
        _git(path, env, "push", "-q", remote, f"HEAD:refs/heads/{branch}")
    return sha


def export_now(con, settings: Settings, message: str) -> None:
    """Export if enabled and record the outcome for the Settings page. Never raises."""
    if not settings.get("git_export.enabled"):
        return
    with _lock:
        try:
            sha = commit(settings, inventory_yaml(Inventory(con), settings.get("domain")), message)
            if sha:
                settings.set_state("git_export.last", {"sha": sha, "message": message, "at": now(), "error": ""})
        except (OSError, RuntimeError, subprocess.SubprocessError) as e:
            log.warning("git export failed: %s", e)
            last = settings.state("git_export.last", {}) or {}
            settings.set_state("git_export.last", {**last, "error": str(e), "error_at": now()})
