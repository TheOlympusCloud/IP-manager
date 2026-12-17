"""Run commands on the router with the system's OpenSSH client."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from ..db import Settings
from . import AdapterError

_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]*")
_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")


def check_target(host: str, user: str) -> str | None:
    """Why ``host`` or ``user`` cannot be passed to ssh, or None. Also rules out ssh options (leading '-')."""
    if not _HOST.fullmatch(host):
        return "The router address must be a hostname or an IP address."
    if not _USER.fullmatch(user):
        return "The SSH user name has characters SSH does not accept."
    return None


class SSHTransport:
    def __init__(self, host: str, port: int, user: str, key_file: Path, known_hosts: Path, timeout: int):
        problem = check_target(host, user)
        if problem:
            raise AdapterError(problem)
        self.host, self.port, self.user = host, port, user
        self.key_file, self.known_hosts, self.timeout = key_file, known_hosts, timeout

    @classmethod
    def from_settings(cls, s: Settings) -> SSHTransport:
        data = Path(s.get("data_dir"))
        return cls(
            s.get("router.host"),
            int(s.get("router.port")),
            s.get("router.user"),
            Path(s.get("router.key_file") or data / "ssh" / "id_ed25519"),
            Path(s.get("router.known_hosts") or data / "ssh" / "known_hosts"),
            int(s.get("router.timeout")),
        )

    def args(self, command: str) -> list[str]:
        return [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self.timeout}",
            # Trust on first use: the router's key is recorded on the first connection and checked after that.
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={self.known_hosts}",
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            str(self.key_file),
            "-p",
            str(self.port),
            "-l",
            self.user,
            "--",
            self.host,
            command,
        ]

    def run(self, command: str, stdin: str = "") -> str:
        self.known_hosts.parent.mkdir(parents=True, exist_ok=True)
        try:
            p = subprocess.run(
                self.args(command), input=stdin, capture_output=True, text=True, timeout=self.timeout + 60
            )
        except subprocess.TimeoutExpired as e:
            raise AdapterError(f"ssh: {self.host} did not answer within {self.timeout + 60} s") from e
        except FileNotFoundError as e:
            raise AdapterError("The ssh client is not installed on this machine") from e
        if p.returncode != 0:
            raise AdapterError((p.stderr.strip() or p.stdout.strip() or f"ssh exited with {p.returncode}")[-500:])
        return p.stdout
