import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_install_constraints_match_the_lock():
    lock = {p["name"]: p["version"] for p in tomllib.loads((ROOT / "uv.lock").read_text())["package"]}
    pins = dict(re.findall(r"^([a-z0-9_.-]+)==(\S+)", (ROOT / "deploy/requirements.txt").read_text(), re.M))
    assert pins, "no pins found"
    assert {name: lock.get(name) for name in pins} == pins
    for dep in ("flask", "waitress", "pyyaml"):
        assert dep in pins
