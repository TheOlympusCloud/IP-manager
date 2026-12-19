import subprocess

import yaml

from ip_manager import export


def git(path, *args):
    return subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True, check=True).stdout


def test_yaml_export(inv, servers):
    inv.save_host(
        {
            "hostname": "nas",
            "subnet_id": servers["id"],
            "ip": "10.0.10.10",
            "type": "static",
            "tags": "a,b",
            "aliases": "media,tv",
        }
    )
    data = yaml.safe_load(export.inventory_yaml(inv, "home.arpa"))
    assert data["subnets"] == [
        {
            "name": "Servers",
            "cidr": "10.0.10.0/24",
            "vlan": 10,
            "gateway": "10.0.10.1",
            "dhcp_pool": "10.0.10.200-10.0.10.249",
        }
    ]
    assert data["hosts"] == [
        {
            "hostname": "nas",
            "aliases": ["media", "tv"],
            "subnet": "Servers",
            "ip": "10.0.10.10",
            "type": "static",
            "tags": ["a", "b"],
            "source": "manual",
        }
    ]


def test_yaml_export_keeps_nested_subnets_and_each_hosts_own_subnet(inv, servers):
    low, _ = inv.save_subnet({"name": "Low", "cidr": "10.0.10.0/26", "dhcp_lease": "1h"})
    inv.save_host({"hostname": "pc", "subnet_id": low["id"], "ip": "10.0.10.20", "type": "static"})
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.30", "type": "static"})
    data = yaml.safe_load(export.inventory_yaml(inv, "home.arpa"))
    assert [(s["name"], s["cidr"]) for s in data["subnets"]] == [("Servers", "10.0.10.0/24"), ("Low", "10.0.10.0/26")]
    assert data["subnets"][1]["dhcp_lease"] == "1h"
    assert {h["hostname"]: h["subnet"] for h in data["hosts"]} == {"nas": "Servers", "pc": "Low"}


def test_git_export_commits_only_changes_and_pushes(con, settings, inv, servers, tmp_path):
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    settings.set("git_export.enabled", True)
    settings.set("git_export.path", str(tmp_path / "export"))
    settings.set("git_export.remote", str(remote))
    settings.set("git_export.author", "Home Lab <lab@example.org>")
    export.export_now(con, settings, "Add subnet Servers")
    export.export_now(con, settings, "Nothing changed")
    inv.save_host({"hostname": "nas", "subnet_id": servers["id"], "ip": "10.0.10.10", "type": "static"})
    export.export_now(con, settings, "Add host nas")
    log = git(tmp_path / "export", "log", "--format=%an <%ae>|%s")
    assert log.splitlines() == [
        "Home Lab <lab@example.org>|Add host nas",
        "Home Lab <lab@example.org>|Add subnet Servers",
    ]
    assert git(remote, "log", "--format=%s", "main").splitlines()[0] == "Add host nas"
    assert settings.state("git_export.last")["message"] == "Add host nas"


def test_git_export_failure_is_recorded_not_raised(con, settings, tmp_path):
    settings.set("git_export.enabled", True)
    settings.set("git_export.path", str(tmp_path / "export"))
    settings.set("git_export.remote", str(tmp_path / "missing.git"))
    export.export_now(con, settings, "x")
    assert "git push" in settings.state("git_export.last")["error"]


def test_web_change_triggers_export(client, settings, tmp_path):
    settings.set("git_export.enabled", True)
    settings.set("git_export.path", str(tmp_path / "export"))
    client.get("/subnets/new")
    client.post("/subnets/new", {"name": "IoT", "cidr": "10.0.30.0/24"})
    assert git(tmp_path / "export", "log", "--format=%s").startswith("Add subnet IoT (admin)")
