import pytest
from test_inbox import ON, WIKI, Broken, Fixed

from ip_manager import cli, sources
from ip_manager.sources import Kind


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("IPM_CONFIG", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("IPM_DATA_DIR", str(tmp_path))
    (tmp_path / "none.yaml").write_text("{}\n")


def test_scan_prints_each_source(env, monkeypatch, capsys):
    monkeypatch.setattr(
        sources, "SOURCES", {"proxmox": Kind("Proxmox", ON, lambda s, a: Fixed([WIKI]), "proxmox.interval")}
    )
    assert cli.main(["scan"]) == 0
    assert capsys.readouterr().out == "proxmox: 1 found, 1 new\n"


def test_scan_fails_when_a_source_fails(env, monkeypatch, capsys):
    monkeypatch.setattr(sources, "SOURCES", {"proxmox": Kind("Proxmox", ON, lambda s, a: Broken(), "proxmox.interval")})
    assert cli.main(["scan", "--source", "proxmox"]) == 1
    assert capsys.readouterr().out == "proxmox: failed: proxmox: 401 Unauthorized\n"


def test_scan_without_sources_says_so(env, capsys):
    assert cli.main(["scan"]) == 0
    assert "No import source is set up" in capsys.readouterr().out
