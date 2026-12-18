import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import make_config

from ip_manager import cli, devices

MAL = """Registry,Assignment,Organization Name,Organization Address
MA-L,240AC4,Espressif Inc.,"Room 204, Building 2 Shanghai CN 200000 "
MA-L,70B3D5,IEEE Registration Authority,445 Hoes Lane Piscataway NJ US 08554
MA-L,001132,  Synology   Incorporated ,Taipei TW
MA-L,not-hex,Broken Row,
"""
MAM = """Registry,Assignment,Organization Name,Organization Address
MA-M,70B3D51,Small Maker GmbH,Berlin DE
MA-M,70B3D52,Private,
"""
MAS = """Registry,Assignment,Organization Name,Organization Address
MA-S,70B3D5123,Tiny Block Ltd,Leeds GB
"""


@pytest.fixture
def csvs(tmp_path):
    out = []
    for name, text in (("oui.csv", MAL), ("mam.csv", MAM), ("oui36.csv", MAS)):
        (tmp_path / name).write_text(text)
        out.append(str(tmp_path / name))
    return out


def test_parse_ieee_keeps_real_owners_only():
    assert devices.parse_ieee(MAL) == {"240AC4": "Espressif Inc.", "001132": "Synology Incorporated"}
    assert devices.parse_ieee(MAM) == {"70B3D51": "Small Maker GmbH"}
    assert devices.parse_ieee("<html>Too many requests</html>") == {}


def test_longest_block_wins_and_unknowns_are_empty(csvs, tmp_path):
    path = tmp_path / "oui.tsv"
    assert devices.update(csvs, path) == 4
    assert devices.vendor("24:0a:c4:11:22:33", path) == "Espressif Inc."
    assert devices.vendor("70-B3-D5-12-34-56", path) == "Tiny Block Ltd"  # MA-S inside MA-M inside MA-L
    assert devices.vendor("70:b3:d5:1f:00:00", path) == "Small Maker GmbH"
    assert devices.vendor("70:b3:d5:2f:00:00", path) == ""  # private block, and the IEEE's own is left out
    assert devices.vendor("fe:12:34:56:78:9a", path) == ""
    assert devices.vendor(None, path) == devices.vendor("not a mac", path) == ""
    assert devices.vendor("24:0a:c4:11:22:33", tmp_path / "missing.tsv") == ""


def test_a_refreshed_list_is_read_without_a_restart(csvs, tmp_path):
    path = tmp_path / "oui.tsv"
    devices.update(csvs[1:], path)
    assert devices.vendor("24:0a:c4:11:22:33", path) == ""
    devices.update(csvs, path)
    os.utime(path, ns=(1, 2))  # a different mtime even on coarse file systems
    assert devices.vendor("24:0a:c4:11:22:33", path) == "Espressif Inc."


def test_a_bad_source_leaves_the_old_list(csvs, tmp_path):
    path = tmp_path / "oui.tsv"
    devices.update(csvs, path)
    before = path.read_text()
    (tmp_path / "page.html").write_text("<html>Too many requests</html>")
    with pytest.raises(ValueError, match="not an IEEE registry CSV"):
        devices.update([csvs[0], str(tmp_path / "page.html")], path)
    assert path.read_text() == before


def test_a_failed_write_leaves_no_temporary_file(csvs, tmp_path, monkeypatch):
    def disk_full(self, *args, **kwargs):
        self.open("w").close()  # created, then the disk fills up
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_text", disk_full)
    with pytest.raises(OSError, match="No space left"):
        devices.update(csvs, tmp_path / "oui.tsv")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["mam.csv", "oui.csv", "oui36.csv"]


class Registry(BaseHTTPRequestHandler):
    agents: list = []

    def do_GET(self):  # noqa: N802
        Registry.agents.append(self.headers["User-Agent"])
        body = MAL.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_update_downloads_from_a_url(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Registry)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        n = devices.update([f"http://127.0.0.1:{server.server_port}/oui.csv"], tmp_path / "oui.tsv")
    finally:
        server.shutdown()
    assert n == 2 and Registry.agents[-1].startswith("ip-manager/")


def test_the_bundled_list_knows_common_vendors():
    assert devices.vendor("24:0a:c4:00:00:01", devices.BUNDLED) == "Espressif Inc."
    assert devices.vendor("bc:24:11:00:00:01", devices.BUNDLED).startswith("Proxmox")
    lines = devices.BUNDLED.read_text(encoding="utf-8").splitlines()
    assert len(lines) > 30000
    assert not any(line.endswith(("\tPrivate", "\tIEEE Registration Authority")) for line in lines)


def test_the_list_in_data_dir_replaces_the_bundled_one(tmp_path, csvs):
    assert devices.oui_path(make_config(tmp_path)) == devices.BUNDLED
    devices.update(csvs, tmp_path / "oui.tsv")
    assert devices.oui_path(make_config(tmp_path)) == tmp_path / "oui.tsv"
    other = tmp_path / "lists" / "vendors.tsv"
    devices.update(csvs, other)
    assert devices.oui_path(make_config(tmp_path, oui_file=str(other))) == other


@pytest.mark.parametrize(
    ("name", "vendor", "source", "ref", "kind"),
    [
        ("anything", "", "proxmox", "qemu/101", "vm"),
        ("anything", "", "proxmox", "lxc/105", "lxc"),
        ("iPhone-de-Ana", "Apple, Inc.", "lease", "", "phone"),
        ("Galaxy-Tab-S8", "", "lease", "", "tablet"),
        ("nintendo-switch", "", "lease", "", "console"),
        ("ESP_3A4B5C", "", "lease", "", "iot"),
        ("DESKTOP-4F2K1Q", "Intel Corporate", "lease", "", "computer"),
        ("", "Espressif Inc.", "lease", "", "iot"),
        ("", "Synology Incorporated", "lease", "", "nas"),
        ("living-room-tv", "Espressif Inc.", "lease", "", "media"),  # the name is the better hint
        ("", "Apple, Inc.", "lease", "", ""),  # could be anything
        ("", "", "lease", "", ""),
    ],
)
def test_guess(name, vendor, source, ref, kind):
    assert devices.guess(name, vendor, source, ref) == kind
    assert not kind or kind in devices.TYPES


def test_private_mac_warning_skips_proxmox_guests():
    assert devices.private("16:1f:0c:cf:5f:79", "lease")
    assert not devices.private("16:1f:0c:cf:5f:79", "proxmox")  # Proxmox sets it; it does not change
    assert not devices.private("24:0a:c4:00:00:01", "manual")
    assert not devices.private(None) and not devices.private("")


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("IPM_CONFIG", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("IPM_DATA_DIR", str(tmp_path))
    (tmp_path / "none.yaml").write_text("{}\n")


def test_cli_update_oui_writes_to_data_dir(env, csvs, tmp_path, capsys):
    assert cli.main(["update-oui", *csvs]) == 0
    assert capsys.readouterr().out == f"Wrote 4 vendor prefixes to {tmp_path / 'oui.tsv'}\n"
    assert devices.vendor("24:0a:c4:11:22:33", tmp_path / "oui.tsv") == "Espressif Inc."


def test_cli_update_oui_reports_a_failure(env, tmp_path):
    with pytest.raises(SystemExit, match="The vendor list was not updated: .*missing.csv"):
        cli.main(["update-oui", str(tmp_path / "missing.csv"), "--output", str(tmp_path / "x.tsv")])
    assert not (tmp_path / "x.tsv").exists()
