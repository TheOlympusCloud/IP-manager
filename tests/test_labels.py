import re
import zlib

import pytest
import segno
from conftest import PASSWORD, Client

from ip_manager import auth, labels

LONG = ("a-very-long-hostname-that-goes-on-and-on-until-sixty-three-chars", True)
LINES = [LONG, ("a-very-long-hostname-that-goes-on-and-on.home.arpa", False), ("10.0.10.10", False)]
LINES.append(("00:11:32:4a:5b:6c", False))
URL = "https://ipam.home.arpa/hosts/12"


def text(r):
    return r.get_data(as_text=True)


@pytest.mark.parametrize("key", labels.SIZES)
def test_every_line_fits_beside_the_qr_code(key):
    size = labels.SIZES[key]
    page = labels.pages(size, [("x", LINES, URL)])[0]
    x0, y0 = page.cells[0] if page.cells else (0, 0)
    qr_left = min(x for x, *_ in page.boxes)
    assert max(x + w for x, _, w, _ in page.boxes) < x0 + size.w
    assert y0 < min(y for _, y, *_ in page.boxes) and max(y + h for _, y, _, h in page.boxes) < y0 + size.h
    assert [t.bold for t in page.texts] == [True, False, False, False]
    for t in page.texts:
        assert x0 < t.x and t.x + labels.width(t.text, t.size, t.bold) < qr_left  # cut or shrunk to fit
        assert y0 < t.y - t.size * 0.72 and t.y + t.size * 0.21 < y0 + size.h  # cap height and descender
        assert t.size >= labels.MIN_SIZE
    assert page.texts[0].text.endswith("…") and page.texts[0].text.startswith("a-very-long")
    assert page.texts[2].text == "10.0.10.10"


def test_short_lines_keep_their_size_and_share_it():
    lines = [("nas", True), ("10.0.10.10", False), ("x", False)]
    page = labels.pages(labels.SIZES["62x29"], [("nas", lines, None)])[0]
    sizes = [t.size for t in page.texts]
    assert sizes[1] == sizes[2] == labels.MAX_SIZE and sizes[0] == pytest.approx(labels.MAX_SIZE * labels.NAME)
    assert not page.boxes


def test_fit_shrinks_then_cuts():
    assert labels.fit("nas", 100, 3, False) == ("nas", 3)
    text, size = labels.fit("abcdefghij", labels.width("abcdefghij", 4, False) / 2, 4, False)
    assert (text, size) == ("abcdefghij", pytest.approx(2, rel=0.01))
    text, size = labels.fit("abcdefghij" * 5, 10, 3, False)
    assert size == labels.MIN_SIZE and text.endswith("…") and labels.width(text, size, False) <= 10
    assert labels.fit("abc", 0.1, 3, False)[0] == ""


def test_the_qr_code_holds_the_url():
    boxes = labels.qr_boxes(URL, 10, 20, 33)
    matrix = segno.make(URL, error="m", micro=False).matrix
    m = 33 / (len(matrix) + 2 * labels.QUIET)
    drawn = [[0] * len(matrix) for _ in matrix]
    for x, y, w, _ in boxes:
        r, c = round((y - 20) / m) - labels.QUIET, round((x - 10) / m) - labels.QUIET
        for i in range(round(w / m)):
            drawn[r][c + i] = 1
    assert drawn == [list(row) for row in matrix]


def test_a_sheet_fills_its_cells_then_starts_another():
    size = labels.SIZES["a4-l7160"]
    pw, ph, cols, rows, *_ = size.sheet
    pages = labels.pages(size, [(f"h{i}", [(f"h{i}", True)], None) for i in range(cols * rows + 1)])
    assert [len(p.cells) for p in pages] == [21, 1] and [p.name for p in pages] == ["labels-1", "labels-2"]
    x, y = pages[0].cells[-1]
    assert x + size.w <= pw and y + size.h <= ph  # the last cell is on the page
    for key, s in labels.SIZES.items():
        if s.sheet:
            pw, ph, cols, rows, left, top, px, py = s.sheet
            assert left + (cols - 1) * px + s.w == pytest.approx(pw - left, abs=0.05), key  # same margin both sides
            assert top + (rows - 1) * py + s.h == pytest.approx(ph - top, abs=0.05), key


def test_svg_is_in_millimetres_and_escapes_text():
    size = labels.SIZES["62x29"]
    page = labels.pages(size, [("x", [("<b>&", True)], URL)])[0]
    svg = labels.svg(page, size)
    assert svg.startswith('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 62 29" width="62mm" height="29mm"')
    assert "&lt;b&gt;&amp;</text>" in svg and 'fill="#000"' in svg and "label-cell" not in svg
    sheet = labels.SIZES["letter-5160"]
    assert labels.svg(labels.pages(sheet, [("x", [("x", True)], None)])[0], sheet).count("label-cell") == 1


def parse_pdf(data: bytes):
    """Check the cross-reference table; return the page sizes in mm and the text drawn on each page."""
    assert data.startswith(b"%PDF-1.4\n") and data.endswith(b"%%EOF\n")
    start = int(re.search(rb"startxref\n(\d+)\n", data).group(1))
    head = re.match(rb"xref\n0 (\d+)\n", data[start:])
    n = int(head.group(1))
    rows = data[start + head.end() :].split(b"\n")[:n]
    for i, row in enumerate(rows[1:], 1):
        assert data[int(row[:10]) :].startswith(b"%d 0 obj\n" % i)
    sizes = [
        (round(float(w) / labels.PT, 1), round(float(h) / labels.PT, 1))
        for w, h in re.findall(rb"/MediaBox \[0 0 ([\d.]+) ([\d.]+)\]", data)
    ]
    streams = [zlib.decompress(s) for s in re.findall(rb"stream\n(.*?)\nendstream", data, re.S)]
    texts = [re.findall(rb"\((.*?)\) Tj", s) for s in streams]
    assert re.search(rb"/Count %d " % len(sizes), data)
    return sizes, texts


def test_pdf_has_a_page_per_label_at_its_size():
    size = labels.SIZES["54x17"]
    pages = labels.pages(size, [("a", [("nas (old)", True), ("10.0.10.10", False)], URL), ("b", [("pve", True)], None)])
    sizes, texts = parse_pdf(labels.pdf(pages))
    assert sizes == [(54.0, 17.0), (54.0, 17.0)]
    assert texts == [[rb"nas \(old\)", b"10.0.10.10"], [b"pve"]]
    assert b"/BaseFont /Helvetica-Bold" in labels.pdf(pages)
    long = labels.pdf(labels.pages(size, [("a", [LONG], None)]))
    assert b"\x85) Tj" in zlib.decompress(re.findall(rb"stream\n(.*?)\nendstream", long, re.S)[0])  # … in WinAnsi


@pytest.fixture
def hosts(inv, servers, settings):
    out = []
    for i, name in enumerate(("nas", "pve1", "printer"), 10):
        mac = f"00:11:32:4a:5b:{i:02x}" if name != "printer" else ""
        h, problems = inv.save_host(
            {"hostname": name, "subnet_id": servers["id"], "ip": f"10.0.10.{i}", "type": "static", "mac": mac}
        )
        assert h, problems
        out.append(h)
    return out


@pytest.fixture
def qr_urls(monkeypatch):
    seen = []
    real = labels.segno.make

    def make(url, **kw):
        seen.append(url)
        return real(url, **kw)

    monkeypatch.setattr(labels.segno, "make", make)
    return seen


def test_labels_page_for_the_chosen_hosts(client, hosts, qr_urls):
    nas, pve, _ = hosts
    page = text(client.get(f"/labels?ids={nas['id']},{pve['id']}"))
    assert page.count('<figure class="label-page">') == 2 and ">nas.home.arpa</text>" in page
    assert ">printer</text>" not in page and ">00:11:32:4a:5b:0a</text>" in page
    assert qr_urls == [f"http://localhost/hosts/{nas['id']}", f"http://localhost/hosts/{pve['id']}"]
    assert "@page { size: 62mm 29mm; margin: 0; }" in page
    assert (
        f"/labels.pdf?ids={nas['id']},{pve['id']}&amp;size=62x29&amp;set=1&amp;fqdn=1&amp;ip=1&amp;mac=1&amp;qr=1"
        in page
    )
    # The host page, the hosts table and its bulk bar lead here.
    assert f'href="/labels?ids={nas["id"]}"' in text(client.get(f"/hosts/{nas['id']}"))
    hosts_page = text(client.get("/hosts?q=nas"))
    assert 'href="/labels?q=nas"' in hosts_page and 'data-labels="/labels"' in hosts_page


def test_labels_follow_the_hosts_filters_and_the_options(client, hosts, settings, qr_urls):
    settings.set("labels.url", "https://ipam.home.arpa")
    page = text(client.get("/labels?q=10.0.10.1&type=static&sort=ip&size=a4-l7160&set=1&ip=1&qr=1"))
    assert page.count('<figure class="label-page">') == 1 and page.count('class="label-cell"') == 3
    assert page.index(">nas</text>") < page.index(">pve1</text>") < page.index(">printer</text>")  # by IP
    assert "home.arpa</text>" not in page and "00:11:32" not in page  # DNS name and MAC turned off
    assert qr_urls == [f"https://ipam.home.arpa/hosts/{h['id']}" for h in hosts]
    assert '<input type="hidden" name="sort" value="ip">' in page  # changing the options keeps the filters
    qr_urls.clear()
    page = text(client.get(f"/labels?ids={hosts[0]['id']}&set=1&fqdn=1"))
    assert not qr_urls and ">nas.home.arpa</text>" in page
    assert "No hosts to label" in text(client.get("/labels?q=nothing-matches"))


def test_labels_start_with_the_size_from_settings(client, hosts, settings):
    settings.set("labels.size", "89x36")
    assert 'viewBox="0 0 89 36"' in text(client.get("/labels"))
    settings.set("labels.size", "gone")
    assert 'viewBox="0 0 62 29"' in text(client.get("/labels?size=nope"))


def test_pdf_download(client, hosts):
    r = client.get(f"/labels.pdf?ids={hosts[0]['id']}&size=51x25")
    assert r.status_code == 200 and r.mimetype == "application/pdf"
    assert r.headers["Content-Disposition"] == 'attachment; filename="nas-51x25.pdf"'
    sizes, texts = parse_pdf(r.data)
    assert sizes == [(50.8, 25.4)] and texts[0][0] == b"nas"
    r = client.get("/labels.pdf?size=letter-5160")
    assert r.headers["Content-Disposition"] == 'attachment; filename="labels-letter-5160.pdf"'
    assert parse_pdf(r.data)[0] == [(215.9, 279.4)]
    assert client.get("/labels.pdf?q=nothing-matches").status_code == 404


def test_a_viewer_can_print_labels(app, con, hosts):
    auth.Users(con).add("anna", PASSWORD, "viewer")
    c = Client(app.test_client())
    c.get("/login")
    c.post("/login", {"username": "anna", "password": PASSWORD})
    assert c.get("/labels").status_code == 200 and c.get("/labels.pdf").status_code == 200
    assert "Label</a>" in text(c.get(f"/hosts/{hosts[0]['id']}")) and c.get("/map").status_code == 200


def test_label_settings(client, settings):
    r = client.post("/settings/labels", {"labels.url": "https://ipam.home.arpa/", "labels.size": "a4-l7160"})
    assert r.status_code == 302
    assert (settings.get("labels.url"), settings.get("labels.size")) == ("https://ipam.home.arpa", "a4-l7160")
    for bad in ("ipam.home.arpa", "ftp://x", "https://u:p@x", "https://x/?a=1"):
        client.post("/settings/labels", {"labels.url": bad, "labels.size": "62x29"})
        assert settings.get("labels.url") == "https://ipam.home.arpa", bad
    client.post("/settings/labels", {"labels.url": "", "labels.size": "huge"})
    assert settings.get("labels.size") == "a4-l7160"
    client.post("/settings/labels", {"labels.url": "", "labels.size": "62x29"})
    assert (settings.get("labels.url"), settings.get("labels.size")) == ("", "62x29")
    assert 'id="labels"' in text(client.get("/settings"))
