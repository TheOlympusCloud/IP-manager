"""Printable labels: a host's name, DNS name, IP and MAC, with a QR code that opens its page (see docs/labels.md).

``pages`` lays the labels out once, in millimetres; ``svg`` draws one page for the browser (preview, print and
PNG) and ``pdf`` writes them all into a PDF. Text is set in Helvetica, whose widths are below (Arial and
Liberation Sans have the same ones), so a line that is too long is shrunk, then cut, the same way in both.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field
from html import escape

import segno


@dataclass(frozen=True)
class Size:
    label: str
    w: float  # label width and height, mm
    h: float
    # A sheet of labels: page width and height, columns, rows, left and top margins, column and row pitch (mm).
    # None for a label printer, where every label is a page of its own.
    sheet: tuple[float, float, int, int, float, float, float, float] | None = None


SIZES = {
    "62x29": Size("Brother QL, 62 × 29 mm (DK-11209)", 62, 29),
    "54x17": Size("Brother QL, 54 × 17 mm (DK-11204)", 54, 17),
    "89x36": Size("Dymo LabelWriter, 89 × 36 mm (99012)", 89, 36),
    "51x25": Size("Thermal 2 × 1 in, 51 × 25 mm (Zebra, Rollo)", 50.8, 25.4),
    "a4-l7160": Size(
        "A4 sheet of 21, 63.5 × 38.1 mm (Avery L7160)", 63.5, 38.1, (210, 297, 3, 7, 7.21, 15.15, 66.04, 38.1)
    ),
    "letter-5160": Size(
        "Letter sheet of 30, 2⅝ × 1 in (Avery 5160)", 66.675, 25.4, (215.9, 279.4, 3, 10, 4.7625, 12.7, 69.85, 25.4)
    ),
}
PARTS = {"fqdn": "DNS name", "ip": "IP", "mac": "MAC", "qr": "QR code"}

# Advance widths of ASCII 32-126 in thousandths of the font size, from Adobe's core font metrics (AFM).
_REGULAR = (
    "278 278 355 556 556 889 667 222 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 278 "
    "278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 611 722 "
    "667 944 667 667 611 278 278 278 469 556 222 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 "
    "556 333 500 278 556 500 722 500 500 500 334 260 334 584"
)
_BOLD = (
    "278 333 474 556 556 889 722 278 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 "
    "333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 "
    "667 944 667 667 611 333 278 333 584 556 278 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 "
    "611 389 556 333 611 556 778 556 556 500 389 280 389 584"
)
WIDTHS = {False: [int(x) for x in _REGULAR.split()], True: [int(x) for x in _BOLD.split()]}
FONTS = {True: "Helvetica-Bold", False: "Helvetica"}
LEADING = 1.25  # line height, as a multiple of the font size
NAME = 1.4  # the name's size, as a multiple of the other lines'
MAX_SIZE, MIN_SIZE = 3.6, 1.6  # font size of the smaller lines, mm (about 10 pt and 4.5 pt)
QUIET = 2  # modules of white around a QR code, on top of the label's margin


@dataclass(frozen=True)
class Text:
    x: float
    y: float  # baseline
    size: float
    bold: bool
    text: str


@dataclass
class Page:
    w: float
    h: float
    name: str  # a file name for it: the host's, or labels-<n> for a sheet
    texts: list[Text] = field(default_factory=list)
    boxes: list[tuple[float, float, float, float]] = field(default_factory=list)  # black: x, y, w, h
    cells: list[tuple[float, float]] = field(default_factory=list)  # where the labels of a sheet are


def width(text: str, size: float, bold: bool) -> float:
    w = WIDTHS[bold]
    return sum(w[ord(c) - 32] if 32 <= ord(c) < 127 else 1000 for c in text) * size / 1000


def fit(text: str, room: float, size: float, bold: bool) -> tuple[str, float]:
    """Shrink the line to ``room`` down to MIN_SIZE (in proportion), then cut it with an ellipsis."""
    need = width(text, size, bold)
    if need > room:
        size = max(size * room / need * 0.999, MIN_SIZE * (NAME if bold else 1))
    while text and width(text, size, bold) > room:
        text = text[:-2] + "…" if len(text) > 1 else ""
    return text, size


def qr_boxes(url: str, x: float, y: float, side: float) -> list[tuple[float, float, float, float]]:
    """The QR code for ``url`` in a ``side`` mm square at ``x``, ``y``: one box per run of dark modules."""
    matrix = segno.make(url, error="m", micro=False).matrix
    m = side / (len(matrix) + 2 * QUIET)
    out = []
    for r, row in enumerate(matrix):
        c = 0
        while c < len(row):
            if row[c]:
                start = c
                while c < len(row) and row[c]:
                    c += 1
                out.append((x + (start + QUIET) * m, y + (r + QUIET) * m, (c - start) * m, m))
            else:
                c += 1
    return out


def lay_out(page: Page, x: float, y: float, w: float, h: float, lines: list[tuple[str, bool]], url: str | None):
    """Put one label on ``page`` at ``x``, ``y``: the lines (text, bold) on the left, the QR code on the right."""
    pad = max(1.5, min(3.0, h * 0.08))
    room = w - 2 * pad
    if url:
        side = min(h - 2 * pad, room * 0.45)
        page.boxes += qr_boxes(url, x + w - pad - side, y + (h - side) / 2, side)
        room -= side + pad
    unit = min(MAX_SIZE, (h - 2 * pad) / (LEADING * (sum(NAME if b else 1 for _, b in lines))))
    # The smaller lines share one size, unless that makes them much smaller than they need to be.
    small = max(min((fit(t, room, unit, False)[1] for t, b in lines if not b), default=unit), unit * 0.7)
    fitted = [(*fit(t, room, unit * NAME if b else small, b), b) for t, b in lines]
    block = sum(s * LEADING for _, s, _ in fitted) - fitted[-1][1] * (LEADING - 1)
    top = y + (h - block) / 2
    for text, size, bold in fitted:
        page.texts.append(Text(x + pad, top + size * 0.78, size, bold, text))
        top += size * LEADING


def pages(size: Size, labels: list[tuple[str, list[tuple[str, bool]], str | None]]) -> list[Page]:
    """``labels``: (file name, lines, QR code address or None) per label, in order."""
    if size.sheet is None:
        out = []
        for name, lines, url in labels:
            p = Page(size.w, size.h, name)
            lay_out(p, 0, 0, size.w, size.h, lines, url)
            out.append(p)
        return out
    pw, ph, cols, rows, left, top, px, py = size.sheet
    out = []
    for i, (_, lines, url) in enumerate(labels):
        n, cell = divmod(i, cols * rows)
        if cell == 0:
            out.append(Page(pw, ph, f"labels-{n + 1}", cells=[]))
        x, y = left + cell % cols * px, top + cell // cols * py
        out[-1].cells.append((x, y))
        lay_out(out[-1], x, y, size.w, size.h, lines, url)
    return out


def svg(page: Page, size: Size) -> str:
    """The page in millimetres, black on white. On a sheet, each label's outline has the class label-cell,
    to hide when printing."""
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {page.w:g} {page.h:g}" width="{page.w:g}mm"'
        f' height="{page.h:g}mm" font-family="Helvetica, Arial, \'Liberation Sans\', sans-serif">',
        f'<rect width="{page.w:g}" height="{page.h:g}" fill="#fff"/>',
    ]
    out += [
        f'<rect class="label-cell" x="{x:g}" y="{y:g}" width="{size.w:g}" height="{size.h:g}" rx="1.5" fill="none"'
        ' stroke="#b8b4aa" stroke-width="0.25"/>'
        for x, y in page.cells
    ]
    if page.boxes:
        d = "".join(f"M{x:.3f} {y:.3f}h{w:.3f}v{h:.3f}h{-w:.3f}z" for x, y, w, h in page.boxes)
        out.append(f'<path d="{d}" fill="#000" shape-rendering="crispEdges"/>')
    for t in page.texts:
        weight = ' font-weight="700"' if t.bold else ""
        out.append(
            f'<text x="{t.x:.3f}" y="{t.y:.3f}" font-size="{t.size:.3f}"{weight} fill="#000">{escape(t.text)}</text>'
        )
    return "".join(out) + "</svg>"


PT = 72 / 25.4  # points per millimetre


def _pdf_text(s: str) -> str:
    return s.encode("cp1252", "replace").decode("latin-1").replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def pdf(pages_: list[Page]) -> bytes:
    """A PDF with one page per Page, at its exact size, in Helvetica (a font every PDF reader has)."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",  # the page tree, once the pages are numbered
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
    ]
    kids = []
    for p in pages_:
        ops = ["0 g"]
        ops += [f"{x * PT:.2f} {(p.h - y - h) * PT:.2f} {w * PT:.2f} {h * PT:.2f} re" for x, y, w, h in p.boxes]
        if p.boxes:
            ops.append("f")
        for t in p.texts:
            ops.append(
                f"BT /F{1 if t.bold else 2} {t.size * PT:.2f} Tf {t.x * PT:.2f} {(p.h - t.y) * PT:.2f} Td"
                f" ({_pdf_text(t.text)}) Tj ET"
            )
        stream = zlib.compress("\n".join(ops).encode("latin-1"))
        objects.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n%b\nendstream" % (len(stream), stream))
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >>"
            b" /Contents %d 0 R >>" % (p.w * PT, p.h * PT, len(objects))  # objects are numbered from 1
        )
        kids.append(len(objects))
    objects[1] = b"<< /Type /Pages /Kids [%b] /Count %d >>" % (b" ".join(b"%d 0 R" % k for k in kids), len(kids))
    out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%b\nendobj\n" % (i, body)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(out)
