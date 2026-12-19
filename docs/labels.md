# Labels

IP Manager prints a label for each host: its name, DNS name, IP and MAC, and a QR code that opens the
host's page. Stick them on the rack, the NAS or a camera's power supply.

Open the labels from:

- a host's page: **Label**;
- the hosts table: **Labels** for every host the search and filters show, or select hosts and press
  **Labels** in the bar that appears.

Read-only users can print labels too.

## Sizes

| Size | Label | Per page |
|---|---|---|
| Brother QL, DK-11209 | 62 × 29 mm | 1 |
| Brother QL, DK-11204 | 54 × 17 mm | 1 |
| Dymo LabelWriter, 99012 | 89 × 36 mm | 1 |
| Thermal 2 × 1 in (Zebra, Rollo and similar) | 50.8 × 25.4 mm | 1 |
| A4 sheet, Avery L7160 and compatibles | 63.5 × 38.1 mm | 21 (3 × 7) |
| US Letter sheet, Avery 5160 and compatibles | 66.7 × 25.4 mm | 30 (3 × 10) |

The labels page starts with the size chosen under Settings › Labels (`labels.size`); pick another on the
page. Untick DNS name, IP, MAC or QR code to leave them off. A long line is first set smaller and then
cut with "…", so it never runs into the QR code.

## Printing

- **Print** uses the browser's print dialog. The page size is set to the label or the sheet, and only
  the labels are printed. Print at actual size: 100 %, no scaling, no margins. For a label printer,
  choose its label size as the paper size in the printer's settings.
- **PDF** downloads every label or sheet, one per page, at its exact size, with vector text and QR
  codes. Label printer software and print queues take it as it is.
- **PNG** under each label (or sheet) downloads it at 300 dpi at its full size, drawn by the browser.
  Tools that want the printable area only, such as `brother_ql`, scale it to fit.

A sheet is filled from the top left, row by row, with as many sheets as needed.

## The QR code

The QR code opens `<address>/hosts/<id>`, the host's page here, so whoever scans it has to sign in. The
address is **QR code address** under Settings › Labels (`labels.url`), for example
`https://ipam.home.arpa`: the address phones on your network use to reach IP Manager, including any path
a reverse proxy serves it under. Empty means the address the labels page was opened at, which is fine
unless you print from a different address than the one people scan from.

A label keeps the address it was printed with. After moving IP Manager to another address, print the
labels again. The host's ID does not change when it is renamed or moves to another IP, so a label only
goes stale when the host is deleted and added again.

QR codes use error correction level M or higher, with a quiet zone of two modules inside the label's
margin.
