"""Build acceptance deliverable workbooks and a relationship audit report."""

import io
import json
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET
import xlsxwriter
from xlsxwriter.url import Url

M = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS = {"m": M}
OUT = Path(__file__).resolve().parent
DISPLAY = "Same display text"
INTERNAL = "internal:Approved!A1"

# (label, link value, approved)
CASES = [
    ("internal", INTERNAL, True),
    ("internal quoted sheet", "internal:'Target Sheet'!B2", True),
    ("https", "https://example.invalid/report", False),
    ("http", "http://example.invalid/report", False),
    ("ftp", "ftp://example.invalid/report", False),
    ("ftps", "ftps://example.invalid/report", False),
    ("mailto", "mailto:ops@example.invalid", False),
    ("file", "file:///tmp/export.xlsx", False),
    ("external", r"external:C:\tmp\export.xlsx", False),
    ("https anchor", "https://example.invalid/page#part2", False),
]
# Plain fields that must never be re-typed as hyperlinks.
CONTROLS = [
    "ordinary text",
    "note: internal:Approved!A1 is a reference",
    " https://example.invalid/leading-space",
    "https://example.invalid/looks-like-a-url",
]


def write_internal(ws, row, value, mode):
    if mode == "compliant-urlobject":
        url = Url(value)
        url.text = DISPLAY
        ws.write_url(row, 1, url)
    else:
        ws.write_url(row, 1, value, None, DISPLAY)


def build(mode):
    options = {"in_memory": True}
    if mode == "compliant-auto":
        # Automatic write() must not reinterpret fields as links.
        options["strings_to_urls"] = False

    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, options)
    ws = wb.add_worksheet("Report")
    wb.add_worksheet("Approved")
    wb.add_worksheet("Target Sheet")

    for offset, (label, value, approved) in enumerate(CASES):
        row = 1 + offset
        ws.write(row, 0, label)
        if approved:
            write_internal(ws, row, value, mode)
        elif mode == "naive-auto":
            # Deliberately non-compliant: write() auto-links every URL type.
            ws.write(row, 1, value)
        elif mode == "switch-regression":
            # Deliberately non-compliant: link first, then overwrite the
            # display text. The relationship survives and must be caught.
            ws.write_url(row, 1, value, None, DISPLAY)
            ws.write_string(row, 1, DISPLAY)
        else:
            # Compliant: the link never leaves the export layer; only its
            # display text is written. Auto uses write(); explicit uses
            # write_string().
            if mode == "compliant-auto":
                ws.write(row, 1, DISPLAY)
            else:
                ws.write_string(row, 1, DISPLAY)
        ws.write(row, 2, "approved" if approved else "text-only")

    start = 1 + len(CASES) + 2
    for offset, value in enumerate(CONTROLS):
        row = start + offset
        ws.write(row, 0, "plain field")
        if mode in ("compliant-auto", "naive-auto"):
            ws.write(row, 1, value)
        else:
            ws.write_string(row, 1, value)
        ws.write(row, 2, "text-only")

    wb.close()
    return buf.getvalue()


def read(data):
    z = zipfile.ZipFile(io.BytesIO(data))
    root = ET.fromstring(z.read("xl/worksheets/sheet1.xml"))
    shared = []
    for si in ET.fromstring(z.read("xl/sharedStrings.xml")):
        shared.append("".join(t.text or "" for t in si.iter(f"{{{M}}}t")))
    cells = {}
    for c in root.findall("m:sheetData/m:row/m:c", NS):
        v = c.find("m:v", NS)
        cells[c.get("r")] = (c.get("t"), v.text if v is not None else None)
    links = []
    for h in root.findall("m:hyperlinks/m:hyperlink", NS):
        links.append({k.split("}")[-1]: v for k, v in h.attrib.items()})
    rels = {}
    if "xl/worksheets/_rels/sheet1.xml.rels" in z.namelist():
        for r in ET.fromstring(z.read("xl/worksheets/_rels/sheet1.xml.rels")):
            rels[r.get("Id")] = {"target": r.get("Target"), "mode": r.get("TargetMode")}
    return cells, shared, links, rels


def text(cells, shared, ref):
    kind, value = cells[ref]
    return shared[int(value)] if kind == "s" else value


def audit(mode, expect_violations):
    data = build(mode)
    path = OUT / f"hyperlink-{mode}.xlsx"
    path.write_bytes(data)
    cells, shared, links, rels = read(data)
    by_ref = {h["ref"]: h for h in links}
    records, problems = [], []

    for offset, (label, value, approved) in enumerate(CASES):
        ref = f"B{2 + offset}"
        h = by_ref.pop(ref, None)
        display = text(cells, shared, ref)
        if approved:
            if not h or "location" not in h:
                problems.append(f"{ref}: approved internal link missing")
                kind, target = "missing", None
            else:
                kind, target = "internal", h["location"]
            if display != DISPLAY:
                problems.append(f"{ref}: expected display {DISPLAY!r}, got {display!r}")
        else:
            if h is not None:
                problems.append(
                    f"{ref}: out-of-scope relationship -> {rels.get(h.get('id'))}"
                )
            kind, target = "text", None
            if not expect_violations and display != DISPLAY:
                problems.append(f"{ref}: display changed to {display!r}")
        records.append(
            {
                "cell": ref,
                "case": label,
                "kind": kind,
                "display": display,
                "target": target,
            }
        )

    for offset, expected in enumerate(CONTROLS):
        ref = f"B{2 + len(CASES) + 2 + offset}"
        display = text(cells, shared, ref)
        if display != expected:
            problems.append(f"{ref}: plain field re-typed to {display!r}")
        if ref in by_ref:
            problems.append(f"{ref}: plain field unexpectedly linked")
        records.append(
            {
                "cell": ref,
                "case": "plain field",
                "kind": "text",
                "display": display,
                "target": None,
            }
        )

    for ref, h in by_ref.items():
        problems.append(f"{ref}: unexpected hyperlink")

    used = {h["id"] for h in links if "id" in h}
    for rid, rel in rels.items():
        if rid not in used:
            problems.append(f"{rid}: orphan relationship -> {rel['target']}")

    if expect_violations:
        status = (
            "EXPECTED-VIOLATIONS" if problems else "FAIL: detector missed violation"
        )
    else:
        status = "PASS" if not problems else "FAIL"
    return {
        "mode": mode,
        "file": str(path),
        "status": status,
        "relationship_count": len(rels),
        "relationships": rels,
        "hyperlinks": links,
        "records": records,
        "problems": problems,
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    report = [
        audit("compliant-auto", False),
        audit("compliant-explicit", False),
        audit("compliant-urlobject", False),
        audit("naive-auto", True),
        audit("switch-regression", True),
    ]
    (OUT / "audit.json").write_text(json.dumps(report, indent=2))
    lines = ["# Hyperlink export acceptance audit", ""]
    for entry in report:
        print(f"\n=== {entry['mode']}: {entry['status']} ===")
        print(f"  file: {entry['file']}")
        print(f"  relationships: {entry['relationship_count']}")
        for rid, rel in entry["relationships"].items():
            print(f"    {rid}: {rel['target']} ({rel['mode']})")
        for rec in entry["records"]:
            display = repr(rec["display"])
            target = repr(rec["target"])
            print(
                f"    {rec['cell']:4} {rec['kind']:8} "
                f"display={display:26} target={target}"
            )
        print(f"  problems: {entry['problems'] or 'none'}")
        lines += [
            f"## {entry['mode']}",
            "",
            f"- Status: **{entry['status']}**",
            f"- File: `{entry['file']}`",
            f"- Relationship records: {entry['relationship_count']}",
        ]
        for rid, rel in entry["relationships"].items():
            lines.append(f"- `{rid}` -> `{rel['target']}` ({rel['mode']})")
        if entry["problems"]:
            lines.append("- Detected:")
            lines += [f"  - {p}" for p in entry["problems"]]
        lines.append("")
    (OUT / "audit.md").write_text("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
