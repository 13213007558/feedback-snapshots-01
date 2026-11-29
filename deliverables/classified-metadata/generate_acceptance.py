"""Build and audit an internal and a customer copy of an audit workbook."""

import io
import json
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

import xlsxwriter

OUT = Path(__file__).resolve().parent
COMMENTS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
CUSTOM = (
    "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
)


def build(audience):
    """Build the audit workbook and save it for one audience."""

    buffer = io.BytesIO()
    workbook = xlsxwriter.Workbook(io.BytesIO(), {"in_memory": True})
    workbook.set_properties(
        {
            "title": "Quarterly audit summary",
            "author": "Mallory",
            "company": "Internal Audit",
        }
    )
    workbook.set_custom_property("Handler", "Mallory")
    workbook.set_custom_property("Review state", "Complete", classification="public")

    # Explicitly public metadata, for contrast with the defaults.
    workbook.classify_property("company", xlsxwriter.PUBLIC)

    worksheet = workbook.add_worksheet("Report")
    worksheet.write("A1", "Public audit summary")
    worksheet.write_comment(
        "A1", "Approved for customer sharing", {"author": "Mallory"}
    )
    worksheet.write_comment(
        "A2",
        "Internal reviewer note",
        {"author": "Mallory", "classification": "internal"},
    )

    workbook.save(buffer, audience)
    return buffer.getvalue()


def read_comments(xlsx):
    """Return the comment authors and records from comments1.xml."""

    if "xl/comments1.xml" not in xlsx.namelist():
        return [], []

    root = ET.fromstring(xlsx.read("xl/comments1.xml"))
    authors = [
        author.text or ""
        for author in root.findall(f"{{{COMMENTS}}}authors/{{{COMMENTS}}}author")
    ]
    records = []
    for comment in root.findall(
        f"{{{COMMENTS}}}commentList/{{{COMMENTS}}}comment"
    ):
        text = "".join(
            node.text or "" for node in comment.iter(f"{{{COMMENTS}}}t")
        )
        records.append(
            {
                "ref": comment.get("ref"),
                "author": authors[int(comment.get("authorId", -1))],
                "text": text,
            }
        )
    return authors, records


def read_custom_properties(xlsx):
    """Return the custom properties from docProps/custom.xml."""

    if "docProps/custom.xml" not in xlsx.namelist():
        return {}

    root = ET.fromstring(xlsx.read("docProps/custom.xml"))
    return {
        prop.get("name"): "".join(prop.itertext())
        for prop in root.findall(f"{{{CUSTOM}}}property")
    }


def read_core_properties(xlsx):
    """Return core and app properties as a tag -> text map."""

    properties = {}
    for part in ("docProps/core.xml", "docProps/app.xml"):
        root = ET.fromstring(xlsx.read(part))
        properties.update(
            {element.tag.split("}")[-1]: element.text or "" for element in root}
        )
    return properties


def inspect(path):
    """Read one generated workbook and return its metadata records."""

    xlsx = zipfile.ZipFile(path)
    authors, records = read_comments(xlsx)
    core = ET.fromstring(xlsx.read("docProps/core.xml"))
    title = None
    for element in core:
        if element.tag.endswith("title"):
            title = element.text
            break
    return {
        "file": path.name,
        "title": title,
        "comment_authors": authors,
        "comments": records,
        "custom_properties": read_custom_properties(xlsx),
        "core_properties": read_core_properties(xlsx),
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    outputs = {}
    for audience in ("internal", "customer"):
        path = OUT / f"{audience}.xlsx"
        path.write_bytes(build(audience))
        outputs[audience] = inspect(path)

    internal = outputs["internal"]
    customer = outputs["customer"]

    internal_public = [
        record for record in internal["comments"] if record["ref"] == "A1"
    ]
    customer_records = customer["comments"]

    checks = {
        "internal_keeps_handler": internal["custom_properties"].get("Handler")
        == "Mallory",
        "internal_keeps_internal_comment": any(
            record["ref"] == "A2" for record in internal["comments"]
        ),
        "internal_author_named": internal["comment_authors"] == ["Mallory"],
        "customer_hides_handler": "Handler" not in customer["custom_properties"],
        "customer_keeps_public_property": customer["custom_properties"].get(
            "Review state"
        )
        == "Complete",
        "customer_hides_internal_comment": all(
            record["ref"] != "A2" for record in customer_records
        ),
        "customer_anonymizes_author": all(
            author.startswith("Anonymous ") for author in customer["comment_authors"]
        ),
        "customer_keeps_public_company": customer["core_properties"].get("Company")
        == "Internal Audit",
        "customer_removes_creator": customer["core_properties"].get("creator") == "",
        "public_comment_matches": len(internal_public) == 1
        and len(customer_records) == 1
        and internal_public[0]["text"] == customer_records[0]["text"],
    }

    report = {
        "checks": checks,
        "status": "PASS" if all(checks.values()) else "FAIL",
        "internal": internal,
        "customer": customer,
    }
    (OUT / "audit.json").write_text(json.dumps(report, indent=2) + "\n")

    lines = ["# Classified metadata acceptance audit", ""]
    lines.append(f"Status: **{report['status']}**")
    lines.append("")
    for audience, entry in outputs.items():
        lines.append(f"## {audience}")
        lines.append("")
        lines.append(f"- File: `{entry['file']}`")
        lines.append(f"- Title: {entry['title']!r}")
        lines.append(f"- Core creator: {entry['core_properties'].get('creator')!r}")
        lines.append(f"- Core company: {entry['core_properties'].get('Company')!r}")
        lines.append(f"- Comment authors: {entry['comment_authors']!r}")
        lines.append(f"- Custom properties: {entry['custom_properties']!r}")
        for record in entry["comments"]:
            lines.append(
                f"- Comment {record['ref']}: author={record['author']!r} "
                f"text={record['text']!r}"
            )
        lines.append("")
    lines.append("## Checks")
    lines.append("")
    for name, passed in checks.items():
        lines.append(f"- {'PASS' if passed else 'FAIL'} `{name}`")
    (OUT / "audit.md").write_text("\n".join(lines) + "\n")

    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
