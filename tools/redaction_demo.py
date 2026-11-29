# pyright: reportPrivateUsage=false

"""Reproduce the property/revision redaction proof from the command line.

Usage (from the repository root)::

    .venv/bin/python tools/redaction_demo.py --out-dir _scratch/redaction

The script is intentionally standalone: it builds a normal source document with a
public title and version plus a tracked-change body revision, redacts it to a public
copy, and then audits the saved copy from disk. It prints the source and public
property values, every marker found in the public copy, and whether the found markers
match the approved scope.
"""

from __future__ import annotations

import argparse
import os
import sys

from docx import Document
from docx.redaction import audit_package, redact_document

TITLE = "Quarterly Security Review"
VERSION = "2026.11"
AUTHOR = "Alice Author"
LAST_MODIFIED_BY = "Bob Editor"
INSERTED_TEXT = "Visible text. Inserted by the security team."
DELETED_TEXT = "Retired paragraph that must not travel."


def build_source(path: str) -> None:
    """Write a normal document carrying public properties and private review data."""
    document = Document()
    core = document.core_properties
    core.title = TITLE
    core.version = VERSION
    core.author = AUTHOR
    core.last_modified_by = LAST_MODIFIED_BY
    core.subject = "Internal review"
    core.comments = "Prepared for the weekly review."

    paragraph = document.add_paragraph("Visible text. ")
    body = paragraph._p
    w = body.nsmap["w"]
    from docx.oxml.parser import OxmlElement

    ins = OxmlElement("w:ins")
    ins.set("{%s}id" % w, "1")
    ins.set("{%s}author" % w, AUTHOR)
    ins.set("{%s}date" % w, "2026-11-20T10:00:00Z")
    run = OxmlElement("w:r")
    text = OxmlElement("w:t")
    text.text = "Inserted by the security team."
    run.append(text)
    ins.append(run)
    body.append(ins)

    deleted = document.add_paragraph()
    deleted_body = deleted._p
    del_elm = OxmlElement("w:del")
    del_elm.set("{%s}id" % w, "2")
    del_elm.set("{%s}author" % w, AUTHOR)
    del_elm.set("{%s}date" % w, "2026-11-21T10:00:00Z")
    del_run = OxmlElement("w:r")
    del_text = OxmlElement("w:delText")
    del_text.text = DELETED_TEXT
    del_run.append(del_text)
    del_elm.append(del_run)
    deleted_body.append(del_elm)

    document.save(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        default=os.path.join("_scratch", "redaction"),
        help="directory for the source and public copies (default: %(default)s)",
    )
    args = parser.parse_args(argv)

    os.makedirs(args.out_dir, exist_ok=True)
    source_path = os.path.join(args.out_dir, "source.docx")
    public_path = os.path.join(args.out_dir, "public.docx")

    build_source(source_path)
    source = Document(source_path)
    report = redact_document(source, public_path)

    print("source:", source_path)
    print("public:", public_path)
    print(
        "source title/version:",
        repr(source.core_properties.title),
        repr(source.core_properties.version),
    )
    print("source author:", repr(source.core_properties.author))
    print(
        "public title/version:",
        repr(report.public_properties["title"]),
        repr(report.public_properties["version"]),
    )
    print("public private values:", report.private_properties)
    print("markers found:", tuple(str(m) for m in report.markers))
    print("approved markers:", tuple(str(m) for m in report.approved_markers))
    print("matches approved scope:", report.matches_approved_scope)
    print("source unchanged:", report.source_unchanged)
    print("ok:", report.ok)

    reopened = audit_package(
        public_path,
        expected_public={"title": TITLE, "version": VERSION},
        sensitive_values=(AUTHOR, LAST_MODIFIED_BY, DELETED_TEXT),
    )
    print("reopened ok:", reopened.ok)
    print("reopened unexpected:", tuple(str(m) for m in reopened.unexpected_markers))
    return 0 if report.ok and reopened.ok else 1


if __name__ == "__main__":
    sys.exit(main())
