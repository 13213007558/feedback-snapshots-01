# pyright: reportPrivateUsage=false

"""Unit-test suite for the docx.redaction module."""

from __future__ import annotations

import io
import zipfile

import pytest
from lxml import etree

from docx import Document
from docx.oxml.parser import OxmlElement
from docx.redaction import (
    Marker,
    RedactionScope,
    audit_package,
    redact_document,
    verify_redacted_package,
)

TITLE = "Quarterly Security Review"
VERSION = "2026.11"
AUTHOR = "Alice Author"
LAST_MODIFIED_BY = "Bob Editor"


_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_NSMAP = {"w": _W_NS}


def _w(tag: str) -> str:
    return "{%s}%s" % (_W_NS, tag)


def _change(tag: str, rev_id: str):
    element = OxmlElement(tag)
    element.set(_w("id"), rev_id)
    element.set(_w("author"), AUTHOR)
    element.set(_w("date"), "2026-11-20T10:00:00Z")
    return element


def _revision_docx() -> bytes:
    """Return bytes of a normal document with public props and a body revision."""
    document = Document()
    core = document.core_properties
    core.title = TITLE
    core.version = VERSION
    core.author = AUTHOR
    core.last_modified_by = LAST_MODIFIED_BY

    paragraph = document.add_paragraph("Visible text. ")
    body = paragraph._p
    ins = OxmlElement("w:ins")
    ins.set(_w("id"), "1")
    ins.set(_w("author"), AUTHOR)
    ins.set(_w("date"), "2026-11-20T10:00:00Z")
    run = OxmlElement("w:r")
    text = OxmlElement("w:t")
    text.text = "Inserted text."
    run.append(text)
    ins.append(run)
    body.append(ins)

    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()


def _read_part(blob: bytes, partname: str) -> bytes:
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        return zf.read(partname)


class DescribeRedactDocument:
    """Unit-test suite for `docx.redaction.redact_document`."""

    def it_preserves_public_properties_and_clears_private_ones(self):
        source = Document(io.BytesIO(_revision_docx()))
        out = io.BytesIO()

        report = redact_document(source, out)

        assert report.public_properties == {"title": TITLE, "version": VERSION}
        assert report.private_properties["author"] == ""
        assert report.private_properties["last_modified_by"] == ""
        assert report.missing_public == ()
        assert report.present_private == ()

    def it_clears_every_default_private_property(self):
        document = Document(io.BytesIO(_revision_docx()))
        document.core_properties.subject = "Internal review"
        document.core_properties.keywords = "confidential"
        document.core_properties.revision = 7
        buffer = io.BytesIO()
        document.save(buffer)

        buffer.seek(0)
        report = redact_document(Document(buffer), io.BytesIO())

        assert report.public_properties == {"title": TITLE, "version": VERSION}
        for name, value in report.private_properties.items():
            assert value == "", name

    def it_can_clear_every_non_public_property(self):
        scope = RedactionScope(
            public_core_properties=("title", "version"),
            private_core_properties=None,
        )

        report = redact_document(Document(io.BytesIO(_revision_docx())), io.BytesIO(), scope=scope)

        assert report.public_properties == {"title": TITLE, "version": VERSION}
        assert all(value == "" for value in report.private_properties.values())

    def it_removes_body_revision_markers_from_the_public_copy(self):
        source = Document(io.BytesIO(_revision_docx()))
        out = io.BytesIO()

        report = redact_document(source, out)

        assert report.markers == ()
        assert report.matches_approved_scope is True
        assert report.ok is True
        document_xml = _read_part(out.getvalue(), "word/document.xml")
        root = etree.fromstring(document_xml)
        assert not root.xpath(".//w:ins", namespaces=_NSMAP)
        assert not root.xpath(".//w:del", namespaces=_NSMAP)
        assert "Inserted text." in document_xml.decode("utf-8")

    def it_does_not_modify_the_source_document(self):
        source = Document(io.BytesIO(_revision_docx()))
        out = io.BytesIO()

        report = redact_document(source, out)

        assert report.source_unchanged is True
        assert source.core_properties.author == AUTHOR
        assert source.core_properties.last_modified_by == LAST_MODIFIED_BY
        assert source.core_properties.title == TITLE
        source_xml = source.part.element.xml
        assert "w:author" in source_xml

    def it_keeps_comments_but_clears_their_authors(self):
        document = Document()
        document.core_properties.title = TITLE
        document.core_properties.version = VERSION
        document.core_properties.author = AUTHOR
        document.core_properties.last_modified_by = LAST_MODIFIED_BY
        paragraph = document.add_paragraph("Reviewed text.")
        document.add_comment(paragraph.runs[0], "Please confirm.", author=AUTHOR, initials="AA")
        source_bytes = io.BytesIO()
        document.save(source_bytes)
        source_bytes.seek(0)

        out = io.BytesIO()
        report = redact_document(Document(source_bytes), out)

        comments_xml = _read_part(out.getvalue(), "word/comments.xml")
        root = etree.fromstring(comments_xml)
        authors = [c.get(_w("author")) for c in root.xpath(".//w:comment", namespaces=_NSMAP)]
        assert authors == [""]
        assert report.markers == ()
        assert report.ok is True

    def it_accepts_row_insert_and_delete_revisions(self):
        document = Document()
        document.core_properties.title = TITLE
        document.core_properties.version = VERSION
        document.core_properties.author = AUTHOR
        table = document.add_table(rows=2, cols=1)
        table.cell(0, 0).text = "deleted row"
        table.cell(1, 0).text = "kept row"
        deleted_tr = table.rows[0]._tr
        inserted_tr = table.rows[1]._tr
        deleted_tr.get_or_add_trPr().append(_change("w:del", "10"))
        inserted_tr.get_or_add_trPr().append(_change("w:ins", "11"))
        buffer = io.BytesIO()
        document.save(buffer)

        out = io.BytesIO()
        report = redact_document(Document(io.BytesIO(buffer.getvalue())), out)

        assert report.markers == ()
        assert report.ok is True

    def it_writes_to_a_path_and_reopens_from_that_path(self, tmp_path):
        source_path = tmp_path / "source.docx"
        source_path.write_bytes(_revision_docx())
        public_path = tmp_path / "public.docx"

        report = redact_document(Document(str(source_path)), str(public_path))

        assert public_path.is_file()
        assert report.target == str(public_path)
        reopened = audit_package(
            str(public_path),
            expected_public={"title": TITLE, "version": VERSION},
        )
        assert reopened.ok is True


class DescribeAuditPackage:
    """Unit-test suite for `docx.redaction.audit_package`."""

    def it_detects_revision_markers_left_outside_the_approved_scope(self):
        # -- unredacted package: both author and date markers should be reported --
        report = audit_package(io.BytesIO(_revision_docx()))

        assert report.matches_approved_scope is False
        assert report.ok is False
        kinds = {m.kind for m in report.markers}
        assert kinds == {"revision-author", "revision-date"}
        assert Marker("word/document.xml", "revision-author", AUTHOR) in report.markers

    def it_accepts_the_approved_scope_when_markers_match(self):
        author_marker = Marker("word/document.xml", "revision-author", AUTHOR)
        date_marker = Marker("word/document.xml", "revision-date", "2026-11-20T10:00:00Z")
        scope = RedactionScope(approved_markers=frozenset({author_marker, date_marker}))

        report = audit_package(
            io.BytesIO(_revision_docx()),
            scope=scope,
            expected_public={"title": TITLE, "version": VERSION},
        )

        assert report.matches_approved_scope is True
        assert report.missing_approved_markers == ()
        assert report.unexpected_markers == ()

    def it_reports_missing_approved_markers(self):
        absent = Marker("word/document.xml", "revision-author", "Nobody")
        scope = RedactionScope(approved_markers=frozenset({absent}))

        report = audit_package(io.BytesIO(_revision_docx()), scope=scope)

        assert report.matches_approved_scope is False
        assert report.missing_approved_markers == (absent,)

    def it_flags_private_values_anywhere_in_the_package(self):
        report = audit_package(
            io.BytesIO(_revision_docx()), sensitive_values=(AUTHOR,)
        )

        assert Marker("word/document.xml", "private-value", AUTHOR) in report.markers
        assert any(
            Marker("docProps/core.xml", "private-value", AUTHOR) == m for m in report.markers
        )
        assert Marker("docProps/core.xml", "private-value", AUTHOR) in report.markers

    def it_checks_public_property_expectations(self):
        report = audit_package(
            io.BytesIO(_revision_docx()),
            expected_public={"title": "A different title", "version": VERSION},
        )

        assert "title" in report.missing_public
        assert "version" not in report.missing_public
        assert report.ok is False

    def it_exposes_verify_as_an_alias(self):
        blob = io.BytesIO(_revision_docx())
        assert verify_redacted_package(blob).markers == audit_package(blob.getvalue()).markers

    def it_reports_an_empty_public_property_as_missing(self):
        document = Document()
        document.core_properties.title = ""
        document.core_properties.version = VERSION
        buffer = io.BytesIO()
        document.save(buffer)

        report = audit_package(buffer.getvalue())

        assert "title" in report.missing_public
        assert "version" not in report.missing_public


class DescribeAcceptance:
    """Acceptance-level check of save-and-reopen as the redaction boundary."""

    def it_proves_the_saved_copy_matches_the_approved_scope_after_reopen(self, tmp_path):
        source_path = tmp_path / "source.docx"
        public_path = tmp_path / "public.docx"
        source_path.write_bytes(_revision_docx())
        source = Document(str(source_path))
        # -- the source keeps its review evidence before and after redaction --
        assert "w:author" in source.part.element.xml
        assert _revision_markers(source_path.read_bytes()) != set()

        report = redact_document(source, str(public_path))

        saved = Document(str(public_path))
        assert saved.core_properties.title == TITLE
        assert saved.core_properties.version == VERSION
        reopened = audit_package(
            str(public_path),
            expected_public={"title": TITLE, "version": VERSION},
            sensitive_values=(AUTHOR, LAST_MODIFIED_BY),
        )
        assert reopened.matches_approved_scope is True
        assert reopened.unexpected_markers == ()
        assert reopened.missing_public == ()
        assert reopened.present_private == ()
        assert reopened.ok is True
        assert report.markers == reopened.markers


def _revision_markers(blob: bytes) -> set[Marker]:
    """Return the revision markers in the raw package (source-side evidence)."""
    report = audit_package(io.BytesIO(blob))
    return {m for m in report.markers if m.kind.startswith("revision-")}


class DescribeRedactionScope:
    """Unit-test suite for `docx.redaction.RedactionScope`."""

    def it_rejects_a_property_that_is_both_public_and_private(self):
        with pytest.raises(ValueError, match="both public and private"):
            RedactionScope(
                public_core_properties=("title",),
                private_core_properties=("title",),
            )

    def it_rejects_an_unknown_core_property(self):
        with pytest.raises(ValueError, match="unknown core property"):
            RedactionScope(private_core_properties=("nickname",))
