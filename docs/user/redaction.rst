.. _redaction:

Preparing a public copy of a document
=====================================

A document can carry review data that should not travel with an externally shared
copy: author names in core properties, tracked-change author and date attributes, and
comment author identity. The redaction workflow produces a public copy while leaving
the source document untouched, then proves what the saved copy contains by reopening
it from disk.

The saved package is the boundary
---------------------------------

:func:`docx.redact_document` snapshots the source, redacts a reopened working copy,
writes the public package, and audits the bytes that were written. The source
:class:`~docx.document.Document` object is not modified, so it can still be reviewed.

.. code-block:: python

    from docx import Document
    from docx.redaction import audit_package, redact_document

    source = Document("source.docx")
    report = redact_document(source, "public.docx")

    # the source is still reviewable
    assert source.core_properties.author == "Alice Author"

    print(report.public_properties)  # {'title': ..., 'version': ...}
    print(report.markers)            # markers left in public.docx
    assert report.ok

The report is built by reopening ``public.docx``, so it describes the bytes a recipient
would actually receive, not the in-memory state before saving.

Approved scope
--------------

:class:`docx.redaction.RedactionScope` states what the public copy may contain. By
default ``title`` and ``version`` are preserved, the remaining core properties are
cleared, and no review markers are allowed. Pass a custom scope to approve a different
set:

.. code-block:: python

    from docx.redaction import Marker, RedactionScope

    scope = RedactionScope(
        public_core_properties=("title", "version"),
        private_core_properties=("author", "last_modified_by", "comments"),
        approved_markers=frozenset(
            {Marker("word/document.xml", "revision-author", "Reviewer")}
        ),
    )
    report = redact_document(source, "public.docx", scope=scope)

``approved_markers`` is the exact set of markers that may remain. The report's
``matches_approved_scope`` is true only when the found markers equal that set;
``missing_approved_markers`` and ``unexpected_markers`` show the difference.

Independent verification
------------------------

:func:`docx.redaction.audit_package` (also exported as
:func:`docx.redaction.verify_redacted_package`) needs only the saved package, not the
source. A reviewer can repeat it later:

.. code-block:: python

    report = audit_package(
        "public.docx",
        expected_public={"title": "Quarterly Review", "version": "2026.11"},
        sensitive_values=("Alice Author", "Bob Editor"),
    )
    assert report.ok

``expected_public`` pins public property values, and ``sensitive_values`` lists private
strings that must not appear anywhere in the package. ``report.missing_public`` names
public properties that are empty or differ, and ``report.present_private`` names private
properties that still hold a value.

Markers
-------

Each :class:`docx.redaction.Marker` records a ``partname``, a ``kind``, and a ``value``.
The kinds are:

- ``revision-author``: a ``w:author`` attribute on a tracked-change element.
- ``revision-date``: a ``w:date`` attribute on a tracked-change element.
- ``comment-author``: a non-empty author on a comment.
- ``author-attribute``: a ``w:author`` attribute on any other element.
- ``private-value``: a known private string found in part text or an attribute.

Redaction accepts tracked changes (inserted content is kept, deleted content and change
records are removed) and clears comment author and initials while keeping the comments
themselves.
