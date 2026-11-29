# pyright: reportPrivateUsage=false

"""Redaction workflow for producing an externally shareable document copy.

The workflow is deliberately split into two halves:

* :func:`redact_document` builds a public copy from a document and never writes to
  the source package. It preserves approved core properties, clears private
  properties, and accepts tracked changes so their author/date fingerprints do not
  travel with the public copy.
* :func:`audit_package` (and its alias :func:`verify_redacted_package`) reopens the
  saved package from disk and inventories every remaining marker. It does not need
  the source document, so a reviewer can independently repeat the check.

The saved package is the boundary: redaction writes a package, then the audit parses
the bytes that were actually written.

A "marker" is an occurrence that can disclose review data:

``revision-author``
    A ``w:author`` attribute on a tracked-change element.
``revision-date``
    A ``w:date`` attribute on a tracked-change element.
``comment-author``
    A non-empty author on a comment.
``author-attribute``
    A ``w:author`` attribute on any other element.
``private-value``
    A known private value (for example an author name) found in part text or an
    attribute.
"""

from __future__ import annotations

import hashlib
import io
import os
import zipfile
from dataclasses import dataclass, field
from typing import IO, TYPE_CHECKING, Iterable, Iterator

from lxml import etree

from docx.opc.part import XmlPart
from docx.oxml.ns import nsmap, qn

if TYPE_CHECKING:
    from docx.document import Document
    from docx.opc.coreprops import CoreProperties

__all__ = [
    "Marker",
    "RedactionReport",
    "RedactionScope",
    "audit_package",
    "redact_document",
    "verify_redacted_package",
]

# -- Maps CoreProperties attribute names to the child element tag in docProps/core.xml.
_CORE_PROPERTY_TAGS: dict[str, str] = {
    "author": "dc:creator",
    "category": "cp:category",
    "comments": "dc:description",
    "content_status": "cp:contentStatus",
    "created": "dcterms:created",
    "identifier": "dc:identifier",
    "keywords": "cp:keywords",
    "language": "dc:language",
    "last_modified_by": "cp:lastModifiedBy",
    "last_printed": "cp:lastPrinted",
    "modified": "dcterms:modified",
    "revision": "cp:revision",
    "subject": "dc:subject",
    "title": "dc:title",
    "version": "cp:version",
}

# -- Part roots that can contain tracked changes in WordprocessingML.
_CONTENT_ROOT_LOCALNAMES = frozenset(
    {"document", "endnotes", "footnotes", "ftr", "hdr"}
)

# -- Tracked-change records. The first group is a record of a change to formatting or
# -- to a table/row/cell property; the second group wraps content that was inserted or
# -- deleted; the third group marks the start/end of move or custom-XML ranges. All of
# -- them carry author/date attributes and must not survive in the public copy.
_CHANGE_RECORD_LOCALNAMES = (
    "cellDel",
    "cellIns",
    "cellMerge",
    "customXmlDelRangeEnd",
    "customXmlDelRangeStart",
    "customXmlInsRangeEnd",
    "customXmlInsRangeStart",
    "customXmlMoveFromRangeEnd",
    "customXmlMoveFromRangeStart",
    "customXmlMoveToRangeEnd",
    "customXmlMoveToRangeStart",
    "moveFromRangeEnd",
    "moveFromRangeStart",
    "moveToRangeEnd",
    "moveToRangeStart",
    "numberingChange",
    "pPrChange",
    "rPrChange",
    "sectPrChange",
    "tblGridChange",
    "tblPrChange",
    "tcPrChange",
    "trPrChange",
)
_DELETED_CONTENT_LOCALNAMES = ("del", "moveFrom")
_INSERTED_CONTENT_LOCALNAMES = ("ins", "moveTo")

# -- Elements that denote a tracked change when they carry an author/date attribute.
_REVISION_LOCALNAMES = frozenset(
    _CHANGE_RECORD_LOCALNAMES
    + _DELETED_CONTENT_LOCALNAMES
    + _INSERTED_CONTENT_LOCALNAMES
)


@dataclass(frozen=True, order=True)
class Marker:
    """A single review-data occurrence found in a saved package."""

    partname: str
    kind: str
    value: str

    def __str__(self) -> str:
        return "%s:%s:%s" % (self.partname, self.kind, self.value)


@dataclass(frozen=True)
class RedactionScope:
    """Describes what an approved public copy may contain.

    `public_core_properties` must remain present and non-empty, `private_core_properties`
    are cleared, and `approved_markers` is the exact set of review markers allowed to
    remain in the saved package. The default keeps `title` and `version`, clears the
    identity-bearing properties, and leaves no review markers at all.

    `private_core_properties` defaults to |None|, which clears every property not named
    as public.
    """

    public_core_properties: tuple[str, ...] = ("title", "version")
    private_core_properties: tuple[str, ...] | None = None
    approved_markers: frozenset[Marker] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        public = set(self.public_core_properties)
        if self.private_core_properties is None:
            private = set(_CORE_PROPERTY_TAGS) - public
            object.__setattr__(self, "private_core_properties", tuple(sorted(private)))
        else:
            private = set(self.private_core_properties)
        overlap = public & private
        if overlap:
            raise ValueError(
                "core properties cannot be both public and private: %s"
                % ", ".join(sorted(overlap))
            )
        unknown = (public | private) - set(_CORE_PROPERTY_TAGS)
        if unknown:
            raise ValueError(
                "unknown core property name(s): %s" % ", ".join(sorted(unknown))
            )


@dataclass(frozen=True)
class RedactionReport:
    """Outcome of a redaction or an independent audit of a saved package."""

    target: str
    scope: RedactionScope
    public_properties: dict[str, str]
    private_properties: dict[str, str]
    markers: tuple[Marker, ...]
    expected_public: dict[str, str] | None = None
    source_sha256: str | None = None
    source_unchanged: bool | None = None

    @property
    def approved_markers(self) -> frozenset[Marker]:
        """The exact marker set approved for the public copy."""
        return self.scope.approved_markers

    @property
    def unexpected_markers(self) -> tuple[Marker, ...]:
        """Markers found in the package that are outside the approved scope."""
        return tuple(m for m in self.markers if m not in self.approved_markers)

    @property
    def missing_approved_markers(self) -> tuple[Marker, ...]:
        """Approved markers that did not appear in the saved package."""
        found = set(self.markers)
        return tuple(sorted(m for m in self.approved_markers if m not in found))

    @property
    def missing_public(self) -> tuple[str, ...]:
        """Public properties that are empty or differ from their expected value."""
        expected = self.expected_public or {}
        missing = []
        for name in self.scope.public_core_properties:
            actual = self.public_properties.get(name, "")
            if not actual:
                missing.append(name)
            elif name in expected and actual != str(expected[name]):
                missing.append(name)
        return tuple(missing)

    @property
    def present_private(self) -> tuple[str, ...]:
        """Private properties that still have a value in the package."""
        return tuple(
            name
            for name in (self.scope.private_core_properties or ())
            if self.private_properties.get(name, "")
        )

    @property
    def matches_approved_scope(self) -> bool:
        """True when the found markers are exactly the approved marker set."""
        return set(self.markers) == set(self.approved_markers)

    @property
    def ok(self) -> bool:
        """True when the package satisfies the whole approved scope."""
        return (
            not self.missing_public
            and not self.present_private
            and self.matches_approved_scope
            and self.source_unchanged is not False
        )


def redact_document(
    document: Document,
    target: str | os.PathLike[str] | IO[bytes],
    *,
    scope: RedactionScope | None = None,
) -> RedactionReport:
    """Write a redacted public copy of `document` to `target` and audit the result.

    The source document is not modified. Redaction runs on a copy reopened from a
    byte snapshot of `document`; the report is produced by reopening the bytes written
    to `target`.
    """
    scope = RedactionScope() if scope is None else scope

    # -- snapshot the source package without touching the source object --
    snapshot = io.BytesIO()
    document.save(snapshot)
    source_bytes = snapshot.getvalue()

    # -- work on a reopened copy so the original stays reviewable --
    from docx.api import Document as open_document

    source_state = _package_fingerprint(document)
    working = open_document(io.BytesIO(source_bytes))
    source_public = {
        name: getattr(working.core_properties, name)
        for name in scope.public_core_properties
    }
    private_names = scope.private_core_properties or ()
    source_private = {
        name: getattr(working.core_properties, name) for name in private_names
    }

    _redact_package(working, scope)

    output = io.BytesIO()
    working.save(output)
    public_bytes = output.getvalue()
    target_label = _write_target(target, public_bytes)

    # -- prove the source document was not modified by the run --
    source_unchanged = _package_fingerprint(document) == source_state

    return _audit_bytes(
        public_bytes,
        target_label,
        scope=scope,
        expected_public=source_public,
        sensitive_values=tuple(
            value
            for value in source_private.values()
            if isinstance(value, str) and value
        ),
        source_sha256=hashlib.sha256(source_bytes).hexdigest(),
        source_unchanged=source_unchanged,
    )


def audit_package(
    package: str | os.PathLike[str] | IO[bytes] | bytes,
    *,
    scope: RedactionScope | None = None,
    expected_public: dict[str, str] | None = None,
    sensitive_values: Iterable[str] = (),
) -> RedactionReport:
    """Reopen `package` and report the public/private properties and markers it contains.

    `package` can be a path, a binary stream, or the package bytes. No source document
    is needed, so this is the independently repeatable half of the workflow.

    `expected_public` pins public properties to known values. `sensitive_values` lists
    private strings (author names, for example) that must not appear anywhere in the
    package.
    """
    scope = RedactionScope() if scope is None else scope
    data, label = _read_package(package)
    return _audit_bytes(
        data,
        label,
        scope=scope,
        expected_public=expected_public,
        sensitive_values=tuple(sensitive_values),
    )


def verify_redacted_package(
    package: str | os.PathLike[str] | IO[bytes] | bytes,
    *,
    scope: RedactionScope | None = None,
    expected_public: dict[str, str] | None = None,
    sensitive_values: Iterable[str] = (),
) -> RedactionReport:
    """Alias for :func:`audit_package`, named for the reviewer-facing use case."""
    return audit_package(
        package,
        scope=scope,
        expected_public=expected_public,
        sensitive_values=sensitive_values,
    )


# ====================================================================
# redaction internals
# ====================================================================


def _redact_package(document: Document, scope: RedactionScope) -> None:
    """Apply `scope` to `document` in place."""
    _clear_core_properties(document.core_properties, scope.private_core_properties or ())

    package = document.part.package
    assert package is not None
    for part in package.iter_parts():
        if not isinstance(part, XmlPart):
            continue
        root = part.element
        local_name = etree.QName(root).localname
        if local_name in _CONTENT_ROOT_LOCALNAMES or local_name == "comments":
            _accept_revisions(root)
        if local_name == "comments":
            _anonymize_comment_authors(root)


def _clear_core_properties(core_properties: CoreProperties, names: tuple[str, ...]) -> None:
    """Remove the child elements for each private core property in `names`."""
    root = core_properties._element
    for name in names:
        tag = qn(_CORE_PROPERTY_TAGS[name])
        for element in root.findall(tag):
            root.remove(element)


def _accept_revisions(root: etree._Element) -> None:
    """Accept all tracked changes in `root`.

    Inserted content is kept (the wrapper is removed), deleted content is dropped, and
    change records/ranges are removed. This removes the author and date fingerprints
    while keeping the final text of the document.
    """
    for local_name in _CHANGE_RECORD_LOCALNAMES:
        for element in root.xpath(".//w:%s" % local_name):
            _remove_element(element)
    for local_name in _DELETED_CONTENT_LOCALNAMES:
        for element in root.xpath(".//w:%s" % local_name):
            # -- row deletion is recorded as `w:trPr/w:del`; the deleted row goes too --
            if etree.QName(element.getparent()).localname == "trPr":
                row = element.getparent().getparent()
                if row is not None and etree.QName(row).localname == "tr":
                    _remove_element(row)
                    continue
            _remove_element(element)
    for local_name in _INSERTED_CONTENT_LOCALNAMES:
        for element in root.xpath(".//w:%s" % local_name):
            if etree.QName(element.getparent()).localname == "trPr":
                # -- row insertion is recorded as `w:trPr/w:ins`; the row itself stays --
                _remove_element(element)
                continue
            _unwrap_element(element)


def _anonymize_comment_authors(root: etree._Element) -> None:
    """Clear author identity from each comment while keeping the comment itself."""
    for comment in root.xpath(".//w:comment"):
        if comment.get(qn("w:author")) is not None:
            comment.set(qn("w:author"), "")
        if comment.get(qn("w:initials")) is not None:
            comment.set(qn("w:initials"), "")
        if comment.get(qn("w:date")) is not None:
            del comment.attrib[qn("w:date")]


def _remove_element(element: etree._Element) -> None:
    parent = element.getparent()
    if parent is not None:
        parent.remove(element)


def _unwrap_element(element: etree._Element) -> None:
    """Replace `element` with its children, preserving order and trailing text."""
    parent = element.getparent()
    if parent is None:
        return
    index = parent.index(element)
    for offset, child in enumerate(list(element)):
        parent.insert(index + offset, child)
    tail = element.tail
    parent.remove(element)
    if tail:
        if index > 0:
            previous = parent[index - 1]
            previous.tail = (previous.tail or "") + tail
        else:
            parent.text = (parent.text or "") + tail


def _package_fingerprint(document: Document) -> tuple[tuple[str, str], ...]:
    """Return a stable fingerprint of the package's parts, without mutating it."""
    package = document.part.package
    assert package is not None
    entries = []
    for part in package.parts:
        digest = hashlib.sha256(part.blob).hexdigest()
        entries.append((str(part.partname), digest))
        rels_xml = part.rels.xml if len(part.rels) else b""
        if isinstance(rels_xml, str):
            rels_xml = rels_xml.encode("utf-8")
        rels_digest = hashlib.sha256(rels_xml).hexdigest()
        entries.append((str(part.partname.rels_uri), rels_digest))
    return tuple(sorted(entries))


# ====================================================================
# audit internals
# ====================================================================


def _audit_bytes(
    data: bytes,
    target: str,
    *,
    scope: RedactionScope,
    expected_public: dict[str, str] | None,
    sensitive_values: Iterable[str] = (),
    source_sha256: str | None = None,
    source_unchanged: bool | None = None,
) -> RedactionReport:
    """Read the package bytes and build a report."""
    sensitive = tuple(sorted({str(value) for value in sensitive_values if value}))
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        core_values = _read_core_properties(zf)
        markers = _collect_markers(zf, sensitive)

    public = {
        name: core_values.get(name, "") for name in scope.public_core_properties
    }
    private = {
        name: core_values.get(name, "")
        for name in (scope.private_core_properties or ())
    }
    return RedactionReport(
        target=target,
        scope=scope,
        public_properties=public,
        private_properties=private,
        markers=markers,
        expected_public=None if expected_public is None else dict(expected_public),
        source_sha256=source_sha256,
        source_unchanged=source_unchanged,
    )


def _read_core_properties(zf: zipfile.ZipFile) -> dict[str, str]:
    """Return every known core property value from ``docProps/core.xml``."""
    try:
        blob = zf.read("docProps/core.xml")
    except KeyError:
        return {}
    root = etree.fromstring(blob)
    values: dict[str, str] = {}
    for name, tag in _CORE_PROPERTY_TAGS.items():
        element = root.find(qn(tag))
        values[name] = "" if element is None or element.text is None else element.text
    return values


def _collect_markers(
    zf: zipfile.ZipFile, sensitive_values: tuple[str, ...]
) -> tuple[Marker, ...]:
    """Return every review marker found in the XML parts of `zf`."""
    markers: set[Marker] = set()
    for name in zf.namelist():
        if not name.endswith((".xml", ".rels")):
            continue
        try:
            root = etree.fromstring(zf.read(name))
        except etree.XMLSyntaxError:
            continue
        _scan_part(name, root, sensitive_values, markers)
    return tuple(sorted(markers))


def _scan_part(
    partname: str,
    root: etree._Element,
    sensitive_values: tuple[str, ...],
    markers: set[Marker],
) -> None:
    """Add each marker found in `root` to `markers`."""
    for element in root.iter():
        if not isinstance(element.tag, str):
            # -- skip comments and processing instructions --
            continue
        local_name = etree.QName(element).localname
        author = element.get(qn("w:author"))
        date = element.get(qn("w:date"))

        if local_name in _REVISION_LOCALNAMES:
            if author is not None:
                markers.add(Marker(partname, "revision-author", author))
            if date is not None:
                markers.add(Marker(partname, "revision-date", date))
        elif local_name == "comment":
            if author:
                markers.add(Marker(partname, "comment-author", author))
        elif author:
            markers.add(Marker(partname, "author-attribute", author))

        if not sensitive_values:
            continue
        # -- substring match: a private value embedded in a longer string is still a
        # -- leak, so err on the side of reporting it --
        for value in _element_values(element):
            for sensitive in sensitive_values:
                if sensitive in value:
                    markers.add(Marker(partname, "private-value", sensitive))


def _element_values(element: etree._Element) -> Iterator[str]:
    if element.text:
        yield element.text.strip()
    if element.tail:
        yield element.tail.strip()
    for value in element.attrib.values():
        if value:
            yield value.strip()


def _read_package(
    package: str | os.PathLike[str] | IO[bytes] | bytes,
) -> tuple[bytes, str]:
    """Return (bytes, display_name) for `package`."""
    if isinstance(package, (bytes, bytearray)):
        return bytes(package), "<bytes>"
    if isinstance(package, (str, os.PathLike)):
        path = os.fspath(package)
        with open(path, "rb") as f:
            return f.read(), str(path)
    if hasattr(package, "seek"):
        package.seek(0)
    data = package.read()
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("package stream must be opened in binary mode")
    return bytes(data), getattr(package, "name", "<stream>")


def _write_target(
    target: str | os.PathLike[str] | IO[bytes], data: bytes
) -> str:
    """Write `data` to `target` and return a label for the report."""
    if isinstance(target, (str, os.PathLike)):
        path = os.fspath(target)
        with open(path, "wb") as f:
            f.write(data)
        return str(path)
    target.write(data)
    flush = getattr(target, "flush", None)
    if flush is not None:
        flush()
    return str(getattr(target, "name", "<stream>"))
