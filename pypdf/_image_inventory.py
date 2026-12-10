"""Attribution-aware image inventory for pages and whole documents.

The inventory is the single accounting layer shared by per-page queries and
whole-document inventories. Each accepted image is identified by:

* the stable zero-based position of its page in the page tree (independent of
  the order in which pages are opened),
* the chain of resource names from the page's effective (including inherited)
  ``/Resources`` dictionary to the image, and
* the indirect object identifier (``object number``/``generation``) of the
  image stream, or ``None`` for inline images.

Same-named resources on different pages therefore never collapse into one
entry. An image enters the count only when both its attribution and its
content can be determined; every broken or missing reference is reported as
an :class:`ImageInventoryIssue` that names the page and the exact reference
chain instead of being borrowed from another page.

The walk is one image at a time: extracted bytes are hashed and released, and
the compact report only keeps identities and digests, so a large document does
not accumulate decoded image content.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
from collections.abc import Iterator, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from .constants import ImageAttributes, PageAttributes, Resources
from .errors import PdfReadError
from .generic import (
    DictionaryObject,
    IndirectObject,
    StreamObject,
    is_null_or_none,
)

DIGEST_ALGORITHM = "sha256"

#: Collects parser recovery warnings emitted while resolving one reference.
_warning_sink: ContextVar[list[str] | None] = ContextVar("pypdf_image_inventory_warnings", default=None)


class _InventoryWarningHandler(logging.Handler):
    """Append pypdf parser warnings to the sink active for the current resolve."""

    def emit(self, record: logging.LogRecord) -> None:
        sink = _warning_sink.get()
        if sink is None:
            return
        with contextlib.suppress(Exception):
            sink.append(record.getMessage())


@contextlib.contextmanager
def _pypdf_warning_capture() -> Iterator[None]:
    handler = _InventoryWarningHandler()
    pypdf_logger = logging.getLogger("pypdf")
    pypdf_logger.addHandler(handler)
    try:
        yield
    finally:
        pypdf_logger.removeHandler(handler)


#: The effective /Resources dictionary itself is missing, unreadable or not a dictionary.
RESOURCES_UNREADABLE = "resources_unreadable"
#: The /XObject dictionary is missing, unreadable or not a dictionary.
XOBJECT_UNREADABLE = "xobject_unreadable"
#: A resource reference cannot be resolved to an object in the file.
REFERENCE_UNRESOLVED = "reference_unresolved"
#: A resolved XObject entry is neither an image nor a usable form.
NOT_AN_IMAGE = "not_an_image"
#: The image stream was found but its content could not be decoded/summarized.
CONTENT_UNDECODABLE = "content_undecodable"
#: A cycle was detected while walking nested form XObjects.
RESOURCE_CYCLE = "resource_cycle"


class ImageInventoryError(PdfReadError):
    """One or more image resource references could not be accounted for.

    Raised by the ``strict=True`` inventory entry points. The individual
    diagnostics are available as :attr:`issues`.
    """

    def __init__(self, issues: Sequence[ImageInventoryIssue]) -> None:
        self.issues = list(issues)
        lines = [
            f"page {issue.page_number}: {issue.kind} at {issue.chain_text}"
            + (f" (reference {issue.reference_text})" if issue.reference else "")
            + f": {issue.message}"
            for issue in self.issues
        ]
        super().__init__("Image inventory has unresolvable references:\n" + "\n".join(lines))


@dataclass(frozen=True)
class ImageIdentity:
    """Stable attribution of one image resource within a PDF document."""

    page_number: int
    page_reference: tuple[int, int] | None
    #: Keys from the effective /Resources dictionary to the image name,
    #: e.g. ``("/XObject", "/Im0")`` or
    #: ``("/XObject", "/Fm0", "/Resources", "/XObject", "/Image1")``.
    chain: tuple[str, ...]
    name: str
    object_reference: tuple[int, int] | None
    is_inline: bool = False
    #: True when the /Resources dictionary was inherited from a page-tree ancestor.
    inherited: bool = False

    @property
    def chain_text(self) -> str:
        return "".join(self.chain) if self.chain else self.name

    @property
    def reference_text(self) -> str:
        if self.object_reference is None:
            return "<inline>"
        number, generation = self.object_reference
        return f"{number} {generation} R"

    def stable_key(self) -> tuple[Any, ...]:
        """Identity used to reconcile per-page and whole-document results."""
        return (
            self.page_number,
            self.chain,
            self.object_reference,
            self.is_inline,
        )


@dataclass
class ImageInventoryEntry:
    """One image whose attribution and content are both determinable."""

    identity: ImageIdentity
    digest: str
    digest_algorithm: str = DIGEST_ALGORITHM
    data_length: int | None = None
    is_displayed: bool = False
    #: The lazy :class:`~pypdf._page.ImageFile`; its decoded cache is cleared
    #: after the digest is computed, so retaining the entry stays cheap.
    image_file: Any = field(default=None, repr=False, compare=False)

    @property
    def page_number(self) -> int:
        return self.identity.page_number

    @property
    def name(self) -> str:
        return self.identity.name

    @property
    def chain(self) -> tuple[str, ...]:
        return self.identity.chain

    @property
    def object_reference(self) -> tuple[int, int] | None:
        return self.identity.object_reference

    def stable_key(self) -> tuple[Any, ...]:
        return self.identity.stable_key()

    def load(self) -> Any:
        """Return the lazy :class:`ImageFile` for downloading/decoding."""
        return self.image_file


@dataclass(frozen=True)
class ImageInventoryIssue:
    """A resource that could not be counted, with its exact page reference."""

    page_number: int
    page_reference: tuple[int, int] | None
    name: str
    chain: tuple[str, ...]
    kind: str
    message: str
    reference: tuple[int, int] | None = None
    cause: str | None = None

    @property
    def chain_text(self) -> str:
        return "".join(self.chain) if self.chain else self.name

    @property
    def reference_text(self) -> str:
        if self.reference is None:
            return ""
        number, generation = self.reference
        return f"{number} {generation} R"


@dataclass
class ImageInventoryReport:
    """Result of inventorying one page or a whole document."""

    page_number: int | None = None
    entries: list[ImageInventoryEntry] = field(default_factory=list)
    issues: list[ImageInventoryIssue] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.entries)

    def __iter__(self) -> Iterator[ImageInventoryEntry]:
        return iter(self.entries)

    def __bool__(self) -> bool:
        return bool(self.entries)

    @property
    def ok(self) -> bool:
        return not self.issues

    def entries_for_page(self, page_number: int) -> list[ImageInventoryEntry]:
        return [entry for entry in self.entries if entry.page_number == page_number]

    def issues_for_page(self, page_number: int) -> list[ImageInventoryIssue]:
        return [issue for issue in self.issues if issue.page_number == page_number]

    def digest_map(self) -> dict[tuple[Any, ...], str]:
        """Map :meth:`ImageInventoryEntry.stable_key` to its content digest."""
        return {entry.stable_key(): entry.digest for entry in self.entries}

    def raise_if_issues(self) -> None:
        if self.issues:
            raise ImageInventoryError(self.issues)


@dataclass
class _ImageDescriptor:
    """A structurally reachable image resource before content verification."""

    name: str
    chain: tuple[str, ...]
    image_id: str | list[str]
    object_reference: tuple[int, int] | None
    is_inline: bool = False
    inherited: bool = False
    inline_image_file: Any = None


def _reference_id(value: Any) -> tuple[int, int] | None:
    if isinstance(value, IndirectObject):
        return (value.idnum, value.generation)
    indirect_reference = getattr(value, "indirect_reference", None)
    if isinstance(indirect_reference, IndirectObject):
        return (indirect_reference.idnum, indirect_reference.generation)
    return None


def _resolve_reference(
    raw: Any,
) -> tuple[Any, Exception | None, list[str]]:
    """Resolve a stored dictionary value without auto-resolving the container.

    Returns the resolved object, the exception (if resolution failed) and any
    parser-recovery warnings emitted while reading the object.
    """
    warnings: list[str] = []
    token = _warning_sink.set(warnings)
    try:
        if isinstance(raw, IndirectObject):
            try:
                obj = raw.get_object()
            except Exception as exc:
                return None, exc, warnings
            if obj is None:
                return None, PdfReadError(f"Indirect object {raw.idnum} {raw.generation} R is not defined"), warnings
            return obj, None, warnings
        getter = getattr(raw, "get_object", None)
        if callable(getter):
            try:
                return getter(), None, warnings
            except Exception as exc:
                return None, exc, warnings
        return raw, None, warnings
    finally:
        _warning_sink.reset(token)


def _page_reference(page: Any) -> tuple[int, int] | None:
    return _reference_id(getattr(page, "indirect_reference", None))


def _page_owns_resources(page: Any) -> bool:
    """Whether the page object itself carries /Resources (vs. inheriting it)."""
    page_ref = getattr(page, "indirect_reference", None)
    if isinstance(page_ref, IndirectObject):
        with contextlib.suppress(Exception):
            original = page_ref.get_object()
            if isinstance(original, DictionaryObject):
                return PageAttributes.RESOURCES in original
    return PageAttributes.RESOURCES in page


def _resolve_effective_resources(
    page: Any,
    *,
    page_number: int,
    page_reference: tuple[int, int] | None,
) -> tuple[DictionaryObject | None, bool, ImageInventoryIssue | None]:
    """Return the effective /Resources dict, the inherited flag and an issue.

    The walk follows /Parent like :meth:`DictionaryObject.get_inherited` but
    keeps the raw reference so a broken /Resources entry can be localized.
    """
    inherited = not _page_owns_resources(page)
    current: Any = page
    visited: set[int] = set()
    while True:
        if id(current) in visited:
            return (
                None,
                inherited,
                ImageInventoryIssue(
                    page_number=page_number,
                    page_reference=page_reference,
                    name=PageAttributes.RESOURCES,
                    chain=(PageAttributes.RESOURCES,),
                    kind=RESOURCE_CYCLE,
                    message="Cycle detected in the /Parent hierarchy while resolving /Resources",
                ),
            )
        visited.add(id(current))

        if isinstance(current, DictionaryObject) and PageAttributes.RESOURCES in current:
            raw_resources = current.raw_get(PageAttributes.RESOURCES)
            reference = _reference_id(raw_resources)
            resources, error, parse_warnings = _resolve_reference(raw_resources)
            if error is not None or resources is None:
                return (
                    None,
                    inherited,
                    ImageInventoryIssue(
                        page_number=page_number,
                        page_reference=page_reference,
                        name=PageAttributes.RESOURCES,
                        chain=(PageAttributes.RESOURCES,),
                        kind=RESOURCES_UNREADABLE,
                        message="The page /Resources reference cannot be read",
                        reference=reference,
                        cause=f"{type(error).__name__}: {error}" if error else "resolved to null",
                    ),
                )
            if not isinstance(resources, DictionaryObject):
                return (
                    None,
                    inherited,
                    ImageInventoryIssue(
                        page_number=page_number,
                        page_reference=page_reference,
                        name=PageAttributes.RESOURCES,
                        chain=(PageAttributes.RESOURCES,),
                        kind=RESOURCES_UNREADABLE,
                        message=("Page /Resources is not a dictionary: " f"{type(resources).__name__}"),
                        reference=reference,
                    ),
                )
            if parse_warnings:
                # The parser recovered from truncated/malformed bytes; the
                # resulting dictionary cannot be trusted as complete attribution.
                return (
                    None,
                    inherited,
                    ImageInventoryIssue(
                        page_number=page_number,
                        page_reference=page_reference,
                        name=PageAttributes.RESOURCES,
                        chain=(PageAttributes.RESOURCES,),
                        kind=RESOURCES_UNREADABLE,
                        message=("Page /Resources is only partially readable " "(parser recovery warnings)"),
                        reference=reference,
                        cause="; ".join(parse_warnings[-3:]),
                    ),
                )
            return resources, inherited, None

        parent_raw = dict.get(current, PageAttributes.PARENT) if isinstance(current, dict) else None
        if parent_raw is None:
            return None, inherited, None
        parent, error, _warnings = _resolve_reference(parent_raw)
        if error is not None or not isinstance(parent, DictionaryObject):
            # No usable ancestor resources; the page may still have inline images.
            return None, inherited, None
        current = parent


def _walk_xobjects(
    resources: DictionaryObject,
    *,
    page_number: int,
    page_reference: tuple[int, int] | None,
    inherited: bool,
    path_prefix: tuple[str, ...],
    image_id_prefix: list[str],
    visited_forms: set[tuple[int, int] | int],
) -> tuple[list[_ImageDescriptor], list[ImageInventoryIssue]]:
    descriptors: list[_ImageDescriptor] = []
    issues: list[ImageInventoryIssue] = []

    if Resources.XOBJECT not in resources:
        return descriptors, issues

    raw_xobject = resources.raw_get(Resources.XOBJECT)
    xobject_reference = _reference_id(raw_xobject)
    xobject, error, xo_warnings = _resolve_reference(raw_xobject)
    xobject_chain = (*path_prefix, Resources.XOBJECT)
    if error is not None or xobject is None:
        issues.append(
            ImageInventoryIssue(
                page_number=page_number,
                page_reference=page_reference,
                name=Resources.XOBJECT,
                chain=xobject_chain,
                kind=XOBJECT_UNREADABLE,
                message="The /XObject resource dictionary cannot be read",
                reference=xobject_reference,
                cause=f"{type(error).__name__}: {error}" if error else "resolved to null",
            )
        )
        return descriptors, issues
    if not isinstance(xobject, DictionaryObject):
        issues.append(
            ImageInventoryIssue(
                page_number=page_number,
                page_reference=page_reference,
                name=Resources.XOBJECT,
                chain=xobject_chain,
                kind=XOBJECT_UNREADABLE,
                message=f"/XObject resources are not a dictionary: {type(xobject).__name__}",
                reference=xobject_reference,
            )
        )
        return descriptors, issues
    if xo_warnings:
        issues.append(
            ImageInventoryIssue(
                page_number=page_number,
                page_reference=page_reference,
                name=Resources.XOBJECT,
                chain=xobject_chain,
                kind=XOBJECT_UNREADABLE,
                message="/XObject dictionary is only partially readable " "(parser recovery warnings)",
                reference=xobject_reference,
                cause="; ".join(xo_warnings[-3:]),
            )
        )
        return descriptors, issues

    for key in xobject:
        name = str(key)
        chain = (*xobject_chain, name)
        raw_entry = xobject.raw_get(key)
        entry_reference = _reference_id(raw_entry)
        entry, error, _entry_warnings = _resolve_reference(raw_entry)

        if error is not None or entry is None:
            issues.append(
                ImageInventoryIssue(
                    page_number=page_number,
                    page_reference=page_reference,
                    name=name,
                    chain=chain,
                    kind=REFERENCE_UNRESOLVED,
                    message="The XObject reference cannot be resolved to an object",
                    reference=entry_reference,
                    cause=f"{type(error).__name__}: {error}" if error else "object is null",
                )
            )
            continue

        if not isinstance(entry, StreamObject):
            issues.append(
                ImageInventoryIssue(
                    page_number=page_number,
                    page_reference=page_reference,
                    name=name,
                    chain=chain,
                    kind=NOT_AN_IMAGE,
                    message=("XObject entry is not a stream " f"({type(entry).__name__})"),
                    reference=entry_reference,
                )
            )
            continue

        subtype = entry.get(ImageAttributes.SUBTYPE, "")
        if subtype == "/Image":
            image_id: str | list[str] = name if not image_id_prefix else [*image_id_prefix, name]
            descriptors.append(
                _ImageDescriptor(
                    name=name,
                    chain=chain,
                    image_id=image_id,
                    object_reference=entry_reference,
                    inherited=inherited and not path_prefix,
                )
            )
            continue

        if subtype == "/Form":
            form_key = entry_reference or id(entry)
            if form_key in visited_forms:
                issues.append(
                    ImageInventoryIssue(
                        page_number=page_number,
                        page_reference=page_reference,
                        name=name,
                        chain=chain,
                        kind=RESOURCE_CYCLE,
                        message="Cycle detected in nested form XObject resources",
                        reference=entry_reference,
                    )
                )
                continue
            visited_forms.add(form_key)
            form_resources = entry.get(PageAttributes.RESOURCES)
            if is_null_or_none(form_resources):
                continue
            form_resources = form_resources.get_object()
            if not isinstance(form_resources, DictionaryObject):
                issues.append(
                    ImageInventoryIssue(
                        page_number=page_number,
                        page_reference=page_reference,
                        name=name,
                        chain=(*chain, PageAttributes.RESOURCES),
                        kind=RESOURCES_UNREADABLE,
                        message="Form /Resources are not a dictionary",
                        reference=entry_reference,
                    )
                )
                continue
            nested_descriptors, nested_issues = _walk_xobjects(
                form_resources,
                page_number=page_number,
                page_reference=page_reference,
                inherited=False,
                path_prefix=(*chain, PageAttributes.RESOURCES),
                image_id_prefix=[*image_id_prefix, name],
                visited_forms=visited_forms,
            )
            descriptors.extend(nested_descriptors)
            issues.extend(nested_issues)
            continue

        if subtype == "/PS":
            # Legacy PostScript XObject: a valid resource but not an image.
            continue

        issues.append(
            ImageInventoryIssue(
                page_number=page_number,
                page_reference=page_reference,
                name=name,
                chain=chain,
                kind=NOT_AN_IMAGE,
                message=("XObject reference does not identify an image or form " f"(/Subtype={subtype!r})"),
                reference=entry_reference,
            )
        )

    return descriptors, issues


def _inline_descriptors(page: Any) -> list[_ImageDescriptor]:
    cache = getattr(page, "_content_stream_images", None)
    if cache is None:
        with contextlib.suppress(Exception):
            cache = page._parse_images_from_content_stream()
            # Cache on the page exactly like PageObject._get_ids_image does, so
            # ImageFile.is_displayed and later page.images queries share it.
            with contextlib.suppress(Exception):
                page._content_stream_images = cache
    if not cache:
        return []
    descriptors: list[_ImageDescriptor] = []
    for name, image_file in cache.items():
        if image_file is None or not getattr(image_file, "is_inline", False):
            # Do-referenced placeholders are handled through /XObject.
            continue
        descriptors.append(
            _ImageDescriptor(
                name=name,
                chain=("/Contents", name),
                image_id=name,
                object_reference=None,
                is_inline=True,
                inline_image_file=image_file,
            )
        )
    return descriptors


def inventory_page_images(
    page: Any,
    *,
    page_number: int | None = None,
    verify_content: bool = True,
    digest_algorithm: str = DIGEST_ALGORITHM,
    strict: bool = False,
    release_cached_objects: bool = False,
) -> ImageInventoryReport:
    """Inventory the images of one :class:`~pypdf._page.PageObject`.

    Args:
        page: The page to inventory.
        page_number: Stable zero-based page-tree position. If omitted it is
            read from ``page.page_number``.
        verify_content: Decode/hash every reachable image; images whose
            content cannot be determined are reported as issues and excluded.
        digest_algorithm: Hash algorithm used for the content summary.
        strict: Raise :class:`ImageInventoryError` if any reference is broken.
        release_cached_objects: Drop resolved image objects from the reader's
            object cache after summarizing. Useful for one-pass document
            inventories of large files; re-resolution stays correct.

    Returns:
        An :class:`ImageInventoryReport` with countable entries and issues.
    """
    if page_number is None:
        with contextlib.suppress(Exception):
            page_number = page.page_number
    if page_number is None:
        page_number = -1

    page_reference = _page_reference(page)
    report = ImageInventoryReport(page_number=page_number)

    with _pypdf_warning_capture():
        resources, inherited, resource_issue = _resolve_effective_resources(
            page,
            page_number=page_number,
            page_reference=page_reference,
        )
        if resource_issue is not None:
            report.issues.append(resource_issue)

        descriptors: list[_ImageDescriptor] = []
        if resources is not None:
            descriptors, issues = _walk_xobjects(
                resources,
                page_number=page_number,
                page_reference=page_reference,
                inherited=inherited,
                path_prefix=(),
                image_id_prefix=[],
                visited_forms=set(),
            )
            report.issues.extend(issues)
        descriptors.extend(_inline_descriptors(page))

    reader = getattr(page, "pdf", None)
    resolved_objects = getattr(reader, "resolved_objects", None)

    for descriptor in descriptors:
        image_file = descriptor.inline_image_file
        if image_file is None:
            try:
                image_file = page._get_image(descriptor.image_id)
            except Exception as exc:
                report.issues.append(
                    ImageInventoryIssue(
                        page_number=page_number,
                        page_reference=page_reference,
                        name=descriptor.name,
                        chain=descriptor.chain,
                        kind=NOT_AN_IMAGE,
                        message="The resource cannot be opened as an image",
                        reference=descriptor.object_reference,
                        cause=f"{type(exc).__name__}: {exc}",
                    )
                )
                continue

        digest: str | None = None
        data_length: int | None = None
        if verify_content:
            try:
                data = image_file.data
                if data is None:
                    raise PdfReadError("Image data is unavailable")
                digest = hashlib.new(digest_algorithm, data).hexdigest()
                data_length = len(data)
            except Exception as exc:
                report.issues.append(
                    ImageInventoryIssue(
                        page_number=page_number,
                        page_reference=page_reference,
                        name=descriptor.name,
                        chain=descriptor.chain,
                        kind=CONTENT_UNDECODABLE,
                        message="Image content could not be determined",
                        reference=descriptor.object_reference,
                        cause=f"{type(exc).__name__}: {exc}",
                    )
                )
                continue
            finally:
                # Release the decoded/encoded cache carried by this transient
                # ImageFile; the entry keeps the lazy handle for later download.
                with contextlib.suppress(Exception):
                    image_file._image_data = None

        identity = ImageIdentity(
            page_number=page_number,
            page_reference=page_reference,
            chain=descriptor.chain,
            name=descriptor.name,
            object_reference=descriptor.object_reference
            or _reference_id(getattr(image_file, "_indirect_reference", None)),
            is_inline=descriptor.is_inline,
            inherited=descriptor.inherited,
        )
        report.entries.append(
            ImageInventoryEntry(
                identity=identity,
                digest=digest or "",
                digest_algorithm=digest_algorithm,
                data_length=data_length,
                is_displayed=bool(getattr(image_file, "is_displayed", False)),
                image_file=image_file,
            )
        )

        if release_cached_objects and descriptor.object_reference is not None and isinstance(resolved_objects, dict):
            # PdfReader.resolved_objects is keyed by (generation, idnum).
            object_number, generation = descriptor.object_reference
            resolved_objects.pop((generation, object_number), None)

    if strict and report.issues:
        raise ImageInventoryError(report.issues)
    return report


def iter_page_image_inventories(
    reader: Any,
    *,
    verify_content: bool = True,
    digest_algorithm: str = DIGEST_ALGORITHM,
    strict: bool = False,
    release_cached_objects: bool = True,
) -> Iterator[ImageInventoryReport]:
    """Yield one :class:`ImageInventoryReport` per page in tree order."""
    for page_number, page in enumerate(reader.pages):
        yield inventory_page_images(
            page,
            page_number=page_number,
            verify_content=verify_content,
            digest_algorithm=digest_algorithm,
            strict=strict,
            release_cached_objects=release_cached_objects,
        )


def inventory_document_images(
    reader: Any,
    *,
    verify_content: bool = True,
    digest_algorithm: str = DIGEST_ALGORITHM,
    strict: bool = False,
    release_cached_objects: bool = True,
) -> ImageInventoryReport:
    """Inventory every page of a :class:`~pypdf.PdfReader`/``PdfWriter``.

    This uses the exact same per-page core as
    :meth:`PageObject.image_inventory`, so summaries and attribution for a
    resource are identical whether it is queried per page or in the full
    document inventory. Pages are walked in stable page-tree order; the result
    is independent of the order in which pages are later opened.
    """
    report = ImageInventoryReport(page_number=None)
    for page_report in iter_page_image_inventories(
        reader,
        verify_content=verify_content,
        digest_algorithm=digest_algorithm,
        strict=False,
        release_cached_objects=release_cached_objects,
    ):
        report.entries.extend(page_report.entries)
        report.issues.extend(page_report.issues)
    if strict and report.issues:
        raise ImageInventoryError(report.issues)
    return report
