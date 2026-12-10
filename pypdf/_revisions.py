"""Revision-aware accounting for incremental PDF files.

A PDF archive may append complete revisions to an existing file.  This module
holds the value objects that describe those revisions and the state of the
individual objects across them.  Parsing lives in :mod:`pypdf._reader`.

Three states are deliberately kept apart:

* an object is part of the newest *complete* revision,
* an object was explicitly freed (deleted) by a complete revision,
* an object only occurs in a newer revision whose write was interrupted.

A definition from an older complete revision stays readable as an old view,
but it is never reported as the current definition.
"""

from __future__ import annotations

import enum
from collections.abc import Callable, Mapping


class ObjectStatus(enum.Enum):
    """State of an indirect object in the file's revision chain."""

    CURRENT = "current"
    """The newest complete revision defines this object."""
    CURRENT_WITH_INCOMPLETE_UPDATE = "current_with_incomplete_update"
    """The newest complete revision defines the object, and the interrupted
    trailing revision contains another definition of the same object number."""
    SUPERSEDED = "superseded"
    """An older complete revision defines the object and a newer complete
    revision replaced it.  The old definition stays readable through
    :meth:`PdfReader.get_object_in_revision`."""
    DELETED = "deleted"
    """A complete revision explicitly marked the object as free."""
    INCOMPLETE = "incomplete"
    """The object number only occurs in an interrupted trailing revision."""
    MISSING = "missing"
    """No revision defines the object number."""


class Revision:
    """One complete revision, oldest first.

    ``page_count`` and ``attachments`` are evaluated lazily: reading the
    summaries of a large archive must not duplicate its whole content in
    memory.  Access them only for the revisions a report actually needs.
    """

    __slots__ = (
        "_attachment_loader",
        "_attachments",
        "_page_count",
        "_page_loader",
        "end_offset",
        "number",
        "start_offset",
        "startxref",
    )

    def __init__(
        self,
        number: int,
        startxref: int,
        start_offset: int,
        end_offset: int,
        *,
        page_loader: Callable[[], int] | None = None,
        attachment_loader: Callable[[], Mapping[str, tuple[str, ...]]] | None = None,
    ) -> None:
        self.number = number
        self.startxref = startxref
        self.start_offset = start_offset
        self.end_offset = end_offset
        self._page_loader = page_loader
        self._attachment_loader = attachment_loader
        self._page_count: int | None = None
        self._attachments: Mapping[str, tuple[str, ...]] | None = None

    @property
    def is_complete(self) -> bool:
        """Complete revisions are the only ones listed in a report."""
        return True

    @property
    def page_count(self) -> int | None:
        """Number of pages in this revision, or ``None`` without a loader."""
        if self._page_count is None and self._page_loader is not None:
            self._page_count = self._page_loader()
        return self._page_count

    @property
    def attachments(self) -> Mapping[str, tuple[str, ...]]:
        """Attachment names mapped to SHA-256 digests of their contents.

        A name can occur more than once, hence the tuple of digests.
        """
        if self._attachments is None:
            if self._attachment_loader is None:
                self._attachments = {}
            else:
                self._attachments = self._attachment_loader()
        return self._attachments

    def __repr__(self) -> str:
        return (
            f"Revision(number={self.number!r}, startxref={self.startxref!r}, "
            f"start_offset={self.start_offset!r}, end_offset={self.end_offset!r})"
        )


class IncompleteRevision:
    """A trailing revision attempt that ended before it was complete."""

    __slots__ = ("end_offset", "failure_offset", "number", "reason", "start_offset")

    def __init__(
        self,
        number: int,
        start_offset: int,
        end_offset: int,
        failure_offset: int,
        reason: str,
    ) -> None:
        self.number = number
        """Tentative revision number of the interrupted write."""
        self.start_offset = start_offset
        """First byte that belongs to the interrupted revision."""
        self.end_offset = end_offset
        """End of the file (exclusive); the write stopped here."""
        self.failure_offset = failure_offset
        """First byte of the interrupted revision's structure.

        Computed once while reading, so it does not depend on the order of
        later object queries.
        """
        self.reason = reason
        """Description of the stage that was cut short."""

    @property
    def is_complete(self) -> bool:
        """An incomplete revision is never complete."""
        return False

    def __repr__(self) -> str:
        return (
            f"IncompleteRevision(number={self.number!r}, start_offset={self.start_offset!r}, "
            f"end_offset={self.end_offset!r}, failure_offset={self.failure_offset!r}, "
            f"reason={self.reason!r})"
        )


class SupersededObject:
    """A definition that only older complete revisions still contain."""

    __slots__ = ("generation", "number", "revision")

    def __init__(self, number: int, generation: int, revision: int) -> None:
        self.number = number
        self.generation = generation
        self.revision = revision
        """Revision that contains the superseded definition."""

    def __repr__(self) -> str:
        return (
            f"SupersededObject(number={self.number!r}, generation={self.generation!r}, "
            f"revision={self.revision!r})"
        )


class RevisionReport:
    """Result of :meth:`PdfReader.revision_report`."""

    __slots__ = (
        "_current_keys",
        "_historical_keys",
        "current_objects",
        "current_revision",
        "explicitly_deleted",
        "historical_objects",
        "incomplete",
        "incomplete_objects",
        "recovered_objects",
        "revisions",
        "superseded",
    )

    def __init__(
        self,
        *,
        revisions: tuple[Revision, ...],
        incomplete: tuple[IncompleteRevision, ...],
        current_revision: int,
        explicitly_deleted: Mapping[int, tuple[int, ...]],
        superseded: tuple[SupersededObject, ...],
        incomplete_objects: tuple[int, ...],
        recovered_objects: tuple[tuple[int, int], ...],
        current_objects: tuple[tuple[int, int], ...],
        historical_objects: tuple[tuple[int, int], ...],
    ) -> None:
        self.revisions = revisions
        self.incomplete = incomplete
        self.current_revision = current_revision
        self.explicitly_deleted = explicitly_deleted
        self.superseded = superseded
        self.incomplete_objects = incomplete_objects
        self.recovered_objects = recovered_objects
        self.current_objects = current_objects
        self.historical_objects = historical_objects
        self._current_keys = frozenset(current_objects)
        self._historical_keys = frozenset(historical_objects)

    @property
    def is_complete(self) -> bool:
        """Whether the file ends with a complete revision."""
        return not self.incomplete

    @property
    def has_incomplete_tail(self) -> bool:
        """Alias of ``not is_complete`` for readability."""
        return bool(self.incomplete)

    def object_status(self, number: int, generation: int = 0) -> ObjectStatus:
        """Return the state of object ``number`` at ``generation``.

        The result is derived from structural revision data only.  It does not
        depend on whether or how often the object has been queried.
        """
        key = (number, generation)
        if key in self._current_keys:
            if number in self.incomplete_objects:
                return ObjectStatus.CURRENT_WITH_INCOMPLETE_UPDATE
            return ObjectStatus.CURRENT
        deleted_generations = self.explicitly_deleted.get(number)
        if deleted_generations is not None and generation <= max(deleted_generations):
            # A free entry names the next generation; the freed one and all
            # older ones are deleted.
            return ObjectStatus.DELETED
        if number in self.incomplete_objects:
            return ObjectStatus.INCOMPLETE
        if key in self._historical_keys:
            return ObjectStatus.SUPERSEDED
        return ObjectStatus.MISSING

    def summary(self) -> str:
        """Return a compact, deterministic one-line summary."""
        parts = [
            f"revisions={len(self.revisions)}",
            f"current={self.current_revision}",
        ]
        if self.incomplete:
            item = self.incomplete[0]
            parts.append(f"incomplete_revision={item.number}")
            parts.append(f"failure_offset={item.failure_offset}")
            parts.append(f"reason={item.reason!r}")
        else:
            parts.append("complete=True")
        if self.explicitly_deleted:
            parts.append(
                "deleted="
                + ",".join(
                    f"{number}:{min(generations)}"
                    for number, generations in sorted(self.explicitly_deleted.items())
                )
            )
        if self.superseded:
            parts.append(f"superseded={len(self.superseded)}")
        if self.incomplete_objects:
            parts.append("incomplete_objects=" + ",".join(map(str, self.incomplete_objects)))
        return " ".join(parts)

    def __repr__(self) -> str:
        return f"RevisionReport({self.summary()})"
