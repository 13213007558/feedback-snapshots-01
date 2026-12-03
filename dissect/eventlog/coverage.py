"""Verifiable physical coverage for read-only EVT and EVTX traversal.

Two collections can return the same number of records while covering very
different parts of the original file: one may have read every record and filtered
most of them away, the other may have stopped early after the reader left.
:class:`CoverageReport` answers that question in physical terms, per file offset:

* ``examined_ranges`` -- bytes that were actually read and parsed;
* ``filtered_ranges`` -- examined records dropped by a filter;
* ``rejected_ranges`` -- examined bytes that could not be used (malformed
  records or chunks);
* ``pending_ranges`` -- source bytes that were never examined;
* ``last_position`` -- end offset of the last examined record;
* ``last_confirmed_offset`` -- end offset of the last accepted record;
* ``resume_offset`` -- offset at which traversal would continue.

Records are identified by physical offsets rather than by record number, so a
record number wrapping around or an EVTX chunk ending does not remove already
examined positions from the report.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Sequence

EXAMINED = "examined"
FILTERED = "filtered"
REJECTED = "rejected"
ACCEPTED = "accepted"
METADATA = "metadata"
REJECTED_BYTES = "rejected-bytes"

_OUTCOMES = (ACCEPTED, FILTERED, REJECTED)
_NON_RECORD_OUTCOMES = (METADATA, REJECTED_BYTES)


@dataclass(frozen=True, order=True)
class OffsetRange:
    """A half-open byte range ``[start, end)`` in the original source file."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0:
            raise ValueError(f"Negative range start: {self.start}")
        if self.end < self.start:
            raise ValueError(f"Range end {self.end} precedes start {self.start}")

    @property
    def length(self) -> int:
        return self.end - self.start

    def __contains__(self, offset: int) -> bool:
        return self.start <= offset < self.end

    def __str__(self) -> str:
        return f"0x{self.start:x}-0x{self.end:x}"


def _coerce_range(value: OffsetRange | tuple[int, int] | Sequence[int]) -> OffsetRange:
    if isinstance(value, OffsetRange):
        return value
    start, end = value
    return OffsetRange(int(start), int(end))


def merge_ranges(ranges: Iterable[OffsetRange | tuple[int, int]]) -> tuple[OffsetRange, ...]:
    """Sort and coalesce overlapping or adjacent ranges."""
    ordered = sorted(_coerce_range(value) for value in ranges)
    merged: list[OffsetRange] = []
    for current in ordered:
        if current.length == 0:
            continue
        if merged and current.start <= merged[-1].end:
            if current.end > merged[-1].end:
                merged[-1] = OffsetRange(merged[-1].start, current.end)
            continue
        merged.append(current)
    return tuple(merged)


def subtract_ranges(
    domains: Iterable[OffsetRange | tuple[int, int]], covered: Iterable[OffsetRange | tuple[int, int]]
) -> tuple[OffsetRange, ...]:
    """Return the parts of ``domains`` not covered by ``covered``."""
    remaining: list[OffsetRange] = []
    coverage = merge_ranges(covered)
    for domain in merge_ranges(domains):
        cursor = domain.start
        for block in coverage:
            if block.end <= cursor:
                continue
            if block.start >= domain.end:
                break
            if block.start > cursor:
                remaining.append(OffsetRange(cursor, min(block.start, domain.end)))
            cursor = max(cursor, block.end)
            if cursor >= domain.end:
                break
        if cursor < domain.end:
            remaining.append(OffsetRange(cursor, domain.end))
    return tuple(remaining)


def format_ranges(ranges: Iterable[OffsetRange]) -> str:
    """Format ranges as a compact hexadecimal list, or ``-`` when empty."""
    ordered = tuple(ranges)
    if not ordered:
        return "-"
    return ", ".join(str(value) for value in ordered)


@dataclass(frozen=True)
class CoverageReport:
    """Immutable snapshot of what a traversal actually covered."""

    kind: str
    source_size: int
    domains: tuple[OffsetRange, ...]
    examined_ranges: tuple[OffsetRange, ...]
    filtered_ranges: tuple[OffsetRange, ...]
    rejected_ranges: tuple[OffsetRange, ...]
    pending_ranges: tuple[OffsetRange, ...]
    examined_records: int
    accepted_records: int
    filtered_records: int
    rejected_records: int
    complete: bool
    stop_reason: str | None
    last_position: int | None
    last_accepted_position: int | None
    resume_offset: int | None
    last_record_number: int | None
    physical_wrap: bool
    record_number_wrap: bool

    @property
    def unchecked_ranges(self) -> tuple[OffsetRange, ...]:
        """Alias for :attr:`pending_ranges` (source not examined yet)."""
        return self.pending_ranges

    @property
    def last_confirmed_offset(self) -> int | None:
        """Physical end offset of the last accepted record before a break."""
        if self.last_accepted_position is not None:
            return self.last_accepted_position
        return self.last_position

    @property
    def last_checked_offset(self) -> int | None:
        """Alias for :attr:`last_position`."""
        return self.last_position

    @property
    def examined_bytes(self) -> int:
        return sum(value.length for value in self.examined_ranges)

    @property
    def filtered_bytes(self) -> int:
        return sum(value.length for value in self.filtered_ranges)

    @property
    def rejected_bytes(self) -> int:
        return sum(value.length for value in self.rejected_ranges)

    @property
    def pending_bytes(self) -> int:
        return sum(value.length for value in self.pending_ranges)

    @property
    def domain_bytes(self) -> int:
        return sum(value.length for value in self.domains)

    def is_checked(self, offset: int) -> bool:
        """Whether a physical offset lies inside an examined range."""
        return any(offset in value for value in self.examined_ranges)

    def to_dict(self) -> dict[str, Any]:
        def ranges(values: tuple[OffsetRange, ...]) -> list[list[int]]:
            return [[value.start, value.end] for value in values]

        return {
            "kind": self.kind,
            "source_size": self.source_size,
            "domains": ranges(self.domains),
            "examined_ranges": ranges(self.examined_ranges),
            "filtered_ranges": ranges(self.filtered_ranges),
            "rejected_ranges": ranges(self.rejected_ranges),
            "pending_ranges": ranges(self.pending_ranges),
            "examined_records": self.examined_records,
            "accepted_records": self.accepted_records,
            "filtered_records": self.filtered_records,
            "rejected_records": self.rejected_records,
            "complete": self.complete,
            "stop_reason": self.stop_reason,
            "last_position": self.last_position,
            "last_accepted_position": self.last_accepted_position,
            "resume_offset": self.resume_offset,
            "last_record_number": self.last_record_number,
            "physical_wrap": self.physical_wrap,
            "record_number_wrap": self.record_number_wrap,
        }

    def describe(self) -> str:
        """A multi-line human readable report using hexadecimal offsets."""
        state = "complete" if self.complete else f"stopped ({self.stop_reason or 'early'})"
        last = f"0x{self.last_position:x}" if self.last_position is not None else "-"
        confirmed = f"0x{self.last_confirmed_offset:x}" if self.last_confirmed_offset is not None else "-"
        resume = f"0x{self.resume_offset:x}" if self.resume_offset is not None else "-"
        flags = []
        if self.physical_wrap:
            flags.append("physical-wrap")
        if self.record_number_wrap:
            flags.append("record-number-wrap")
        flag_text = f" [{', '.join(flags)}]" if flags else ""
        return "\n".join(
            [
                f"{self.kind} coverage: {state}{flag_text}",
                f"  examined: {format_ranges(self.examined_ranges)}",
                f"  filtered: {format_ranges(self.filtered_ranges)}",
                f"  rejected: {format_ranges(self.rejected_ranges)}",
                f"  unchecked: {format_ranges(self.pending_ranges)}",
                f"  last examined offset: {last}, last confirmed offset: {confirmed} (resume at {resume})",
                f"  records: examined={self.examined_records} accepted={self.accepted_records} "
                f"filtered={self.filtered_records} rejected={self.rejected_records}",
            ]
        )

    def __str__(self) -> str:
        return self.describe()


@dataclass
class CoverageTracker:
    """Accumulates physical coverage while a parser walks a source."""

    kind: str
    source_size: int
    domains: list[OffsetRange] = field(default_factory=list)
    examined: list[OffsetRange] = field(default_factory=list)
    filtered: list[OffsetRange] = field(default_factory=list)
    rejected: list[OffsetRange] = field(default_factory=list)
    examined_records: int = 0
    accepted_records: int = 0
    filtered_records: int = 0
    rejected_records: int = 0
    complete: bool = False
    stop_reason: str | None = None
    last_position: int | None = None
    last_accepted_position: int | None = None
    resume_offset: int | None = None
    last_record_number: int | None = None
    record_number_wrap: bool = False
    physical_wrap: bool = False
    _last_number: int | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        self.domains = [value for value in map(_coerce_range, self.domains)]

    def add_domain(self, start: int, end: int) -> None:
        if end > start:
            self.domains.append(OffsetRange(start, end))

    def note_record(
        self,
        ranges: Iterable[OffsetRange | tuple[int, int]],
        outcome: str = ACCEPTED,
        record_number: int | None = None,
        next_offset: int | None = None,
    ) -> None:
        """Record that one logical record was examined with the given outcome."""
        if outcome not in _OUTCOMES:
            raise ValueError(f"Unknown record outcome: {outcome!r}")

        coerced = [_coerce_range(value) for value in ranges]
        self.examined.extend(coerced)
        if outcome == FILTERED:
            self.filtered.extend(coerced)
            self.filtered_records += 1
        elif outcome == REJECTED:
            self.rejected.extend(coerced)
            self.rejected_records += 1
        else:
            self.accepted_records += 1
        self.examined_records += 1

        if next_offset is not None:
            self.resume_offset = next_offset
        if coerced:
            end = max(value.end for value in coerced)
            self.last_position = end
            if outcome == ACCEPTED:
                self.last_accepted_position = end

        if record_number is not None:
            number = int(record_number)
            if self._last_number is not None and number < self._last_number:
                self.record_number_wrap = True
            self._last_number = number
            self.last_record_number = number

    def note_examined_bytes(self, ranges: Iterable[OffsetRange | tuple[int, int]], *, rejected: bool = False) -> None:
        """Record non-record bytes (for example an unusable chunk) as examined."""
        coerced = [_coerce_range(value) for value in ranges]
        self.examined.extend(coerced)
        if rejected:
            self.rejected.extend(coerced)
        if coerced:
            end = max(value.end for value in coerced)
            if self.last_position is None or end > self.last_position:
                self.last_position = end

    def finish(self, *, complete: bool, stop_reason: str | None = None) -> None:
        self.complete = complete
        self.stop_reason = None if complete else (stop_reason or "early")

    def report(self) -> CoverageReport:
        domains = merge_ranges(self.domains)
        examined = merge_ranges(self.examined)
        pending = subtract_ranges(domains, examined)
        return CoverageReport(
            kind=self.kind,
            source_size=self.source_size,
            domains=domains,
            examined_ranges=examined,
            filtered_ranges=merge_ranges(self.filtered),
            rejected_ranges=merge_ranges(self.rejected),
            pending_ranges=pending,
            examined_records=self.examined_records,
            accepted_records=self.accepted_records,
            filtered_records=self.filtered_records,
            rejected_records=self.rejected_records,
            complete=self.complete,
            stop_reason=self.stop_reason,
            last_position=self.last_position,
            last_accepted_position=self.last_accepted_position,
            resume_offset=self.resume_offset,
            last_record_number=self.last_record_number,
            physical_wrap=self.physical_wrap,
            record_number_wrap=self.record_number_wrap,
        )


@runtime_checkable
class PositionedRecord(Protocol):
    """Protocol implemented by the parser-specific positioned record types."""

    record: Any
    record_number: int | None
    end_offset: int
    ranges: tuple[OffsetRange, ...]
    outcome: str


class CoverageScan:
    """Iterator over positioned records that keeps a live :class:`CoverageReport`.

    The scan yields the same record objects in the same order as the original
    parser iteration. A caller can stop at any time (``break``, ``islice`` or
    :meth:`close`); the report still shows the last confirmed physical position,
    the ranges dropped by ``predicate`` and the source ranges never examined.
    """

    def __init__(
        self,
        refs: Iterator[PositionedRecord],
        tracker: CoverageTracker,
        *,
        predicate: Callable[[Any], bool] | None = None,
        limit: int | None = None,
        kind: str | None = None,
    ) -> None:
        if limit is not None and limit < 0:
            raise ValueError("limit must be zero or positive")
        if kind is not None and kind != tracker.kind:
            raise ValueError(f"Scan kind {kind!r} does not match tracker kind {tracker.kind!r}")
        self._refs = iter(refs)
        self.tracker = tracker
        self.predicate = predicate
        self.limit = limit
        self._yielded = 0
        self._done = False
        self._limit_hit = False
        self._closed = False

    @property
    def coverage(self) -> CoverageReport:
        return self.tracker.report()

    @property
    def report(self) -> CoverageReport:
        return self.tracker.report()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if not self.tracker.complete:
            self.tracker.finish(complete=False, stop_reason="limit" if self._limit_hit else "closed")
        close = getattr(self._refs, "close", None)
        if callable(close):
            close()

    def finish(self) -> CoverageReport:
        self.close()
        return self.tracker.report()

    def __iter__(self) -> CoverageScan:
        return self

    def __next__(self) -> Any:
        if self._done or (self.limit == 0 and self._yielded == 0):
            self._done = True
            if self.limit == 0 and self._yielded == 0:
                self._limit_hit = True
            if not self.tracker.complete:
                self.tracker.finish(complete=False, stop_reason="limit" if self._limit_hit else "stopped")
            raise StopIteration

        while True:
            try:
                ref = next(self._refs)
            except StopIteration:
                self._done = True
                self.tracker.finish(complete=True)
                raise

            outcome = getattr(ref, "outcome", ACCEPTED)
            if outcome in _NON_RECORD_OUTCOMES:
                self.tracker.note_examined_bytes(ref.ranges, rejected=outcome == REJECTED_BYTES)
                if outcome == REJECTED_BYTES:
                    self.tracker.rejected_records += 1
                continue
            if outcome == REJECTED:
                # A record header was present but its contents were unusable.
                # It still marks a valid resume boundary.
                self.tracker.note_record(ref.ranges, REJECTED, ref.record_number, ref.end_offset)
                continue

            if self.predicate is not None and not self.predicate(ref.record):
                # Still a real record boundary: a later resume from here is valid.
                self.tracker.note_record(ref.ranges, FILTERED, ref.record_number, ref.end_offset)
                continue

            self.tracker.note_record(ref.ranges, ACCEPTED, ref.record_number, ref.end_offset)
            self._yielded += 1
            if self.limit is not None and self._yielded >= self.limit:
                self._done = True
                self._limit_hit = True
                self.tracker.finish(complete=False, stop_reason="limit")
            return ref.record

    def __enter__(self) -> CoverageScan:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
