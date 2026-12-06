from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.util.stream import RunlistStream
from dissect.util.ts import wintimestamp

from dissect.ntfs.c_ntfs import USN_PAGE_SIZE, c_ntfs
from dissect.ntfs.exceptions import Error, UsnJournalGenerationError
from dissect.ntfs.util import segment_reference, ts_to_ns

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import datetime

    from dissect.ntfs.mft import MftRecord
    from dissect.ntfs.ntfs import NTFS


@dataclass(slots=True)
class UsnCursor:
    """A resumable position in an offline USN journal.

    A cursor only advances past records that were fully parsed and delivered. It can be persisted by the
    caller and passed back into :meth:`UsnJrnl.read` for a later collection of the same journal.

    Args:
        source: The identity of the journal this cursor belongs to. Supplied by the caller (for example a
            collection or journal identifier) and verified on every resume; a mismatch raises
            :class:`~dissect.ntfs.exceptions.UsnJournalGenerationError`.
        offset: The byte offset at which reading should resume. Points at the first record that was not yet
            fully confirmed, which may be a partial record at the tail of the previous collection.
        allocated_pages: Page start offsets that were populated (non-sparse) when this cursor was saved. Used
            to detect that pages previously visible have since moved past the retention boundary.
        delivered: The number of records delivered up to :attr:`offset`.
    """

    source: object
    offset: int
    allocated_pages: tuple[int, ...]
    delivered: int = 0

    @property
    def data_start(self) -> int | None:
        """The first populated page offset recorded by this cursor, if any."""
        return self.allocated_pages[0] if self.allocated_pages else None

    def as_dict(self) -> dict[str, object]:
        """Serialize the cursor to a plain dict, suitable for JSON storage."""
        return {
            "source": self.source,
            "offset": self.offset,
            "allocated_pages": list(self.allocated_pages),
            "delivered": self.delivered,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> UsnCursor:
        """Recreate a cursor from a dict previously produced by :meth:`as_dict`."""
        return cls(
            source=data["source"],
            offset=int(data["offset"]),
            allocated_pages=tuple(int(page) for page in data["allocated_pages"]),
            delivered=int(data["delivered"]),
        )


@dataclass(slots=True)
class SparsePage:
    """A fully sparse (zero-filled or unallocated) USN journal page that was skipped.

    A sparse page is coverage metadata only: it never contains a record and must never be counted as a
    record that was actually read.
    """

    offset: int
    size: int = USN_PAGE_SIZE


@dataclass(slots=True)
class SkippedRecord:
    """A record that was encountered but not delivered.

    Args:
        offset: The byte offset at which the record starts.
        length: The byte length of the record when it could be determined, otherwise ``None``.
        version: The record major version, or ``None`` when the header could not be parsed.
        reason: Why the record was not delivered.
    """

    offset: int
    length: int | None
    version: int | None
    reason: str


@dataclass(slots=True)
class RetiredRange:
    """A byte range that was visible when the cursor was saved but has since moved past retention."""

    offset: int
    size: int


@dataclass(slots=True)
class PartialRecord:
    """A record header found at the tail whose bytes were not fully present in the journal."""

    offset: int
    available: int
    version: int | None
    declared_length: int | None


@dataclass(slots=True)
class UsnCoverage:
    """Coverage description of a single :meth:`UsnJrnl.read` pass.

    The lists distinguish what actually happened while scanning:

    * :attr:`sparse_pages` and :attr:`skipped_records` are pages and record slots that were traversed but
      delivered nothing; they are not consumed records.
    * :attr:`retired_ranges` mark data that disappeared because of the retention boundary since the cursor
      was saved.
    * :attr:`partial_tail` is set when the journal ends in the middle of a record; that record is not
      delivered and the cursor stays in front of it.
    """

    sparse_pages: list[SparsePage] = field(default_factory=list)
    skipped_records: list[SkippedRecord] = field(default_factory=list)
    retired_ranges: list[RetiredRange] = field(default_factory=list)
    partial_tail: PartialRecord | None = None

    @property
    def skipped_record_count(self) -> int:
        """Number of record slots that were traversed but not delivered."""
        return len(self.skipped_records)

    @property
    def sparse_page_count(self) -> int:
        """Number of fully sparse pages that were traversed but delivered nothing."""
        return len(self.sparse_pages)


@dataclass(slots=True)
class UsnReadResult:
    """The result of a single :meth:`UsnJrnl.read` pass.

    Args:
        records: The version 2 records that were delivered, in journal order.
        cursor: The cursor to persist for the next collection.
        coverage: Coverage metadata describing everything that was traversed but not delivered.
        complete: Whether the scan reached a clean end of journal without a partial tail record.
    """

    records: list[UsnRecord]
    cursor: UsnCursor
    coverage: UsnCoverage
    complete: bool


class UsnJrnl:
    """Parse the USN journal from a file-like object of the ``$UsnJrnl:$J`` stream.

    Args:
        fh: A file-like object of the $UsnJrnl:$J stream.
        ntfs: An optional :class:`~dissect.ntfs.ntfs.NTFS` class instance, used for resolving file paths.
    """

    def __init__(self, fh: BinaryIO, ntfs: NTFS | None = None):
        self.fh = fh
        self.ntfs = ntfs

    def records(self) -> Iterator[UsnRecord]:
        """Yield all parsed version 2 USN records.

        Only yields version 2 USN records, other record versions are ignored. Sparse (zero-filled) pages and
        unsupported record versions are silently skipped. For resumable reading with coverage reporting use
        :meth:`read` instead.
        """
        fh = self.fh
        offset = 0

        if isinstance(fh, RunlistStream):
            for run_offset, run_size in fh.runlist:
                if run_offset is not None:
                    break

                offset += run_size * fh.block_size

        while True:
            fh.seek(offset)

            if fh.read(4) == b"\x00" * 4:
                # Increment to USN_PAGE_SIZE
                offset += USN_PAGE_SIZE - (offset % USN_PAGE_SIZE)
                continue

            try:
                record = UsnRecord(self, fh, offset)
                if record.header.MajorVersion == 2:
                    yield record
            except EOFError:
                break

            offset += record.record.RecordLength
            if offset % 8:
                offset += -(offset) & (8 - 1)

    def read(self, source: object, cursor: UsnCursor | None = None) -> UsnReadResult:
        """Read the journal with resumable cursors and explicit coverage reporting.

        Unlike :meth:`records`, this method returns everything needed to continue a later collection of the
        same journal. Only fully present version 2 records are delivered; sparse pages, unsupported record
        versions and an unfinished tail record are reported in the :class:`UsnCoverage` instead of being
        silently ignored.

        Args:
            source: The identity of this journal collection. It is stored in the returned cursor and compared
                against a previously saved cursor on resume. A different identity means the journal was
                recreated or the cursor belongs to another source and raises
                :class:`~dissect.ntfs.exceptions.UsnJournalGenerationError`.
            cursor: An optional cursor returned by a previous read of the same journal. When omitted the
                journal is read from the beginning.

        Returns:
            A :class:`UsnReadResult` containing the delivered records, the next cursor and coverage details.
        """
        fh = self.fh
        coverage = UsnCoverage()
        delivered: list[UsnRecord] = []

        journal_size = self._size()
        allocated_pages = self._allocated_pages(journal_size)
        current_data_start = allocated_pages[0] if allocated_pages else journal_size

        if cursor is not None:
            if cursor.source != source:
                raise UsnJournalGenerationError(cursor.source, source)

            # Only pages that were populated before and have since become sparse have crossed the retention
            # boundary. Pages that were already sparse are not reported as retired or as consumed records.
            retired_pages = sorted(set(cursor.allocated_pages) - set(allocated_pages))
            for page_start in retired_pages:
                page_end = min(page_start + USN_PAGE_SIZE, journal_size)
                coverage.retired_ranges.append(RetiredRange(page_start, page_end - page_start))

            offset = max(cursor.offset, current_data_start)
            delivered_count = cursor.delivered
        else:
            offset = 0
            delivered_count = 0

        while offset < journal_size:
            slot_page_start = offset - (offset % USN_PAGE_SIZE)
            slot_page_end = min(slot_page_start + USN_PAGE_SIZE, journal_size)
            page_data = self._read_exact(slot_page_start, slot_page_end - slot_page_start)

            if page_data == b"\x00" * len(page_data):
                coverage.sparse_pages.append(SparsePage(slot_page_start))
                offset = slot_page_end
                continue

            # Records are 8-byte aligned. Locate the last non-zero slot so zero padding inside the page does
            # not terminate scanning before a record written later on the same page is reached.
            page_data_end = len(page_data)
            while page_data_end >= 8 and page_data[page_data_end - 8 : page_data_end] == b"\x00" * 8:
                page_data_end -= 8
            data_limit = slot_page_start + page_data_end

            while offset < min(slot_page_end, data_limit):
                slot_offset = offset
                slot_data = page_data[slot_offset - slot_page_start : data_limit - slot_page_start]

                if slot_data[:4] == b"\x00" * 4:
                    # Internal zero padding: skip to the next 8-byte slot instead of abandoning the page.
                    coverage.skipped_records.append(
                        SkippedRecord(offset=slot_offset, length=None, version=None, reason="page_padding")
                    )
                    offset += 8
                    continue

                version, declared_length = self._header_fields(slot_data)
                if version is None:
                    coverage.partial_tail = PartialRecord(
                        offset=slot_offset,
                        available=slot_page_end - slot_offset,
                        version=None,
                        declared_length=None,
                    )
                    break

                if not self._record_length_valid(version, declared_length):
                    coverage.skipped_records.append(
                        SkippedRecord(
                            offset=slot_offset,
                            length=declared_length,
                            version=version,
                            reason="malformed_record",
                        )
                    )
                    offset = slot_page_end
                    break

                # USN records never straddle a page boundary: a record that does not fit starts on the next
                # page. A declared length that runs past the page, or a body that fails structural
                # validation, means the record was still being written when the collection was taken.
                crosses_page = slot_offset + declared_length > slot_page_end
                structurally_valid = self._slot_is_complete(slot_data, version, declared_length)

                if crosses_page or not structurally_valid:
                    coverage.partial_tail = PartialRecord(
                        offset=slot_offset,
                        available=slot_page_end - slot_offset,
                        version=version,
                        declared_length=declared_length,
                    )
                    break

                try:
                    record = UsnRecord(self, fh, slot_offset)
                except (EOFError, ValueError):
                    coverage.skipped_records.append(
                        SkippedRecord(
                            offset=slot_offset,
                            length=declared_length,
                            version=version,
                            reason="malformed_record",
                        )
                    )
                    offset = slot_page_end
                    break

                if version != 2:
                    coverage.skipped_records.append(
                        SkippedRecord(
                            offset=slot_offset,
                            length=declared_length,
                            version=version,
                            reason="unsupported_version",
                        )
                    )
                elif not self._is_sane(record):
                    coverage.skipped_records.append(
                        SkippedRecord(
                            offset=slot_offset,
                            length=declared_length,
                            version=version,
                            reason="malformed_record",
                        )
                    )
                else:
                    delivered.append(record)
                    delivered_count += 1

                offset = slot_offset + declared_length
                if offset % 8:
                    offset += -(offset) & (8 - 1)

            if coverage.partial_tail is not None:
                break
            if offset < slot_page_end:
                offset = slot_page_end

        next_cursor = UsnCursor(
            source=source,
            offset=offset,
            allocated_pages=tuple(allocated_pages),
            delivered=delivered_count,
        )
        return UsnReadResult(
            records=delivered,
            cursor=next_cursor,
            coverage=coverage,
            complete=coverage.partial_tail is None,
        )

    def _size(self) -> int:
        size = getattr(self.fh, "size", None)
        if size is not None:
            return int(size)
        return self.fh.seek(0, 2)

    def _allocated_pages(self, journal_size: int) -> list[int]:
        """Return the start offsets of pages that hold data (not fully sparse)."""
        if isinstance(self.fh, RunlistStream):
            pages: list[int] = []
            run_offset_bytes = 0
            for run_offset, run_size in self.fh.runlist:
                run_byte_size = run_size * self.fh.block_size
                if run_offset is not None:
                    first_page = run_offset_bytes // USN_PAGE_SIZE
                    last_page = (run_offset_bytes + run_byte_size - 1) // USN_PAGE_SIZE
                    pages.extend(page * USN_PAGE_SIZE for page in range(first_page, last_page + 1))
                run_offset_bytes += run_byte_size
            return pages

        populated = []
        for page_start in range(0, journal_size, USN_PAGE_SIZE):
            page_end = min(page_start + USN_PAGE_SIZE, journal_size)
            page_data = self._read_exact(page_start, page_end - page_start)
            if page_data and page_data != b"\x00" * len(page_data):
                populated.append(page_start)
        return populated

    @staticmethod
    def _header_fields(slot_data: bytes) -> tuple[int | None, int | None]:
        header_size = c_ntfs.USN_RECORD_COMMON_HEADER.size
        if len(slot_data) < header_size:
            return None, None
        header = c_ntfs.USN_RECORD_COMMON_HEADER(slot_data[:header_size])
        return int(header.MajorVersion), int(header.RecordLength)

    def _slot_is_complete(self, slot_data: bytes, version: int, declared_length: int) -> bool:
        """Check whether a record slot actually holds a fully written record.

        A partially written tail record presents a valid common header and declared length but its body is
        zero-filled. Parsing it would succeed against the padding, so the fixed fields and filename region are
        validated structurally instead.
        """
        if len(slot_data) < declared_length:
            return False

        if version in (2, 3):
            try:
                parsed = c_ntfs.USN_RECORD_V2(slot_data) if version == 2 else c_ntfs.USN_RECORD_V3(slot_data)
            except (EOFError, ValueError):
                return False

            if parsed.RecordLength != declared_length:
                return False
            filename_start = int(parsed.FileNameOffset)
            filename_end = filename_start + int(parsed.FileNameLength)
            if filename_start < len(parsed) or filename_end > declared_length:
                return False
            if parsed.FileNameLength == 0 or parsed.FileNameLength % 2:
                return False
            try:
                filename = slot_data[filename_start:filename_end].decode("utf-16-le")
            except UnicodeDecodeError:
                return False
            if not filename or "\x00" in filename:
                return False
            return True

        if version == 4:
            try:
                parsed = c_ntfs.USN_RECORD_V4(slot_data)
            except (EOFError, ValueError):
                return False
            return int(parsed.RecordLength) == declared_length

        return False

    def _read_exact(self, offset: int, length: int) -> bytes:
        self.fh.seek(offset)
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = self.fh.read(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    @staticmethod
    def _record_length_valid(version: int | None, length: int) -> bool:
        if version == 2:
            minimum = c_ntfs.USN_RECORD_V2.size
        elif version == 3:
            minimum = c_ntfs.USN_RECORD_V3.size
        elif version == 4:
            minimum = c_ntfs.USN_RECORD_V4.size
        else:
            return False
        return length >= minimum and length % 8 == 0

    @staticmethod
    def _is_sane(record: UsnRecord) -> bool:
        parsed = record.record
        if parsed.RecordLength < c_ntfs.USN_RECORD_V2.size:
            return False
        if parsed.FileNameOffset + parsed.FileNameLength > parsed.RecordLength:
            return False
        return True


class UsnRecord:
    """Parse a USN record from a file-like object and offset.

    Args:
        usnjrnl: The :class:`UsnJrnl` class this record is parsed from.
        fh: The file-like object to parse a USN record from.
        offset: The offset to parse a USN record at.
    """

    def __init__(self, usnjrnl: UsnJrnl, fh: BinaryIO, offset: int):
        self.usnjrnl = usnjrnl
        self.offset = offset
        self.extents = []

        fh.seek(offset)
        self.header = c_ntfs.USN_RECORD_COMMON_HEADER(fh)

        fh.seek(offset)
        if self.header.MajorVersion == 2:
            self.record = c_ntfs.USN_RECORD_V2(fh)
        elif self.header.MajorVersion == 3:
            self.record = c_ntfs.USN_RECORD_V3(fh)
        elif self.header.MajorVersion == 4:
            self.record = c_ntfs.USN_RECORD_V4(fh)
            for _ in range(self.record.NumberOfExtents):
                self.extents.append(c_ntfs.USN_RECORD_EXTENT(fh))
        else:
            raise ValueError(f"Unsupported USN_RECORD version: {self.header.MajorVersion}")

        if self.header.MajorVersion in (2, 3):
            fh.seek(offset + self.record.FileNameOffset)
            self.filename = fh.read(self.record.FileNameLength).decode("utf-16-le")
        else:
            self.filename = None

    def __repr__(self) -> str:
        return f"<UsnRecord {self.record.Usn}>"

    def __getattr__(self, attr: str) -> Any:
        return getattr(self.record, attr)

    @cached_property
    def file(self) -> MftRecord | None:
        if self.usnjrnl.ntfs and self.usnjrnl.ntfs.mft:
            return self.usnjrnl.ntfs.mft(self.record.FileReferenceNumber)
        return None

    @cached_property
    def parent(self) -> MftRecord | None:
        if self.usnjrnl.ntfs and self.usnjrnl.ntfs.mft:
            return self.usnjrnl.ntfs.mft(self.record.ParentFileReferenceNumber)
        return None

    @property
    def timestamp(self) -> datetime:
        return wintimestamp(self.record.TimeStamp)

    @property
    def timestamp_ns(self) -> int:
        return ts_to_ns(self.record.TimeStamp)

    @cached_property
    def full_path(self) -> str:
        try:
            parent = self.parent
        except Error:
            parent = None

        ref = segment_reference(self.record.ParentFileReferenceNumber)
        if parent is None:
            parent_path = f"<unavailable_reference_0x{ref:x}#{self.record.ParentFileReferenceNumber.SequenceNumber}>"
        elif parent.header.SequenceNumber == self.record.ParentFileReferenceNumber.SequenceNumber:
            parent_path = parent.full_path()
        else:
            parent_path = f"<broken_reference_0x{ref:x}#{self.record.ParentFileReferenceNumber.SequenceNumber}>"

        return f"{parent_path}\\{self.filename}"
