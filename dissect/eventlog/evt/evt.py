# https://docs.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-eventlogrecord
# https://github.com/libyal/libevt/blob/main/documentation/Windows%20Event%20Log%20(EVT)%20format.asciidoc
from __future__ import annotations

import io
import struct
from collections import namedtuple
from datetime import datetime, timezone
from typing import TYPE_CHECKING, BinaryIO

from dissect.eventlog.coverage import ACCEPTED, METADATA, CoverageScan, CoverageTracker, OffsetRange
from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.exceptions import Error

EVENTLOGRECORD_SIZE = len(c_evt.EVENTLOGRECORD)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

# Should be refactored to a NamedTuple, but this requires fix all typing in the project
Record = namedtuple(  # noqa: PYI024
    "Record",
    [
        "RecordNumber",
        "TimeGenerated",
        "TimeWritten",
        "EventID",
        "EventCode",
        "EventFacility",
        "EventCustomerFlag",
        "EventSeverity",
        "EventType",
        "EventCategory",
        "SourceName",
        "Computername",
        "UserSid",
        "Strings",
        "Data",
        "record",
    ],
)

BLOCK_SIZE = 4096
DIRTY_NEEDLE = b"\x28\x00\x00\x00" + (b"\x11" * 4) + (b"\x22" * 4) + (b"\x33" * 4) + (b"\x44" * 4)

# A parsed record with the absolute file offsets of its boundaries and the physical
# ranges it occupies. ``ranges`` has two entries when a record is reassembled across
# the end of the ring interval.
#
# ``end_offset`` is the seek position after this record and can be below
# ``start_offset`` when the ring wraps.
EvtRecordRef = namedtuple(  # noqa: PYI024
    "EvtRecordRef",
    [
        "record",
        "start_offset",
        "end_offset",
        "record_number",
        "ranges",
        "outcome",
    ],
)


class Evt:
    """Windows Event files for WinOS up until Windows XP."""

    def __init__(self, fh: BinaryIO):
        self.fh = fh

        if not hasattr(fh, "size"):
            pos = fh.tell()
            fh.seek(0, io.SEEK_END)
            self.size = fh.tell()
            fh.seek(pos)
        else:
            self.size = fh.size

        self.header = c_evt.EVENTLOGHEADER(fh)

        if self.header.Signature != b"LfLe":
            raise Error("Invalid signature")

        self._post_header_offset = fh.tell()

        self.start_offset = self.header.StartOffset
        self.end_offset = self.header.EndOffset
        self.current_record_number = self.header.CurrentRecordNumber
        self.oldest_record_number = self.header.OldestRecordNumber
        self.flags = self.header.Flags

        # The byte span a complete traversal can cover; resolved after metadata.
        self._scan_domains: list[OffsetRange] = []

        # In the case of a "dirty" not-finalised file, the header might be outdated.
        # We can't trust header.StartOffset and header.EndOffset values, so we
        # need to look for end-of-file record
        if self._is_dirty():
            for offset in find_needle(fh, DIRTY_NEEDLE):
                fh.seek(offset)
                eof_record = c_evt.EVENTLOGEOF(fh)
                self._update_meta_from_eof_record(eof_record)
                break
            else:
                raise ValueError("Dirty evt file with no floating EOF record")

        self._resolve_scan_domains()

    def _resolve_scan_domains(self) -> None:
        # Records live in ``[start_offset, end_offset)``; ``end_offset`` points at
        # the EOF marker, so that marker stays outside the record domain. When
        # ``start_offset`` is past the post-header offset the interval wraps
        # through the end of the file.
        ring_end = min(self.size, self.end_offset)
        if self.start_offset <= self._post_header_offset:
            self._scan_domains = [OffsetRange(self._post_header_offset, ring_end)]
        else:
            self._scan_domains = [
                OffsetRange(self.start_offset, self.size),
                OffsetRange(self._post_header_offset, ring_end),
            ]

    def _is_dirty(self) -> bool:
        return self.header.Flags & c_evt.ELF_LOGFILE_HEADER_DIRTY == c_evt.ELF_LOGFILE_HEADER_DIRTY

    def _update_meta_from_eof_record(self, eof_record: c_evt.EVENTLOGEOF) -> None:
        self.start_offset = eof_record.BeginRecord
        self.end_offset = eof_record.EndRecord
        self.current_record_number = eof_record.CurrentRecordNumber
        self.oldest_record_number = eof_record.OldestRecordNumber

    def __iter__(self) -> Iterator[Record]:
        for ref in self.iter_refs():
            if ref.record is not None:
                yield ref.record

    def iter_refs(self, start_offset: int | None = None) -> Iterator[EvtRecordRef]:
        """Iterate records in ring order together with their physical boundaries.

        ``start_offset`` is an absolute record boundary. When given, traversal
        continues from there using the same ring and wrap rules but stops at the
        first EOF record instead of replacing resolved metadata.
        """
        fh = self.fh

        if start_offset is not None:
            fh.seek(start_offset)
        else:
            fh.seek(self.start_offset)

        # allow only 2 reads from start_offset: initial and
        # another one in the case of metadata update
        read_from_start_limit = 2

        next_pos = 0
        last_pos = -1

        while True:
            pos = fh.tell()

            if pos == last_pos:
                # break the loop if position is the same
                # in 2 consecutive cycles
                break

            if start_offset is None and pos == self.start_offset:
                read_from_start_limit -= 1

            if start_offset is None and read_from_start_limit <= 0:
                break

            if (self.size - pos) < EVENTLOGRECORD_SIZE:
                # if data available is less than Record header,
                # jump back to after the header immediately
                if start_offset is not None:
                    # A cursor at the tail may hold the EOF record, whose fixed
                    # EVENTLOGRECORD view is larger than the actual record.
                    if (self.size - pos) >= len(c_evt.EVENTLOGEOF):
                        fh.seek(pos)
                        tail = fh.read(len(c_evt.EVENTLOGEOF))
                        if len(tail) == len(c_evt.EVENTLOGEOF):
                            tail_eof = c_evt.EVENTLOGEOF(io.BytesIO(tail))
                            if (
                                tail_eof.RecordSizeBeginning == len(c_evt.EVENTLOGEOF)
                                and tail_eof.One == 0x11111111
                                and tail_eof.Four == 0x44444444
                            ):
                                break
                    if pos <= self._post_header_offset:
                        break
                    fh.seek(self._post_header_offset)
                    continue

                if self._post_header_offset == self.start_offset:
                    # no need to jump to post-header offset, since
                    # that's where we started
                    break

                fh.seek(self._post_header_offset)
                pos = fh.tell()

            try:
                record = c_evt.EVENTLOGRECORD(fh)
            except EOFError:
                break

            if is_eof_record(record):
                # back up and re-read record as EOF record
                fh.seek(pos)
                eof_record = c_evt.EVENTLOGEOF(fh)

                eof_end = min(pos + len(c_evt.EVENTLOGEOF), self.size)
                yield EvtRecordRef(
                    None,
                    pos,
                    eof_end,
                    None,
                    (OffsetRange(pos, eof_end),),
                    METADATA,
                )

                if eof_record.BeginRecord == self.start_offset and eof_record.EndRecord == self.end_offset:
                    # EOF record metadata matches the file header or was already
                    # resolved from the floating EOF record; nothing more to do.
                    break
                elif start_offset is not None:
                    # A resume cursor belongs to this exact file; an EOF record
                    # marks the end of the reachable record chain.
                    break
                else:
                    # This EOF record does not match the known metadata
                    # Update the metadata and start re-reading records start_offset
                    self._update_meta_from_eof_record(eof_record)
                    self._resolve_scan_domains()
                    fh.seek(self.start_offset)
                    continue

            next_pos = pos + record.Length

            ranges = (OffsetRange(pos, min(next_pos, self.size)),)
            buffer = fh
            if next_pos > self.size:
                # if record is truncated (record length is below the file size),
                # the log file might've been rotated. It means missing record data
                # will start from the beginning of the file.
                #
                # Read first part of the record, jump back to the header
                # and read the second part of the record.

                part1_size = self.size - pos
                part2_size = record.Length - part1_size

                data_part1 = fh.read(part1_size)

                fh.seek(self._post_header_offset)
                data_part2 = fh.read(part2_size)

                buffer = io.BytesIO(data_part1 + data_part2)
                next_pos = self._post_header_offset + part2_size
                ranges = (OffsetRange(pos, self.size), OffsetRange(self._post_header_offset, next_pos))

            elif next_pos == self.size:
                # jump back to after the header for the next record
                next_pos = self._post_header_offset

            if record.UserSidOffset > self.header.MaxSize:
                # UserSidOffset is the first offset after the record header,
                # so if it is incorrect, skip the record
                fh.seek(pos + record.Length)
                continue

            yield EvtRecordRef(
                parse_record(record, buffer), pos, next_pos, int(record.RecordNumber), ranges, ACCEPTED
            )

            last_pos = pos
            fh.seek(next_pos)

    def scan(
        self,
        predicate: Callable[[Record], bool] | None = None,
        *,
        limit: int | None = None,
        start_offset: int | None = None,
    ) -> CoverageScan:
        """Read records while tracking verifiable physical coverage.

        ``start_offset`` resumes at an absolute record boundary; the report's
        unchecked ranges then describe what this pass has not examined.
        """
        if not self._scan_domains:
            self._resolve_scan_domains()
        domains = list(self._scan_domains)
        if start_offset is not None:
            low = self._post_header_offset
            ring_end = min(self.size, self.end_offset)
            if start_offset <= low:
                domains = [OffsetRange(start_offset, ring_end)]
            else:
                domains = [OffsetRange(start_offset, self.size), OffsetRange(low, ring_end)]
        tracker = CoverageTracker(kind="evt", source_size=self.size, domains=domains)
        tracker.physical_wrap = len(domains) > 1
        return CoverageScan(self.iter_refs(start_offset), tracker, predicate=predicate, limit=limit, kind="evt")


def find_needle(fh: BinaryIO, needle: bytes) -> Iterator[int]:
    needle_len = len(needle)
    overlap_len = needle_len - 1

    while True:
        offset = fh.tell()
        buf = fh.read(BLOCK_SIZE)
        if not buf:
            break

        p = buf.find(needle)
        if p != -1:
            yield offset + p

        fh.seek(offset + BLOCK_SIZE - overlap_len)


def parse_record(record: c_evt.EVENTLOGRECORD, buf: BinaryIO) -> Record:
    pos = buf.tell()

    source = c_evt.wchar[None](buf)
    computer = c_evt.wchar[None](buf)

    # pos value is a position after a record header has been read
    # but UserSidOffset, StringOffset and DataOffset are all relative
    # to the start of the record
    record_start = pos - EVENTLOGRECORD_SIZE

    sid = b""
    if record.UserSidLength > 0:
        buf.seek(record_start + record.UserSidOffset)
        sid = buf.read(record.UserSidLength)

    fields = []
    if record.StringOffset > 0:
        buf.seek(record_start + record.StringOffset)
        fields = [c_evt.wchar[None](buf) for _ in range(record.NumStrings)]

    data = b""
    if record.DataLength > 0:
        buf.seek(record_start + record.DataOffset)
        data = buf.read(record.DataLength)

    return Record(
        record.RecordNumber,
        datetime.fromtimestamp(record.TimeGenerated, tz=timezone.utc),
        datetime.fromtimestamp(record.TimeWritten, tz=timezone.utc),
        record.EventID,
        record.EventID & 0x0000FFFF,
        record.EventID & 0x0FFF0000,
        record.EventID & 0x20000000,
        record.EventID & 0xC0000000,
        record.EventType,
        record.EventCategory,
        source,
        computer,
        reprsid(sid),
        fields,
        data,
        record,
    )


def reprsid(s: bytes) -> str | None:
    if not s:
        return None

    try:
        r = "S-" + str(ord(s[0])) + "-" + str(ord(s[1])) + "-" + str(c_evt.uint48(s[2:8]))
        for i in range(8, len(s), 4):
            r += "-" + str(struct.unpack(">I", s[i : i + 4])[0])
    except Exception:
        return "S-?"
    return r


def is_eof_record(record: c_evt.EVENTLOGRECORD) -> bool:
    return (
        record.Length == len(c_evt.EVENTLOGEOF)
        and record.Reserved == 0x11111111  # _EVENTLOGEOF.One
        and record.TimeWritten == 0x44444444  # _EVENTLOGEOF.Four
    )


def is_header_record(record: c_evt.EVENTLOGRECORD) -> bool:
    # https://forensicswiki.xyz/page/Windows_Event_Log_(EVT)
    return record.Length == len(c_evt.EVENTLOGHEADER) == 0x30


def parse_chunk(chunk: bytes) -> Iterator[Record]:
    """Requires a chunk that starts with EVENTLOGRECORD header."""
    buffer = io.BytesIO(chunk)
    record = c_evt.EVENTLOGRECORD(buffer)
    if is_eof_record(record) or is_header_record(record):
        return
    yield parse_record(record, buffer)
