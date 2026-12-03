# - http://download.microsoft.com/download/9/5/E/95EF66AF-9026-4BB0-A41D-A4F81802D92C/[MS-EVEN6].pdf
# - https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc
from __future__ import annotations

import io
import logging
import os
from collections import namedtuple
from typing import TYPE_CHECKING, BinaryIO

from dissect.eventlog.bxml import Bxml, BxmlSub, EvtxNameReader, parse_bxml
from dissect.eventlog.coverage import (
    ACCEPTED,
    METADATA,
    REJECTED,
    REJECTED_BYTES,
    CoverageScan,
    CoverageTracker,
    OffsetRange,
)
from dissect.eventlog.evtx.c_evtx import c_evtx
from dissect.eventlog.exceptions import MalformedElfChnkException

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

    from dissect.eventlog.utils import KeyValueCollection

log = logging.getLogger(__name__)
log.setLevel(os.getenv("DISSECT_LOG_EVTX", "CRITICAL"))

CHUNK_SIZE = 0x10000
CHUNK_HEADER_SIZE = len(c_evtx.EVTX_CHUNK)

# A positioned EVTX record. Offsets are absolute file offsets. ``record`` is the
# parsed event for accepted records and ``None`` for rejected records and for
# examined bytes that hold no record (chunk headers, the free area of a chunk).
EvtxRecordRef = namedtuple(  # noqa: PYI024
    "EvtxRecordRef",
    [
        "record",
        "record_number",
        "start_offset",
        "end_offset",
        "chunk_index",
        "chunk_offset",
        "ranges",
        "outcome",
    ],
)


class ElfChnk:
    def __init__(self, d: bytes, path: Path | None = None):
        self.path = path
        self.stream = io.BytesIO(d)
        self.header = c_evtx.EVTX_CHUNK(self.stream)

        if self.header.magic != b"ElfChnk\x00":
            if self.header.magic != b"\x00\x00\x00\x00\x00\x00\x00\x00":
                log.error("%s: Bad ElfChnk magic", self.path)

            raise MalformedElfChnkException("Bad ElfChnk magic")

        self.empty = self.header.free_space_offset == 512

        self.names = {}
        self.templates = {}
        self.data_offset = 0

    def read(self, records: bool = True) -> Iterator[KeyValueCollection]:
        for ref in self.read_refs():
            if ref.record is not None:
                yield ref.record

    def read_refs(self) -> Iterator[EvtxRecordRef]:
        """Iterate records with chunk-relative physical ranges.

        The chunk header and the bytes up to ``free_space_offset`` are reported as
        examined even when no records are present, so a complete walk can explain
        the end of a block. Unusable records are reported as rejected instead of
        silently skipped.
        """
        chunk_size = len(self.stream.getbuffer())

        try:
            while True:
                offset = self.stream.tell()
                try:
                    r = c_evtx.EVTX_RECORD(self.stream)
                except EOFError:
                    break

                if r.signature != 0x2A2A:
                    # End of the usable record area for this block. Whatever lies
                    # between here and free_space_offset was read but holds no record.
                    end = min(self.header.free_space_offset, chunk_size)
                    if end > offset:
                        yield EvtxRecordRef(
                            None, None, offset, end, 0, 0, (OffsetRange(offset, end),), METADATA
                        )
                    break

                if r.size < 28 or r.size > chunk_size - offset:
                    # The record header is inconsistent with the chunk, so the rest
                    # of this block cannot be scanned safely; report it as rejected.
                    end = min(self.header.free_space_offset, chunk_size)
                    if end <= offset:
                        end = chunk_size
                    yield EvtxRecordRef(
                        None,
                        None,
                        offset,
                        end,
                        0,
                        0,
                        (OffsetRange(offset, end),),
                        REJECTED_BYTES,
                    )
                    break

                record_end = offset + r.size

                # Truncated or partially written record
                if r.size != r.size_copy:
                    self.stream.seek(record_end)
                    yield EvtxRecordRef(
                        None, None, offset, record_end, 0, 0, (OffsetRange(offset, record_end),), REJECTED
                    )
                    continue

                self.data_offset = offset + 24

                bxml_data = io.BytesIO(r.data)
                bxml = Bxml(bxml_stream=bxml_data, elf_chunk_stream=self.stream)
                bxml.data_offset = self.data_offset
                bxml.templates = self.templates
                bxml.template = None
                bxml.set_name_reader(EvtxNameReader(bxml))
                # A parse failure aborts the whole chunk (the templates may be
                # partially updated); the chunk-level handler reports the
                # remaining bytes as rejected.
                rec = parse_bxml(bxml)

                # Validate record
                if (
                    "TimeCreated_SystemTime" not in rec
                    or (
                        isinstance(rec["TimeCreated_SystemTime"], BxmlSub)
                        and rec["TimeCreated_SystemTime"].get() is None
                    )
                    or rec["TimeCreated_SystemTime"] is None
                ):
                    log.warning("Missing timestamp in record")
                    self.stream.seek(record_end)
                    yield EvtxRecordRef(
                        None, None, offset, record_end, 0, 0, (OffsetRange(offset, record_end),), REJECTED
                    )
                    continue

                yield EvtxRecordRef(
                    rec,
                    int(r.record_id),
                    offset,
                    record_end,
                    0,
                    0,
                    (OffsetRange(offset, record_end),),
                    ACCEPTED,
                )
        except MalformedElfChnkException:
            raise
        except Exception:
            if not self.empty:
                log.exception("Exception when processing chunk")
                raise MalformedElfChnkException


class Evtx:
    """Microsoft Event logs."""

    def __init__(self, fh: BinaryIO, path: Path | None = None):
        self.path = path
        self.fh = fh
        self.header = c_evtx.EVTX_HEADER(self.fh)
        self.count = 0

    def __iter__(self) -> Iterator[KeyValueCollection]:
        for ref in self.iter_refs():
            if ref.record is not None:
                yield ref.record
                self.count += 1

    def iter_refs(self, start_offset: int | None = None) -> Iterator[EvtxRecordRef]:
        """Iterate chunks and records in file order, optionally resuming at an offset.

        ``start_offset`` is an absolute file offset of a record or chunk boundary. A
        cursor inside a chunk replays that chunk from its start so the per-chunk
        BXML templates are rebuilt; records before the cursor are skipped.
        """
        fh = self.fh
        header_block_size = self.header.header_block_size

        if start_offset is None:
            chunk_index = 0
            resume_before = -1
            skip = header_block_size - len(c_evtx.EVTX_HEADER)
            if skip > 0:
                self.fh.read(skip)
        else:
            relative = max(0, start_offset - header_block_size)
            chunk_index = relative // CHUNK_SIZE
            chunk_start = header_block_size + chunk_index * CHUNK_SIZE
            fh.seek(chunk_start)
            resume_before = start_offset

        while True:
            chunk = fh.read(CHUNK_SIZE)
            if len(chunk) != CHUNK_SIZE:
                # A partial trailing block is readable source but holds no
                # complete chunk; report it as rejected bytes.
                if chunk and fh.tell() - len(chunk) >= resume_before:
                    chunk_offset = fh.tell() - len(chunk)
                    yield EvtxRecordRef(
                        None,
                        None,
                        chunk_offset,
                        chunk_offset + len(chunk),
                        chunk_index,
                        chunk_offset,
                        (OffsetRange(chunk_offset, chunk_offset + len(chunk)),),
                        REJECTED_BYTES,
                    )
                break

            chunk_offset = fh.tell() - len(chunk)

            try:
                chunk_reader = ElfChnk(chunk, self.path)
            except MalformedElfChnkException:
                if chunk_offset + CHUNK_SIZE > resume_before:
                    yield EvtxRecordRef(
                        None,
                        None,
                        chunk_offset,
                        chunk_offset + CHUNK_SIZE,
                        chunk_index,
                        chunk_offset,
                        (OffsetRange(chunk_offset, chunk_offset + CHUNK_SIZE),),
                        REJECTED_BYTES,
                    )
                chunk_index += 1
                continue

            if chunk_reader.empty:
                # Nothing was written to this block; the header is all there is.
                end = chunk_offset + CHUNK_HEADER_SIZE
                if end > resume_before:
                    yield EvtxRecordRef(
                        None,
                        None,
                        chunk_offset,
                        end,
                        chunk_index,
                        chunk_offset,
                        (OffsetRange(chunk_offset, end),),
                        METADATA,
                    )
                chunk_index += 1
                continue

            header_end = chunk_offset + CHUNK_HEADER_SIZE
            if header_end > resume_before:
                # The 512 byte chunk header was read to locate the record area.
                yield EvtxRecordRef(
                    None,
                    None,
                    chunk_offset,
                    header_end,
                    chunk_index,
                    chunk_offset,
                    (OffsetRange(chunk_offset, header_end),),
                    METADATA,
                )

            for item in chunk_reader.read_refs():
                absolute_start = chunk_offset + item.start_offset
                if absolute_start < resume_before:
                    continue

                yield EvtxRecordRef(
                    item.record,
                    item.record_number,
                    absolute_start,
                    chunk_offset + item.end_offset,
                    chunk_index,
                    chunk_offset,
                    tuple(OffsetRange(chunk_offset + r.start, chunk_offset + r.end) for r in item.ranges),
                    item.outcome,
                )

            chunk_index += 1

    def scan(
        self,
        predicate: Callable[[KeyValueCollection], bool] | None = None,
        *,
        limit: int | None = None,
        start_offset: int | None = None,
    ) -> CoverageScan:
        """Read records while tracking verifiable physical coverage."""
        size = self._source_size()
        domains = self._scan_domains(size, start_offset)
        tracker = CoverageTracker(kind="evtx", source_size=size, domains=domains)
        return CoverageScan(self.iter_refs(start_offset), tracker, predicate=predicate, limit=limit, kind="evtx")

    def _source_size(self) -> int:
        if hasattr(self.fh, "size"):
            return int(self.fh.size)
        pos = self.fh.tell()
        self.fh.seek(0, io.SEEK_END)
        size = self.fh.tell()
        self.fh.seek(pos)
        return size

    def _scan_domains(self, size: int, start_offset: int | None) -> list[OffsetRange]:
        """Domain per chunk: the header plus the usable record area.

        The free area after ``free_space_offset`` is intentionally left outside
        the domain; it holds no active records but may still contain stale data.
        """
        domains: list[OffsetRange] = []
        header_block_size = self.header.header_block_size
        first_chunk = header_block_size
        if start_offset is not None:
            relative = max(0, start_offset - header_block_size)
            first_chunk = header_block_size + (relative // CHUNK_SIZE) * CHUNK_SIZE

        saved = self.fh.tell()

        def read_header(offset: int) -> bytes:
            self.fh.seek(offset)
            return self.fh.read(CHUNK_HEADER_SIZE)

        try:
            chunk_offset = first_chunk
            while chunk_offset < size:
                remaining = size - chunk_offset
                if remaining < CHUNK_SIZE:
                    # A partial trailing block is still readable source that the
                    # reader reports as rejected bytes.
                    domains.append(OffsetRange(chunk_offset, size))
                    break

                chunk_header = read_header(chunk_offset)
                if len(chunk_header) != CHUNK_HEADER_SIZE:
                    domains.append(OffsetRange(chunk_offset, chunk_offset + len(chunk_header)))
                    break

                try:
                    header = c_evtx.EVTX_CHUNK(io.BytesIO(chunk_header))
                except Exception:
                    header = None
                if header is None or header.magic != b"ElfChnk\x00":
                    free_space = CHUNK_SIZE
                else:
                    free_space = min(max(header.free_space_offset, CHUNK_HEADER_SIZE), CHUNK_SIZE)
                domains.append(OffsetRange(chunk_offset, chunk_offset + free_space))
                chunk_offset += CHUNK_SIZE
        finally:
            self.fh.seek(saved)
        return domains
