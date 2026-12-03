# - http://download.microsoft.com/download/9/5/E/95EF66AF-9026-4BB0-A41D-A4F81802D92C/[MS-EVEN6].pdf
# - https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc
from __future__ import annotations

import io
import logging
import os
from collections import namedtuple
from typing import TYPE_CHECKING, BinaryIO

from dissect.eventlog.bxml import Bxml, BxmlSub, EvtxNameReader, parse_bxml
from dissect.eventlog.evtx.c_evtx import c_evtx
from dissect.eventlog.exceptions import MalformedElfChnkException

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from dissect.eventlog.utils import KeyValueCollection

log = logging.getLogger(__name__)
log.setLevel(os.getenv("DISSECT_LOG_EVTX", "CRITICAL"))

CHUNK_SIZE = 0x10000

# Positioned EVTX record inside a single ElfChnk byte buffer.
ElfRecordRef = namedtuple(  # noqa: PYI024
    "ElfRecordRef",
    [
        "record",
        "start",
        "end",
        "record_id",
    ],
)

# Positioned EVTX record with absolute file offsets and its chunk ordinal.
EvtxRecordRef = namedtuple(  # noqa: PYI024
    "EvtxRecordRef",
    [
        "record",
        "chunk_index",
        "chunk_offset",
        "start_offset",
        "end_offset",
        "record_id",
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
            yield ref.record

    def read_refs(self) -> Iterator[ElfRecordRef]:
        """Yield parsed records with their ``(start, end)`` byte range inside the chunk."""
        try:
            while True:
                offset = self.stream.tell()
                try:
                    r = c_evtx.EVTX_RECORD(self.stream)
                except EOFError:
                    break

                if r.signature != 0x2A2A:
                    break

                record_end = offset + r.size

                # Truncated or partially written record
                if r.size != r.size_copy:
                    self.stream.seek(record_end)
                    continue

                self.data_offset = offset + 24

                bxml_data = io.BytesIO(r.data)
                bxml = Bxml(bxml_stream=bxml_data, elf_chunk_stream=self.stream)
                bxml.data_offset = self.data_offset
                bxml.templates = self.templates
                bxml.template = None
                bxml.set_name_reader(EvtxNameReader(bxml))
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
                    continue

                yield ElfRecordRef(rec, offset, record_end, r.record_id)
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
            yield ref.record
            self.count += 1

    def iter_refs(self, start_offset: int | None = None) -> Iterator[EvtxRecordRef]:
        """Iterate chunks and records in file order, optionally resuming at an offset.

        ``start_offset`` is an absolute file offset of a record boundary or of a chunk
        boundary (``header_block_size + chunk_index * CHUNK_SIZE``). Resuming inside a
        chunk replays that chunk from its start so per-chunk BXML templates are rebuilt;
        records before the cursor are parsed but not yielded.
        """
        fh = self.fh

        header_block_size = self.header.header_block_size

        if start_offset is None:
            chunk_index = 0
            resume_before = -1
            # __init__ already consumed the EVTX_HEADER (128 bytes); advance the rest
            # of the header block so the first 0x10000 chunk starts at header_block_size.
            skip = header_block_size - len(c_evtx.EVTX_HEADER)
            if skip > 0:
                self.fh.read(skip)
        else:
            relative = start_offset - header_block_size
            chunk_index = max(0, relative // CHUNK_SIZE)
            chunk_start = header_block_size + chunk_index * CHUNK_SIZE
            fh.seek(chunk_start)
            resume_before = start_offset

        while True:
            chunk = fh.read(CHUNK_SIZE)
            if len(chunk) != CHUNK_SIZE:
                break

            chunk_offset = fh.tell() - len(chunk)

            try:
                chunk_reader = ElfChnk(chunk, self.path)
                for item in chunk_reader.read_refs():
                    absolute_start = chunk_offset + item.start
                    if absolute_start < resume_before:
                        continue

                    yield EvtxRecordRef(
                        record=item.record,
                        chunk_index=chunk_index,
                        chunk_offset=chunk_offset,
                        start_offset=absolute_start,
                        end_offset=chunk_offset + item.end,
                        record_id=item.record_id,
                    )
            except MalformedElfChnkException:
                continue

            chunk_index += 1
