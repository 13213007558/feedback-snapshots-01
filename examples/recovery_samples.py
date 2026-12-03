"""Deterministic local sample archives for the recovery-bookmark scenario.

The repository already ships tiny real samples (``tests/_data/TestLog.evt`` with five
EVT records and ``tests/_data/TestLogX.evtx`` with five EVTX records in one 64 KiB
chunk). This module derives the extra physical layouts that the bookmark edge cases
need, without any external tooling:

* a ring-wrapped EVT whose five real records are split across the two sides of the
  circular interval (oldest records in the high tail, newest records in the low head);
* a two-chunk EVTX built by appending a verbatim copy of the shipped chunk, giving a
  real boundary exactly at ``header_block_size + CHUNK_SIZE``;
* a repackaged EVT that reuses the same five record numbers/contents but is a distinct
  archive (different header geometry, size and content hash) for source-replacement
  checks.

Everything here is built from bytes already present in the repository, so the generated
files parse with the unmodified :class:`dissect.eventlog.Evt` / :class:`Evtx` readers.
"""

from __future__ import annotations

import io
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.evt.evt import Evt

if TYPE_CHECKING:
    from collections.abc import Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "tests" / "_data"
EVT_SAMPLE = DATA_DIR / "TestLog.evt"
EVTX_SAMPLE = DATA_DIR / "TestLogX.evtx"

HEADER_SIZE = len(c_evt.EVENTLOGHEADER)
EOF_SIZE = len(c_evt.EVENTLOGEOF)
EVT_MARKER_ONE = 0x11111111
EVT_MARKER_FOUR = 0x44444444
EVTX_CHUNK_SIZE = 0x10000
EVTX_HEADER_BLOCK_SIZE = 4096


@dataclass(frozen=True)
class RingLayout:
    """Physical offsets of the crafted ring-wrapped EVT."""

    path: Path
    file_size: int
    post_header_offset: int
    high_start: int
    eof_offset: int
    low_records: tuple[int, ...]
    high_records: tuple[int, ...]

    @property
    def wrap_boundary_offset(self) -> int:
        """Low-side offset the walker normalises to when a high record ends at EOF."""
        return self.post_header_offset


@dataclass(frozen=True)
class TwoChunkEvtxLayout:
    """Physical offsets of the crafted two-chunk EVTX."""

    path: Path
    file_size: int
    first_chunk_offset: int
    between_chunks_offset: int
    second_chunk_offset: int


@dataclass(frozen=True)
class DemoSamples:
    """All local archives used by the acceptance scenario."""

    workdir: Path
    evt_small: Path
    evtx_small: Path
    evt_ring: RingLayout
    evtx_two_chunk: TwoChunkEvtxLayout
    evt_same_numbers: Path
    evt_current: Path


def extract_evt_record_blobs(evt_path: str | Path = EVT_SAMPLE) -> list[bytes]:
    """Return the raw self-delimiting record blobs (including the 48-byte header)."""
    data = Path(evt_path).read_bytes()
    with io.BytesIO(data) as fh:
        evt = Evt(fh)
        return [data[ref.start_offset : ref.end_offset] for ref in evt.iter_refs()]


def _evt_header(
    *,
    start_offset: int,
    end_offset: int,
    current_record_number: int,
    oldest_record_number: int,
    max_size: int,
    flags: int,
    retention: int = 604800,
) -> bytes:
    header = c_evt.EVENTLOGHEADER(
        HeaderSize=HEADER_SIZE,
        Signature=b"LfLe",
        MajorVersion=1,
        MinorVersion=1,
        StartOffset=start_offset,
        EndOffset=end_offset,
        CurrentRecordNumber=current_record_number,
        OldestRecordNumber=oldest_record_number,
        MaxSize=max_size,
        Flags=flags,
        Retention=retention,
        EndHeaderSize=HEADER_SIZE,
    )
    return header.dumps()


def _evt_eof(
    *,
    begin_record: int,
    end_record: int,
    current_record_number: int,
    oldest_record_number: int,
) -> bytes:
    eof = c_evt.EVENTLOGEOF(
        RecordSizeBeginning=EOF_SIZE,
        One=EVT_MARKER_ONE,
        Two=0x22222222,
        Three=0x33333333,
        Four=EVT_MARKER_FOUR,
        BeginRecord=begin_record,
        EndRecord=end_record,
        CurrentRecordNumber=current_record_number,
        OldestRecordNumber=oldest_record_number,
        RecordSizeEnd=EOF_SIZE,
    )
    return eof.dumps()


def write_contiguous_evt(
    path: str | Path,
    record_blobs: Sequence[bytes],
    *,
    max_size: int | None = None,
    flags: int = 0,
    current_record_number: int | None = None,
    oldest_record_number: int = 1,
) -> Path:
    """Write a standard contiguous EVT: header, records, EOF record, optional padding."""
    path = Path(path)
    records_blob = b"".join(record_blobs)
    eof_offset = HEADER_SIZE + len(records_blob)
    next_number = current_record_number if current_record_number is not None else len(record_blobs) + 1

    body = (
        _evt_header(
            start_offset=HEADER_SIZE,
            end_offset=eof_offset,
            current_record_number=next_number,
            oldest_record_number=oldest_record_number,
            max_size=max_size if max_size is not None else eof_offset + EOF_SIZE,
            flags=flags,
        )
        + records_blob
        + _evt_eof(
            begin_record=HEADER_SIZE,
            end_record=eof_offset,
            current_record_number=next_number,
            oldest_record_number=oldest_record_number,
        )
    )

    if max_size is not None:
        if max_size < len(body):
            raise ValueError(f"max_size {max_size} cannot hold {len(body)} bytes of EVT content")
        body += b"\x00" * (max_size - len(body))

    path.write_bytes(body)
    return path


def write_ring_wrapped_evt(
    path: str | Path,
    record_blobs: Sequence[bytes],
    *,
    file_size: int = 2048,
    split_after: int = 3,
) -> RingLayout:
    """Write an EVT whose ring has wrapped once.

    The oldest ``split_after`` records occupy the high tail ending exactly at
    ``file_size`` (so the walker normalises the next position to the post-header low
    side); the remaining records and the EOF record occupy the low head starting at
    ``HEADER_SIZE``. The header/EOF ``BeginRecord`` points at the high start and
    ``EndRecord`` at the low EOF offset.
    """
    path = Path(path)
    high_blobs = list(record_blobs[:split_after])
    low_blobs = list(record_blobs[split_after:])
    if not high_blobs or not low_blobs:
        raise ValueError("ring layout needs records on both sides of the wrap")

    high_length = sum(len(blob) for blob in high_blobs)
    low_length = sum(len(blob) for blob in low_blobs)
    high_start = file_size - high_length
    eof_offset = HEADER_SIZE + low_length

    if high_start < eof_offset + EOF_SIZE:
        raise ValueError("ring file too small for the low head, EOF and free gap")

    data = bytearray(file_size)
    data[0:HEADER_SIZE] = _evt_header(
        start_offset=high_start,
        end_offset=eof_offset,
        current_record_number=len(record_blobs) + 1,
        oldest_record_number=1,
        max_size=file_size,
        flags=0x0002,  # ELF_LOGFILE_HEADER_WRAP
    )

    offset = HEADER_SIZE
    low_offsets: list[int] = []
    for blob in low_blobs:
        low_offsets.append(offset)
        data[offset : offset + len(blob)] = blob
        offset += len(blob)

    data[eof_offset : eof_offset + EOF_SIZE] = _evt_eof(
        begin_record=high_start,
        end_record=eof_offset,
        current_record_number=len(record_blobs) + 1,
        oldest_record_number=1,
    )

    offset = high_start
    high_offsets: list[int] = []
    for blob in high_blobs:
        high_offsets.append(offset)
        data[offset : offset + len(blob)] = blob
        offset += len(blob)

    if offset != file_size:
        raise AssertionError("high segment must end exactly at file size")

    path.write_bytes(bytes(data))
    return RingLayout(
        path=path,
        file_size=file_size,
        post_header_offset=HEADER_SIZE,
        high_start=high_start,
        eof_offset=eof_offset,
        low_records=tuple(low_offsets),
        high_records=tuple(high_offsets),
    )


def write_two_chunk_evtx(path: str | Path, source_evtx: str | Path = EVTX_SAMPLE) -> TwoChunkEvtxLayout:
    """Append a verbatim copy of the shipped EVTX chunk, producing two 64 KiB blocks."""
    path = Path(path)
    source = Path(source_evtx).read_bytes()
    first_chunk_offset = EVTX_HEADER_BLOCK_SIZE
    chunk = source[first_chunk_offset : first_chunk_offset + EVTX_CHUNK_SIZE]
    if len(chunk) != EVTX_CHUNK_SIZE or chunk[:8] != b"ElfChnk\x00":
        raise ValueError("source EVTX does not contain a valid first chunk")

    header_block = source[:first_chunk_offset]
    path.write_bytes(header_block + chunk + chunk)

    between = first_chunk_offset + EVTX_CHUNK_SIZE
    return TwoChunkEvtxLayout(
        path=path,
        file_size=len(header_block) + 2 * EVTX_CHUNK_SIZE,
        first_chunk_offset=first_chunk_offset,
        between_chunks_offset=between,
        second_chunk_offset=between,
    )


def prepare_demo_samples(workdir: str | Path) -> DemoSamples:
    """Create the full local sample set under ``workdir`` (created if needed)."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    evt_small = workdir / "evt-small.evt"
    shutil.copyfile(EVT_SAMPLE, evt_small)

    evtx_small = workdir / "evtx-small.evtx"
    shutil.copyfile(EVTX_SAMPLE, evtx_small)

    blobs = extract_evt_record_blobs(EVT_SAMPLE)
    ring = write_ring_wrapped_evt(workdir / "evt-ring.evt", blobs)

    two_chunk = write_two_chunk_evtx(workdir / "evtx-two-chunk.evtx")

    # Distinct archive that carries the same record numbers (1..5) and record contents,
    # but a different container geometry/padding and therefore a different identity.
    same_numbers = write_contiguous_evt(workdir / "evt-same-numbers.evt", blobs, max_size=4096)

    # Path used by the source-replacement track: starts as generation one (the shipped
    # small EVT) and is later overwritten in place with the same-numbers archive.
    evt_current = workdir / "current-evt.evt"
    shutil.copyfile(EVT_SAMPLE, evt_current)

    return DemoSamples(
        workdir=workdir,
        evt_small=evt_small,
        evtx_small=evtx_small,
        evt_ring=ring,
        evtx_two_chunk=two_chunk,
        evt_same_numbers=same_numbers,
        evt_current=evt_current,
    )
