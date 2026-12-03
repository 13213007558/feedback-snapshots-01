from __future__ import annotations

import io
import struct
from typing import TYPE_CHECKING

import pytest

from dissect.eventlog import Evt, Evtx, OffsetRange

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

EVT_SAMPLE = "_data/TestLog.evt"
EVT_DIRTY_SAMPLE = "_data/TestLog-dirty.evt"
EVTX_SAMPLE = "_data/TestLogX.evtx"

EVT_START_OFFSET_OFFSET = 16
EVT_END_OFFSET_OFFSET = 20
EVT_CURRENT_NUMBER_OFFSET = 24
EVT_OLDEST_NUMBER_OFFSET = 28
EVT_RECORD_NUMBER_IN_RECORD = 8


def _read(get_absolute_path: Callable[[str], Path], name: str) -> bytes:
    return get_absolute_path(name).read_bytes()


def _numbers_evt(records: list) -> list[int]:
    return [record.RecordNumber for record in records]


def _wrapped_evt(data: bytes) -> bytes:
    """Relabel the sample so the physical order starts at a wrapped record number."""
    needle = b"\x28\x00\x00\x00" + b"\x11" * 4 + b"\x22" * 4 + b"\x33" * 4 + b"\x44" * 4
    eof_offset = data.find(needle)
    assert eof_offset > 0

    patched = bytearray(data)
    struct.pack_into("<I", patched, EVT_RECORD_NUMBER_IN_RECORD + 48, 7)
    struct.pack_into("<I", patched, EVT_CURRENT_NUMBER_OFFSET, 8)
    struct.pack_into("<I", patched, EVT_OLDEST_NUMBER_OFFSET, 7)
    struct.pack_into("<I", patched, eof_offset + 24, 8)
    struct.pack_into("<I", patched, eof_offset + 28, 7)
    return bytes(patched)


def _physically_wrapped_evt(data: bytes) -> bytes:
    """Make the ring interval start after the header and wrap through the file end."""
    needle = b"\x28\x00\x00\x00" + b"\x11" * 4 + b"\x22" * 4 + b"\x33" * 4 + b"\x44" * 4
    eof_offset = data.find(needle)
    assert eof_offset > 0

    patched = bytearray(data)
    # Start at record 4 (offset 0x214) and end at record 3 (offset 0x214). The
    # ring then reads records 4, 5, then wraps to 1, 2 and 3.
    struct.pack_into("<I", patched, EVT_START_OFFSET_OFFSET, 0x214)
    struct.pack_into("<I", patched, EVT_END_OFFSET_OFFSET, 0x214)
    struct.pack_into("<I", patched, eof_offset + 20, 0x214)
    struct.pack_into("<I", patched, eof_offset + 24, 0x214)
    return bytes(patched)


@pytest.mark.parametrize("sample", [EVT_SAMPLE, EVT_DIRTY_SAMPLE])
def test_evt_coverage_filtered_pass_is_complete(get_absolute_path: Callable[[str], Path], sample: str) -> None:
    data = _read(get_absolute_path, sample)
    with get_absolute_path(sample).open("rb") as fh:
        scan = Evt(fh).scan(predicate=lambda record: record.EventID == 3)
        records = list(scan)

    report = scan.coverage
    assert _numbers_evt(records) == [3]
    assert report.kind == "evt"
    assert report.complete is True
    assert report.examined_records == 5
    assert report.accepted_records == 1
    assert report.filtered_records == 4
    # Every record boundary is accounted for; nothing is left unchecked.
    assert report.pending_ranges == ()
    assert report.last_confirmed_offset == 0x214  # end of the last accepted record
    # The last examined position is the end of the final record (0x3b0), plus
    # the EOF marker metadata read after it.
    assert report.last_position >= 0x3B0
    assert report.resume_offset == 0x3B0
    for span in report.examined_ranges:
        assert data[span.start : span.end]


def test_evt_coverage_early_break_reports_last_confirmed_offset(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path(EVT_SAMPLE).open("rb") as fh:
        scan = Evt(fh).scan()
        records = [record for _, record in zip(range(2), scan)]
        scan.close()
        report = scan.coverage

    assert _numbers_evt(records) == [1, 2]
    assert report.complete is False
    assert report.stop_reason == "closed"
    # The two full records occupy 0x30..0x174; the break happened before record 3.
    assert report.last_confirmed_offset == 0x174
    assert report.examined_ranges == (OffsetRange(0x30, 0x174),)
    assert report.pending_ranges == (OffsetRange(0x174, 944),)
    assert report.resume_offset == 0x174
    assert report.accepted_records == 2

    # Resuming from the reported offset yields the remaining records in order.
    with get_absolute_path(EVT_SAMPLE).open("rb") as fh:
        resumed = [record.RecordNumber for record in Evt(fh).scan(start_offset=report.resume_offset)]
    assert resumed == [3, 4, 5]


def test_evt_coverage_limit_and_original_order(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path(EVT_SAMPLE).open("rb") as fh:
        baseline = list(Evt(fh))

    with get_absolute_path(EVT_SAMPLE).open("rb") as fh:
        scan = Evt(fh).scan(limit=100)
        records = list(scan)

    assert _numbers_evt(records) == _numbers_evt(baseline) == [1, 2, 3, 4, 5]
    assert scan.coverage.complete is True
    assert scan.coverage.stop_reason is None


def test_evt_coverage_physical_wrap_and_record_number_wrap(get_absolute_path: Callable[[str], Path]) -> None:
    wrapped = _wrapped_evt(_read(get_absolute_path, EVT_SAMPLE))
    scan = Evt(io.BytesIO(wrapped)).scan()
    records = list(scan)

    assert _numbers_evt(records) == [7, 2, 3, 4, 5]
    report = scan.coverage
    assert report.record_number_wrap is True
    assert report.last_record_number == 5
    assert report.pending_ranges == ()

    physical = _physically_wrapped_evt(_read(get_absolute_path, EVT_SAMPLE))
    scan = Evt(io.BytesIO(physical)).scan()
    records = list(scan)
    assert _numbers_evt(records) == [4, 5, 1, 2, 3]
    assert scan.coverage.physical_wrap is True
    # The wrap is visible in physical record order: the pass crosses the EOF
    # boundary and continues at the low side of the file.
    examined_positions = [record.start_offset for record in Evt(io.BytesIO(physical)).iter_refs()]
    assert examined_positions == [0x214, 0x2E0, 0x30, 0xD8, 0x174]
    assert scan.coverage.examined_ranges == (OffsetRange(0x30, 0x3B0),)
    domain = scan.coverage.domains[0]
    assert domain.start == 0x30
    assert domain.end in (0x3B0, 984)
    # The records themselves are all examined; what remains unchecked is the
    # trailing EOF marker and any bytes after the declared ring end.
    assert scan.coverage.examined_ranges == (OffsetRange(0x30, 0x3B0),)
    assert all(span.start >= 0x3B0 for span in scan.coverage.pending_ranges)


def test_evtx_coverage_filtered_pass_matches_early_break_count(get_absolute_path: Callable[[str], Path]) -> None:
    # Two collections with the same visible count: one reads everything and filters
    # down to a single event, the other stops after the first visible event.
    with get_absolute_path(EVTX_SAMPLE).open("rb") as fh:
        filtered_scan = Evtx(fh).scan(predicate=lambda record: record["EventID"] == 5)
        filtered_records = list(filtered_scan)

    with get_absolute_path(EVTX_SAMPLE).open("rb") as fh:
        early_scan = Evtx(fh).scan(limit=1)
        early_records = list(early_scan)

    assert len(filtered_records) == len(early_records) == 1
    assert int(filtered_records[0]["EventRecordID"]) == 5
    assert int(early_records[0]["EventRecordID"]) == 1

    full = filtered_scan.coverage
    stopped = early_scan.coverage
    assert full.complete is True
    assert full.examined_records == 5
    assert full.accepted_records == 1
    assert full.filtered_records == 4
    assert full.pending_ranges == ()

    assert stopped.complete is False
    assert stopped.stop_reason == "limit"
    assert stopped.examined_records == 1
    assert stopped.last_confirmed_offset == 0x1850
    assert stopped.resume_offset == 0x1850
    # The active record area of the only chunk ends at its free_space_offset.
    assert stopped.pending_ranges == (OffsetRange(0x1850, 0x1CB0),)

    with get_absolute_path(EVTX_SAMPLE).open("rb") as fh:
        resumed = [int(record["EventRecordID"]) for record in Evtx(fh).scan(start_offset=stopped.resume_offset)]
    assert resumed == [2, 3, 4, 5]


def test_evtx_coverage_partial_chunk_is_unusable(get_absolute_path: Callable[[str], Path]) -> None:
    data = _read(get_absolute_path, EVTX_SAMPLE)
    # Stop the file before the first chunk finishes: a partial block cannot be parsed.
    truncated = io.BytesIO(data[: 0x1000 + 0x200])
    scan = Evtx(truncated).scan()
    assert list(scan) == []

    report = scan.coverage
    assert report.complete is True
    assert report.examined_ranges == (OffsetRange(0x1000, 0x1200),)
    assert report.rejected_ranges == (OffsetRange(0x1000, 0x1200),)
    # No record was accepted; "confirmed" falls back to the rejected tail.
    assert report.last_accepted_position is None
    assert report.last_confirmed_offset == 0x1200
    assert report.last_position == 0x1200
    assert report.pending_ranges == ()


def test_evtx_coverage_multi_chunk_break_then_resume(get_absolute_path: Callable[[str], Path]) -> None:
    data = _read(get_absolute_path, EVTX_SAMPLE)
    header = data[:0x1000]
    chunk = data[0x1000:0x11000]
    doubled = io.BytesIO(header + chunk + chunk)

    scan = Evtx(doubled).scan(limit=6)
    records = list(scan)
    assert [int(record["EventRecordID"]) for record in records] == [1, 2, 3, 4, 5, 1]

    report = scan.coverage
    assert report.complete is False
    assert report.stop_reason == "limit"
    # Both chunks were opened; the break happened after the first record of chunk 2.
    assert report.last_confirmed_offset == 0x11850
    assert report.resume_offset == 0x11850
    assert report.examined_ranges == (OffsetRange(0x1000, 0x1CB0), OffsetRange(0x11000, 0x11850))
    assert report.pending_ranges == (OffsetRange(0x11850, 0x11CB0),)

    resumed = Evtx(io.BytesIO(header + chunk + chunk)).scan(start_offset=report.resume_offset)
    assert [int(record["EventRecordID"]) for record in resumed] == [2, 3, 4, 5]


def test_coverage_scan_limit_zero_is_empty(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path(EVTX_SAMPLE).open("rb") as fh:
        scan = Evtx(fh).scan(limit=0)
        assert list(scan) == []

    report = scan.coverage
    assert report.complete is False
    assert report.stop_reason == "limit"
    assert report.examined_records == 0
    assert report.last_confirmed_offset is None


def test_evt_coverage_uses_original_physical_offsets(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path(EVT_SAMPLE).open("rb") as fh:
        refs = list(Evt(fh).iter_refs())

    starts = [ref.start_offset for ref in refs]
    ends = [ref.end_offset for ref in refs]
    assert starts == [0x30, 0xD8, 0x174, 0x214, 0x2E0]
    assert ends == [0xD8, 0x174, 0x214, 0x2E0, 0x3B0]
    # The parsed record boundary matches the declared record length.
    for ref in refs:
        assert ref.end_offset - ref.start_offset == ref.record.record.Length
        assert ref.ranges == (OffsetRange(ref.start_offset, ref.end_offset),)


def test_evtx_coverage_bounds_are_physical(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path(EVTX_SAMPLE).open("rb") as fh:
        refs = [ref for ref in Evtx(fh).iter_refs() if ref.outcome != "metadata"]

    start = [ref.start_offset for ref in refs]
    end = [ref.end_offset for ref in refs]
    assert start == [0x1200, 0x1850, 0x1950, 0x1A50, 0x1B80]
    # The last record ends exactly where the chunk's free space begins.
    assert end[-1] == 0x1CB0
    for ref in refs:
        assert ref.ranges == (OffsetRange(ref.start_offset, ref.end_offset),)
        assert ref.start_offset >= ref.chunk_offset
        assert ref.end_offset <= ref.chunk_offset + 0x10000


def test_evt_coverage_report_is_serializable(get_absolute_path: Callable[[str], Path]) -> None:
    with get_absolute_path(EVT_SAMPLE).open("rb") as fh:
        scan = Evt(fh).scan()
        list(scan)

    report = scan.coverage
    payload = report.to_dict()
    assert payload["complete"] is True
    assert payload["examined_ranges"] == [[0x30, 0x3B0]]
    assert payload["pending_ranges"] == []
    text = report.describe()
    assert "examined: 0x30-0x3b0" in text
    assert "unchecked: -" in text
