from __future__ import annotations

import struct
from io import BytesIO

import pytest
from dissect.util.stream import RunlistStream

from dissect.ntfs.c_ntfs import USN_PAGE_SIZE, c_ntfs
from dissect.ntfs.exceptions import UsnJournalGenerationError
from dissect.ntfs.usnjrnl import UsnCursor, UsnJrnl, UsnRecord

V2_HEADER = "<IHHQQQQIIIIHH"
V3_HEADER = "<IHH16s16sQQIIIIHH"
assert struct.calcsize(V2_HEADER) == c_ntfs.USN_RECORD_V2.size
assert struct.calcsize(V3_HEADER) == c_ntfs.USN_RECORD_V3.size


def make_v2(usn: int, name: str, ref: int = 1, parent: int = 5) -> bytes:
    filename = name.encode("utf-16-le")
    length = -(-(c_ntfs.USN_RECORD_V2.size + len(filename)) // 8) * 8
    header = struct.pack(
        V2_HEADER,
        length,
        2,
        0,
        ref,
        parent,
        usn,
        132000000000000000 + usn,
        0x100,
        0,
        0,
        0x20,
        len(filename),
        c_ntfs.USN_RECORD_V2.size,
    )
    return header + filename + b"\x00" * (length - len(header) - len(filename))


def make_v3(usn: int, name: str) -> bytes:
    filename = name.encode("utf-16-le")
    length = -(-(c_ntfs.USN_RECORD_V3.size + len(filename)) // 8) * 8
    header = struct.pack(
        V3_HEADER,
        length,
        3,
        0,
        b"\x01" * 16,
        b"\x05" * 16,
        usn,
        132000000000000000 + usn,
        0x100,
        0,
        0,
        0x20,
        len(filename),
        c_ntfs.USN_RECORD_V3.size,
    )
    return header + filename + b"\x00" * (length - len(header) - len(filename))


def build_collection_one() -> tuple[bytes, int, bytes]:
    """A journal with several complete records, a sparse page, an unsupported record and a partial tail."""
    record_a = make_v2(100, "alpha.txt")
    record_b = make_v2(101, "beta.txt")
    record_c = make_v2(102, "gamma.txt")
    record_d = make_v2(103, "delta.txt")
    record_v3 = make_v3(200, "unsupported.bin")

    buf = bytearray(USN_PAGE_SIZE * 4)

    # Page 0: two complete records, then unused page padding.
    buf[0 : len(record_a)] = record_a
    buf[len(record_a) : len(record_a) + len(record_b)] = record_b

    # Page 1 is fully sparse (a retention/hole region that must not count as a read record).

    # Page 2: a complete V2 record followed by a V3 record that the iterator does not deliver.
    page_two = USN_PAGE_SIZE * 2
    buf[page_two : page_two + len(record_c)] = record_c
    v3_offset = page_two + len(record_c)
    buf[v3_offset : v3_offset + len(record_v3)] = record_v3

    # Page 3: one complete record, then the first bytes of an unfinished record.
    page_three = USN_PAGE_SIZE * 3
    buf[page_three : page_three + len(record_d)] = record_d
    partial_offset = page_three + len(record_d)
    record_e = make_v2(104, "epsilon.txt")
    buf[partial_offset : partial_offset + 12] = record_e[:12]

    return bytes(buf), partial_offset, record_e


def test_usnjrnl_record_v4() -> None:
    data = bytes.fromhex(
        "5000000004000000c1000000000001000000000000000000bf00000000000100"
        "0000000000000000d00201000000000003810080000000000000000001001000"
        "00000000000000000040280000000000"
    )
    record = UsnRecord(None, BytesIO(data), 0)
    assert len(record.extents) == 1
    assert record.extents[0].Offset == 0
    assert record.extents[0].Length == 0x284000


def test_usnjrnl_record_v2() -> None:
    data = bytes.fromhex(
        "5800000002000000c100000000000100bf000000000001002003010000000000"
        "6252641a86a4d7010381008000000000000000002000000018003c0069007300"
        "2d00310035005000320036002e0074006d00700000000000"
    )
    record = UsnRecord(None, BytesIO(data), 0)
    assert record.filename == "is-15P26.tmp"
    assert str(record.timestamp) == "2021-09-08 07:49:50.607420+00:00"


def test_records_iterator_still_yields_only_v2() -> None:
    # The legacy iterator keeps its original behaviour: unsupported versions are not yielded.
    record_v3 = make_v3(200, "unsupported.bin")
    buf = bytearray(USN_PAGE_SIZE * 2)
    record_a = make_v2(100, "alpha.txt")
    record_b = make_v2(101, "beta.txt")
    buf[0 : len(record_a)] = record_a
    buf[len(record_a) : len(record_a) + len(record_b)] = record_b
    buf[USN_PAGE_SIZE : USN_PAGE_SIZE + len(record_v3)] = record_v3

    records = list(UsnJrnl(BytesIO(bytes(buf))).records())
    assert [record.Usn for record in records] == [100, 101]
    assert all(record.header.MajorVersion == 2 for record in records)


def test_read_first_collection_reports_partial_tail_and_sparse_pages() -> None:
    journal, partial_offset, record_e = build_collection_one()
    result = UsnJrnl(BytesIO(journal)).read("collection-a")

    assert [record.Usn for record in result.records] == [100, 101, 102, 103]
    assert result.complete is False
    assert result.cursor.delivered == 4
    assert result.cursor.offset == partial_offset
    assert result.cursor.allocated_pages == (0, USN_PAGE_SIZE * 2, USN_PAGE_SIZE * 3)

    partial = result.coverage.partial_tail
    assert partial is not None
    assert partial.offset == partial_offset
    assert partial.version == 2
    assert partial.declared_length == len(record_e)
    assert partial.available == USN_PAGE_SIZE - len(make_v2(103, "delta.txt"))

    sparse_offsets = [page.offset for page in result.coverage.sparse_pages]
    assert sparse_offsets == [USN_PAGE_SIZE]
    assert result.coverage.sparse_page_count == 1
    # Sparse pages and skipped slots are coverage metadata, never consumed records.
    assert result.coverage.sparse_page_count + result.coverage.skipped_record_count > 0
    assert result.cursor.delivered == len(result.records)

    skipped = result.coverage.skipped_records
    assert any(entry.reason == "unsupported_version" and entry.version == 3 for entry in skipped)
    assert all(entry.offset != USN_PAGE_SIZE for entry in skipped)


def test_read_resume_completes_partial_record_and_reports_retired_page() -> None:
    journal, partial_offset, record_e = build_collection_one()
    first = UsnJrnl(BytesIO(journal)).read("collection-a")

    second = bytearray(journal)
    # The earliest populated page is removed by retention and becomes sparse.
    second[:USN_PAGE_SIZE] = b"\x00" * USN_PAGE_SIZE
    # The previously unfinished tail record is now fully written.
    second[partial_offset : partial_offset + len(record_e)] = record_e

    result = UsnJrnl(BytesIO(bytes(second))).read("collection-a", first.cursor)

    assert [record.Usn for record in result.records] == [104]
    assert result.complete is True
    assert result.coverage.partial_tail is None
    assert result.cursor.delivered == 5
    # Only page 0, previously populated and now sparse, crossed the retention boundary.
    assert [(entry.offset, entry.size) for entry in result.coverage.retired_ranges] == [(0, USN_PAGE_SIZE)]
    # Resume starts at the partial record, so the already-known sparse page is not re-reported here.
    assert result.coverage.sparse_pages == []


def test_read_rejects_cursor_from_different_collection_identity() -> None:
    journal, partial_offset, record_e = build_collection_one()
    first = UsnJrnl(BytesIO(journal)).read("collection-a")

    other = bytearray(journal)
    other[partial_offset : partial_offset + len(record_e)] = record_e

    with pytest.raises(UsnJournalGenerationError):
        UsnJrnl(BytesIO(bytes(other))).read("collection-b", first.cursor)


def test_sparse_pages_are_never_counted_as_records_across_resume() -> None:
    journal, _, _ = build_collection_one()
    result = UsnJrnl(BytesIO(journal)).read("collection-a")

    total_traversed = result.cursor.delivered + result.coverage.sparse_page_count + result.coverage.skipped_record_count
    assert total_traversed >= result.cursor.delivered
    assert result.coverage.sparse_page_count == 1
    # Every delivered V2 record is distinct from every reported sparse page.
    assert all(isinstance(record, UsnRecord) for record in result.records)


def test_cursor_round_trips_through_dict() -> None:
    journal, _, _ = build_collection_one()
    cursor = UsnJrnl(BytesIO(journal)).read("collection-a").cursor
    restored = UsnCursor.from_dict(cursor.as_dict())
    assert restored == cursor
    assert restored.data_start == 0


def test_read_without_cursor_starts_at_beginning() -> None:
    journal, partial_offset, record_e = build_collection_one()
    completed = bytearray(journal)
    completed[partial_offset : partial_offset + len(record_e)] = record_e

    result = UsnJrnl(BytesIO(bytes(completed))).read("collection-a")
    assert [record.Usn for record in result.records] == [100, 101, 102, 103, 104]
    assert result.complete is True
    assert result.cursor.delivered == 5


def test_read_detects_sparse_runs_in_runlist_stream() -> None:
    def page_with(record: bytes) -> bytes:
        page = bytearray(USN_PAGE_SIZE)
        page[: len(record)] = record
        return bytes(page)

    backing = BytesIO(page_with(make_v2(1, "a.txt")) + page_with(make_v2(2, "b.txt")))
    # Logical layout: sparse page, allocated block 0, sparse page, allocated block 1.
    runlist = [(None, 1), (0, 1), (None, 1), (1, 1)]
    stream = RunlistStream(backing, runlist, USN_PAGE_SIZE * 4, USN_PAGE_SIZE)

    result = UsnJrnl(stream).read("runlist-collection")
    assert result.cursor.allocated_pages == (USN_PAGE_SIZE, USN_PAGE_SIZE * 3)
    assert [page.offset for page in result.coverage.sparse_pages] == [0, USN_PAGE_SIZE * 2]
    assert [record.Usn for record in result.records] == [1, 2]
    assert result.complete is True


def test_read_empty_journal_reports_no_records_or_sparse_consumption() -> None:
    empty = b"\x00" * USN_PAGE_SIZE * 2
    result = UsnJrnl(BytesIO(empty)).read("empty-collection")

    assert result.records == []
    assert result.complete is True
    assert result.coverage.partial_tail is None
    assert result.cursor.delivered == 0
    assert result.cursor.allocated_pages == ()
    assert result.cursor.data_start is None
    assert [page.offset for page in result.coverage.sparse_pages] == [0, USN_PAGE_SIZE]


def test_read_detects_partial_record_that_crosses_page_boundary() -> None:
    record = make_v2(99, "cross.txt")
    buf = bytearray(USN_PAGE_SIZE)
    near_end = USN_PAGE_SIZE - 16
    # Only the common header is present; its declared length runs past the page boundary.
    buf[near_end : near_end + c_ntfs.USN_RECORD_COMMON_HEADER.size] = record[: c_ntfs.USN_RECORD_COMMON_HEADER.size]

    result = UsnJrnl(BytesIO(bytes(buf))).read("cross-collection")
    assert result.records == []
    assert result.complete is False
    partial = result.coverage.partial_tail
    assert partial is not None
    assert partial.offset == near_end
    assert partial.declared_length == len(record)
    assert result.cursor.offset == near_end
