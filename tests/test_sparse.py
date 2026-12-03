"""Acceptance tests for the offset-faithful, sparse-aware block reader.

The archive is built entirely in memory (no filesystem holes are needed) and
contains three members:

* ``sparse.bin``  - a sparse file with real data, holes and real zero bytes
* ``realzero.bin`` - a regular file whose stored bytes happen to be all zeros
* ``tail.txt``    - an ordinary trailing member, used to prove sequential
                    traversal keeps working after sparse/error handling
"""

import hashlib
from ctypes import byref, c_size_t, c_void_p, create_string_buffer, cast

import pytest

from libarchive import ffi, memory_reader
from libarchive.entry import (
    ArchiveEntry, ConsumedArchiveEntry, PassedArchiveEntry,
)
from libarchive.exception import SparseBudgetError, SparseOffsetError
from libarchive.write import ArchiveWrite, new_archive_write


LOGICAL_SIZE = 4096

# sparse.bin layout (logical offsets):
#   [0, 4)         real data b'AAAA'
#   [4, 2048)      hole
#   [2048, 2056)   8 *real* zero bytes (stored, not a hole)
#   [2056, 2060)   real data b'CCCC'
#   [2060, 4096)   hole
SECOND_RANGE = b'\x00' * 8 + b'CCCC' + b'\x00' * (2048 - 12)
SPARSE_SEGMENTS = [(0, b'AAAA'), (2048, SECOND_RANGE)]
SPARSE_MAP = [(0, 4), (2048, 2048)]

REALZERO_DATA = b'\x00' * 100 + b'Z' * 5
TAIL_DATA = b'tail-data-123'


def _expected_logical():
    logical = bytearray(LOGICAL_SIZE)
    logical[0:4] = b'AAAA'
    logical[2048:4096] = SECOND_RANGE
    return bytes(logical)


def _build_archive(format_name='pax_restricted', capacity=200_000,
                   zero_block_size=512):
    buf = create_string_buffer(capacity)
    used = c_size_t()
    with new_archive_write(format_name) as write_p:
        ffi.write_open_memory(
            write_p, cast(buf, c_void_p), capacity, byref(used)
        )
        writer = ArchiveWrite(write_p)
        writer.add_sparse_file_from_memory(
            'sparse.bin', LOGICAL_SIZE, SPARSE_SEGMENTS, SPARSE_MAP,
            zero_block_size=zero_block_size,
        )
        writer.add_file_from_memory('realzero.bin', len(REALZERO_DATA),
                                    REALZERO_DATA)
        writer.add_file_from_memory('tail.txt', len(TAIL_DATA), TAIL_DATA)
    return bytes(buf.raw[:used.value])


def _entries(blob):
    with memory_reader(blob) as archive:
        return list(archive)


def test_archive_members_and_sparse_map():
    blob = _build_archive()
    entries = _entries(blob)
    assert [entry.pathname for entry in entries] == [
        'sparse.bin', 'realzero.bin', 'tail.txt'
    ]
    sparse, realzero, tail = entries
    assert sparse.size == LOGICAL_SIZE
    assert sparse.sparse_map == SPARSE_MAP
    # Regular members carry no sparse information.
    assert realzero.sparse_map == []
    assert tail.sparse_map == []


def test_holes_are_offset_gaps_and_real_zeros_are_contiguous():
    """A hole shows up as a gap; genuinely stored zeros stay a real block."""
    blob = _build_archive()
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        blocks = list(sparse.get_blocks_with_offsets())

    # Only the two data ranges are returned: the hole [4, 2048) is a gap, not
    # a block of zeros, and the trailing hole [2060, 4096) yields nothing.
    assert [(offset, len(data)) for offset, data in blocks] == [
        (0, 4), (2048, 2048),
    ]
    # The second block really starts with eight stored zero bytes followed by
    # data: proof that real zeros and holes are not conflated.
    assert blocks[1][1][:8] == b'\x00' * 8
    assert blocks[1][1][8:12] == b'CCCC'

    with memory_reader(blob) as archive:
        iterator = iter(archive)
        next(iterator)  # sparse.bin
        realzero = next(iterator)
        zero_blocks = list(realzero.get_blocks_with_offsets())
    # A non-sparse file is a single contiguous block starting at offset 0,
    # even though most of its bytes are zero.
    assert len(zero_blocks) == 1
    offset, data = zero_blocks[0]
    assert offset == 0 and data == REALZERO_DATA


def test_block_sizes_follow_libarchive_and_can_vary():
    """The reader reports the real per-read offsets and varying block sizes."""
    blob = _build_archive()
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        offsets_sizes = [
            (offset, len(data))
            for offset, data in sparse.get_blocks_with_offsets()
        ]
    # The two stored ranges have very different lengths (4 vs 2048), and both
    # are surfaced as their own block rather than being re-buffered to a fixed
    # size or padded to the entry's logical length.
    assert offsets_sizes == [(0, 4), (2048, 2048)]
    assert offsets_sizes[0][1] != offsets_sizes[1][1]


def test_materializing_holes_reconstructs_exact_content():
    blob = _build_archive()
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        segments = list(
            sparse.get_blocks_with_offsets(materialize_holes=True)
        )

    # Reassemble using the offsets, as a non-sparse target would.
    reconstructed = bytearray(LOGICAL_SIZE)
    for offset, data in segments:
        reconstructed[offset:offset + len(data)] = data
    reconstructed = bytes(reconstructed)

    assert reconstructed == _expected_logical()
    # The hole is emitted explicitly at its logical offset.
    assert (4, b'\x00' * (2048 - 4)) in segments
    # Content digest matches the full logical file.
    assert hashlib.sha256(reconstructed).hexdigest() == (
        hashlib.sha256(_expected_logical()).hexdigest()
    )


def test_materialization_does_not_allocate_the_whole_file_at_once():
    # A very large logical size with tiny data: materialization must stream
    # bounded zero chunks instead of handing back one giant byte string.
    big_size = 1 << 22  # 4 MiB logical, almost entirely a hole
    capacity = 100_000
    buf = create_string_buffer(capacity)
    used = c_size_t()
    with new_archive_write('pax_restricted') as write_p:
        ffi.write_open_memory(write_p, cast(buf, c_void_p), capacity,
                              byref(used))
        ArchiveWrite(write_p).add_sparse_file_from_memory(
            'big.bin', big_size, [(0, b'X' * 8)], [(0, 8)],
            zero_block_size=4096,
        )
    blob = bytes(buf.raw[:used.value])

    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        chunk_sizes = [
            len(data)
            for _, data in sparse.get_blocks_with_offsets(
                materialize_holes=True, hole_block_size=4096
            )
        ]
    # Every yielded chunk (including the streamed trailing hole) is bounded.
    assert chunk_sizes
    assert max(chunk_sizes) <= 4096
    assert sum(chunk_sizes) == big_size


def test_hole_budget_blocks_materialization_lazily():
    blob = _build_archive()

    # Budget smaller than the first hole (2044 bytes): the error must only be
    # raised once the generator reaches that hole, not up front, and the real
    # data block before the hole is still delivered.
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        gen = sparse.get_blocks_with_offsets(
            materialize_holes=True, hole_budget=100
        )
        first_offset, first_data = next(gen)
        assert first_offset == 0 and first_data == b'AAAA'
        with pytest.raises(SparseBudgetError) as exc:
            next(gen)
        error = exc.value
        assert error.requested == 2048 - 4
        assert error.budget == 100
        assert error.remaining == 100
        assert error.offset == 4

    # A budget large enough for every hole materializes the whole file.
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        total = sum(
            len(data)
            for _, data in sparse.get_blocks_with_offsets(
                materialize_holes=True, hole_budget=LOGICAL_SIZE
            )
        )
    assert total == LOGICAL_SIZE


def test_budget_is_ignored_when_holes_are_not_materialized():
    blob = _build_archive()
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        # Even a zero budget never trips because no hole bytes are produced.
        blocks = list(
            sparse.get_blocks_with_offsets(
                materialize_holes=False, hole_budget=0
            )
        )
    assert [(offset, len(data)) for offset, data in blocks] == [
        (0, 4), (2048, 2048),
    ]


def test_trailing_hole_respects_budget():
    # File whose only data is at the start; everything after it is a trailing
    # hole detected at ARCHIVE_EOF rather than between two blocks.
    size = 8192
    capacity = 60_000
    buf = create_string_buffer(capacity)
    used = c_size_t()
    with new_archive_write('pax_restricted') as write_p:
        ffi.write_open_memory(write_p, cast(buf, c_void_p), capacity,
                              byref(used))
        ArchiveWrite(write_p).add_sparse_file_from_memory(
            'trailing.bin', size, [(0, b'HEAD')], [(0, 4)],
            zero_block_size=4096,
        )
    blob = bytes(buf.raw[:used.value])

    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        gen = sparse.get_blocks_with_offsets(
            materialize_holes=True, hole_budget=100
        )
        assert next(gen) == (0, b'HEAD')
        with pytest.raises(SparseBudgetError) as exc:
            next(gen)
        assert exc.value.offset == 4
        assert exc.value.requested == size - 4


def test_offset_validation_failure(monkeypatch):
    """A non-monotonic offset from libarchive is rejected, not treated as data."""
    blob = _build_archive()
    real_read_data_block = ffi.read_data_block

    def broken_read_data_block(archive_p, buff_p, size_p, offset_p):
        result = real_read_data_block(archive_p, buff_p, size_p, offset_p)
        if result != ffi.ARCHIVE_EOF:
            # Force the second stored block backwards, onto the first one.
            if offset_p._obj.value != 0:
                offset_p._obj.value = 0
        return result

    monkeypatch.setattr(ffi, 'read_data_block', broken_read_data_block)
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        with pytest.raises(SparseOffsetError) as exc:
            list(sparse.get_blocks_with_offsets())
        assert exc.value.offset == 0
        assert exc.value.expected == 4


def test_block_beyond_declared_size_is_rejected(monkeypatch):
    blob = _build_archive()
    real_read_data_block = ffi.read_data_block

    def oversized(archive_p, buff_p, size_p, offset_p):
        result = real_read_data_block(archive_p, buff_p, size_p, offset_p)
        if result != ffi.ARCHIVE_EOF:
            offset_p._obj.value = LOGICAL_SIZE + 1
        return result

    monkeypatch.setattr(ffi, 'read_data_block', oversized)
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        with pytest.raises(SparseOffsetError):
            list(sparse.get_blocks_with_offsets())


def test_sequential_traversal_continues_after_sparse_and_error_reads():
    blob = _build_archive()

    # Even after fully consuming the sparse member, the trailing members remain
    # reachable through ordinary sequential iteration.
    with memory_reader(blob) as archive:
        iterator = iter(archive)
        sparse = next(iterator)
        list(sparse.get_blocks_with_offsets())
        assert isinstance(sparse, ConsumedArchiveEntry)

        realzero = next(iterator)
        assert isinstance(sparse, PassedArchiveEntry)
        assert realzero.pathname == 'realzero.bin'
        tail = next(iterator)
        assert tail.pathname == 'tail.txt'
        assert b''.join(data for _, data in tail.get_blocks_with_offsets()) \
            == TAIL_DATA

    # A budget failure must not poison the archive stream: the next entry can
    # still be read after the faulty member is abandoned.
    with memory_reader(blob) as archive:
        iterator = iter(archive)
        sparse = next(iterator)
        gen = sparse.get_blocks_with_offsets(
            materialize_holes=True, hole_budget=0
        )
        next(gen)
        with pytest.raises(SparseBudgetError):
            next(gen)
        # Move on regardless of the aborted sparse member.
        realzero = next(iterator)
        tail = next(iterator)
        assert realzero.pathname == 'realzero.bin'
        assert tail.pathname == 'tail.txt'
        assert b''.join(tail.get_blocks()) == TAIL_DATA


def test_legacy_get_blocks_keeps_sequential_semantics():
    """The old interface is unchanged: the full logical stream, no offsets."""
    blob = _build_archive()
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        legacy = b''.join(sparse.get_blocks())
        assert isinstance(sparse, ConsumedArchiveEntry)
        with pytest.raises(TypeError):
            sparse.get_blocks()
        with pytest.raises(TypeError):
            sparse.get_blocks_with_offsets()

    # archive_read_data always yields the complete logical content, with holes
    # expanded to zeros: identical bytes to an explicit materialization.
    assert legacy == _expected_logical()
    assert len(legacy) == LOGICAL_SIZE

    # The offset-faithful reader, by contrast, exposes only stored blocks when
    # holes are skipped.
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        skipped = b''.join(
            data for _, data in sparse.get_blocks_with_offsets()
        )
    assert len(skipped) == 4 + 2048
    assert skipped == b'AAAA' + SECOND_RANGE


def test_reader_requires_linked_entry():
    entry = ArchiveEntry(pathname='loose.bin', size=10)
    with pytest.raises(TypeError):
        list(entry.get_blocks_with_offsets())


def test_negative_budget_is_rejected():
    blob = _build_archive()
    with memory_reader(blob) as archive:
        sparse = next(iter(archive))
        with pytest.raises(ValueError):
            list(sparse.get_blocks_with_offsets(
                materialize_holes=True, hole_budget=-1
            ))


def test_sparse_writer_rejects_overlapping_and_oversized_segments():
    capacity = 60_000
    buf = create_string_buffer(capacity)
    used = c_size_t()
    with new_archive_write('pax_restricted') as write_p:
        ffi.write_open_memory(write_p, cast(buf, c_void_p), capacity,
                              byref(used))
        writer = ArchiveWrite(write_p)
        with pytest.raises(ValueError):
            writer.add_sparse_file_from_memory(
                'bad.bin', 16, [(0, b'ab'), (1, b'cd')],
                [(0, 2), (1, 2)],
            )
        with pytest.raises(ValueError):
            writer.add_sparse_file_from_memory(
                'bad.bin', 4, [(0, b'abcde')], [(0, 5)],
            )
