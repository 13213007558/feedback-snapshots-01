"""Shared byte-budget enforcement for archive writers."""

import io

import pytest

import libarchive
from libarchive import ByteBudget, BudgetExceeded
from libarchive.write import SequentialTarget, custom_writer


FORMAT = 'ustar'
BLOCK = 512

# A ustar archive of these two entries, written in 512-byte blocks, is exactly
# 3072 bytes: six blocks (two headers, two padded bodies and the two-block
# end-of-archive marker). The first four blocks are emitted while the entries
# are being written; the final two only appear when the writer is closed.
FULL_SIZE = 3072
BODY_LIMIT = 1024      # runs out while the second entry's body block is emitted
CLOSING_LIMIT = 2560   # every entry block fits, but the closing packet does not


def add_two_members(archive):
    # one caller hands over a plain bytes object ...
    archive.add_file_from_memory('one.txt', 5, b'hello')
    # ... the other delivers the same kind of content chunk by chunk.
    archive.add_file_from_memory('two.txt', 6, [b'wor', b'ld!'])


def real_output_bytes():
    chunks = []
    with custom_writer(
        lambda data: (chunks.append(data), len(data))[1],
        FORMAT, block_size=BLOCK,
    ) as archive:
        add_two_members(archive)
    return sum(map(len, chunks))


def test_baseline_output_size():
    assert real_output_bytes() == FULL_SIZE


def test_budget_is_shared_across_both_inputs():
    budget = ByteBudget(FULL_SIZE)
    target = SequentialTarget()
    with libarchive.budgeted_sequential_writer(
        FORMAT, budget, block_size=BLOCK,
    ) as (archive, target):
        add_two_members(archive)
    assert target.bytes_received == FULL_SIZE
    assert budget.written == FULL_SIZE
    assert target.closed


@pytest.mark.parametrize('limit,phase', [
    (BODY_LIMIT, 'body'),
    (CLOSING_LIMIT, 'closing'),
])
def test_sequential_target_reports_a_definite_stop(limit, phase):
    with pytest.raises(BudgetExceeded) as excinfo:
        with libarchive.budgeted_sequential_writer(
            FORMAT, limit, block_size=BLOCK,
        ) as (archive, target):
            add_two_members(archive)

    error = excinfo.value
    assert error.phase == phase
    assert error.budget == limit
    assert error.reopenable is False
    assert isinstance(error, libarchive.ArchiveError)

    # The amount recorded on the error matches what really reached the target.
    assert error.bytes_written <= limit
    assert target.bytes_received == error.bytes_written

    # The sequential target is stopped: it cannot be reopened or appended to.
    assert target.stopped is True
    assert not hasattr(target, 'seek')
    with pytest.raises(ValueError):
        target.write(b'more data')


def test_body_failure_happens_before_the_closing_packet():
    with pytest.raises(BudgetExceeded) as excinfo:
        with libarchive.budgeted_sequential_writer(
            FORMAT, BODY_LIMIT, block_size=BLOCK,
        ) as (archive, target):
            add_two_members(archive)
    error = excinfo.value
    assert error.phase == 'body'
    assert error.bytes_written == BODY_LIMIT
    # A body-phase failure aborts before libarchive reaches the close callback.
    assert error.target_closed is False
    assert target.closed is False


def test_closing_failure_counts_bytes_emitted_only_at_close(tmp_path):
    path = tmp_path / 'partial.tar'
    with pytest.raises(BudgetExceeded) as excinfo:
        with libarchive.budgeted_file_writer(
            str(path), FORMAT, CLOSING_LIMIT, block_size=BLOCK,
        ) as archive:
            add_two_members(archive)

    error = excinfo.value
    assert error.phase == 'closing'
    assert error.bytes_written == CLOSING_LIMIT
    # The seekable, file-backed target is closed but can be reopened.
    assert error.target_closed is True
    assert error.reopenable is True
    assert path.stat().st_size == CLOSING_LIMIT
    with open(path, 'rb') as reopened:
        assert reopened.read(4) == b'one.'

    # The closing packet was never written, so the file is a truncated,
    # unterminated archive even though tar can still recover the members.
    with libarchive.file_reader(str(path)) as broken:
        recovered = {
            entry.path: b''.join(entry.get_blocks()) for entry in broken
        }
    assert recovered == {'one.txt': b'hello', 'two.txt': b'world!'}
    assert path.stat().st_size == CLOSING_LIMIT < FULL_SIZE


def test_fresh_target_with_a_full_budget_writes_a_valid_archive(tmp_path):
    path = tmp_path / 'complete.tar'
    with libarchive.budgeted_file_writer(
        str(path), FORMAT, FULL_SIZE, block_size=BLOCK,
    ) as archive:
        add_two_members(archive)

    assert path.stat().st_size == FULL_SIZE
    with libarchive.file_reader(str(path)) as readable:
        entries = {
            entry.path: b''.join(entry.get_blocks()) for entry in readable
        }
    assert entries == {'one.txt': b'hello', 'two.txt': b'world!'}


def test_unlimited_writers_keep_their_original_behaviour():
    stream = io.BytesIO()
    with libarchive.custom_writer(stream.write, FORMAT) as archive:
        assert archive.budget is None
        add_two_members(archive)
    data = stream.getvalue()

    # Same archive format/bytes as an unconstrained write ...
    assert len(data) == real_output_bytes()
    # ... and it round-trips through the reader.
    with libarchive.memory_reader(data) as readable:
        entries = {
            entry.path: b''.join(entry.get_blocks()) for entry in readable
        }
    assert entries == {'one.txt': b'hello', 'two.txt': b'world!'}


def test_bytes_written_tracks_real_output_inside_the_context():
    with custom_writer(lambda data: len(data), FORMAT,
                       block_size=BLOCK, budget=FULL_SIZE) as archive:
        archive.add_file_from_memory('one.txt', 5, b'hello')
        assert archive.bytes_written == BODY_LIMIT
        assert archive.budget.written == BODY_LIMIT
