"""Tests for the sync/async framed archive verifiers.

The two entry points must be interchangeable at every request boundary: the
same wire bytes yield identical ``RecordResult`` sequences whether read
synchronously or asynchronously.  These tests use plain ``asyncio.run`` so
they do not require pytest-asyncio.
"""
import asyncio
import io
import time
import tracemalloc

import pytest

from thriftpy2.transport import TTransportException
from thriftpy2.transport.archive import (
    DEFAULT_MAX_RECORD_SIZE,
    HEADER_SIZE,
    RecordResult,
    RecordStatus,
    TArchiveVerifier,
    encode_record,
)
from thriftpy2.contrib.aio.transport.archive import TAsyncArchiveVerifier
from thriftpy2.transport.framed import TFramedTransport
from thriftpy2.transport.memory import TMemoryBuffer


class ChunkedSource:
    """Yield at most ``chunk`` bytes per read, emulating healthy short reads.

    Mirrors how a socket can return fewer bytes than requested without the
    stream being finished.
    """

    def __init__(self, data, chunk=2, record_calls=False):
        self._data = data
        self._pos = 0
        self._chunk = chunk
        self.requests = [] if record_calls else None

    def read(self, sz):
        if self.requests is not None:
            self.requests.append(sz)
        if self._pos >= len(self._data):
            return b""
        take = min(sz, self._chunk, len(self._data) - self._pos)
        piece = self._data[self._pos:self._pos + take]
        self._pos += take
        return piece


class AsyncChunkedSource(ChunkedSource):
    async def read(self, sz):
        return super().read(sz)


class EofRaisingSource:
    """Behave like a TSocket: raise END_OF_FILE instead of returning b''."""

    def __init__(self, data):
        self._inner = ChunkedSource(data, chunk=3)

    def read(self, sz):
        piece = self._inner.read(sz)
        if not piece:
            raise TTransportException(
                type=TTransportException.END_OF_FILE,
                message="TSocket read 0 bytes",
            )
        return piece


class AsyncEofRaisingSource(EofRaisingSource):
    async def read(self, sz):
        return super().read(sz)


def _run(verifier_coro):
    return asyncio.run(verifier_coro)


def _key(result):
    return (result.status, result.offset, result.declared_size, result.payload)


def _assert_parity(wire, **kwargs):
    sync_results = TArchiveVerifier(ChunkedSource(wire), **kwargs).read_all()
    async_results = _run(
        TAsyncArchiveVerifier(AsyncChunkedSource(wire), **kwargs).read_all()
    )
    assert [_key(r) for r in sync_results] == [_key(r) for r in async_results]
    return sync_results, async_results


def test_healthy_short_reads_deliver_full_records():
    wire = b"".join(encode_record(b"rec-%03d" % i) for i in range(10))
    results, _ = _assert_parity(wire)
    records = [r for r in results if r.status is RecordStatus.RECORD]
    assert len(records) == 10
    assert [r.payload for r in records] == [b"rec-%03d" % i for i in range(10)]
    assert results[-1].status is RecordStatus.END


def test_clean_end_on_boundary_reports_end_not_truncated():
    wire = encode_record(b"only")
    sync = TArchiveVerifier(io.BytesIO(wire)).read_all()
    async_ = _run(TAsyncArchiveVerifier(
        AsyncChunkedSource(wire)).read_all())
    for results in (sync, async_):
        assert results[-1].status is RecordStatus.END
        # End offset points at the exact boundary after the full record.
        assert results[-1].offset == len(wire)
        assert results[-1].payload == b""


def test_empty_archive_is_immediate_end_at_offset_zero():
    results, _ = _assert_parity(b"")
    assert results == [RecordResult(RecordStatus.END, 0)]


def test_zero_length_record_is_a_record_then_end():
    wire = encode_record(b"")
    results, _ = _assert_parity(wire)
    assert [r.status for r in results] == [RecordStatus.RECORD, RecordStatus.END]
    assert results[0].declared_size == 0
    assert results[0].payload == b""
    assert results[0].offset == 0
    assert results[1].offset == HEADER_SIZE


def test_truncated_body_keeps_delivered_bytes_and_original_offset():
    payload = b"0123456789"
    wire = encode_record(payload)
    cut = len(wire) - 4  # full header, only part of the body arrives
    results, _ = _assert_parity(wire[:cut])
    terminal = results[-1]
    assert terminal.status is RecordStatus.TRUNCATED
    assert terminal.offset == 0
    assert terminal.declared_size == len(payload)
    assert terminal.payload == payload[:cut - HEADER_SIZE]
    # Delivered bytes must not be rewritten or dropped by the later EOF.
    assert terminal.payload == wire[HEADER_SIZE:cut]


def test_truncated_header_is_truncated_with_empty_payload():
    wire = encode_record(b"abcdef")
    results, _ = _assert_parity(wire[:2])  # only two of four header bytes
    terminal = results[-1]
    assert terminal.status is RecordStatus.TRUNCATED
    assert terminal.offset == 0
    assert terminal.payload == b""


def test_end_of_file_exception_matches_empty_buffer_status():
    wire = encode_record(b"abc") + encode_record(b"def")
    raising = TArchiveVerifier(EofRaisingSource(wire)).read_all()
    buffering = TArchiveVerifier(ChunkedSource(wire)).read_all()
    async_raising = _run(
        TAsyncArchiveVerifier(AsyncEofRaisingSource(wire)).read_all())
    expected = [_key(r) for r in buffering]
    assert [_key(r) for r in raising] == expected
    assert [_key(r) for r in async_raising] == expected


def test_oversized_declared_size_terminates_without_reading_body():
    huge = 100 * 1024 * 1024
    wire = __import__("struct").pack("!i", huge) + b"few bytes"
    source = ChunkedSource(wire, record_calls=True)
    results = TArchiveVerifier(source, max_record_size=2048).read_all()
    terminal = results[-1]
    assert terminal.status is RecordStatus.OVERSIZE
    assert terminal.declared_size == huge
    assert terminal.offset == 0
    # Never request the advertised body: only the 4-byte header is consumed.
    assert all(req <= HEADER_SIZE for req in source.requests)


def test_negative_declared_size_is_invalid():
    wire = __import__("struct").pack("!i", -7) + b"x"
    results, _ = _assert_parity(wire)
    terminal = results[-1]
    assert terminal.status is RecordStatus.INVALID_SIZE
    assert terminal.declared_size == -7
    assert terminal.offset == 0


def test_terminal_state_blocks_further_reads():
    verifier = TArchiveVerifier(io.BytesIO(b""))
    assert verifier.read_record().status is RecordStatus.END
    assert verifier.is_terminal
    with pytest.raises(RuntimeError):
        verifier.read_record()

    async def verifier_check():
        async_verifier = TAsyncArchiveVerifier(AsyncChunkedSource(b""))
        assert (await async_verifier.read_record()).status is RecordStatus.END
        with pytest.raises(RuntimeError):
            await async_verifier.read_record()

    _run(verifier_check())


def test_result_is_immutable_after_delivery():
    verifier = TArchiveVerifier(io.BytesIO(encode_record(b"abc")))
    result = verifier.read_record()
    with pytest.raises(Exception):
        result.payload = b"changed"  # type: ignore[misc]
    with pytest.raises(Exception):
        result.status = RecordStatus.END  # type: ignore[misc]


def test_three_hundred_records_finish_quickly():
    wire = b"".join(encode_record(b"x" * 16) for _ in range(300))

    start = time.perf_counter()
    sync_results = TArchiveVerifier(ChunkedSource(wire, chunk=7)).read_all()
    sync_elapsed = time.perf_counter() - start

    start = time.perf_counter()
    async_results = _run(
        TAsyncArchiveVerifier(AsyncChunkedSource(wire, chunk=7)).read_all()
    )
    async_elapsed = time.perf_counter() - start

    assert sum(r.status is RecordStatus.RECORD for r in sync_results) == 300
    assert [_key(r) for r in sync_results] == [_key(r) for r in async_results]
    assert sync_elapsed < 3.0
    assert async_elapsed < 3.0


def test_memory_does_not_grow_with_undeclared_arriving_bytes():
    huge = 100 * 1024 * 1024
    wire = __import__("struct").pack("!i", huge) + b"only-a-handful"

    tracemalloc.start()
    base = tracemalloc.take_snapshot()
    TArchiveVerifier(ChunkedSource(wire), max_record_size=200 * 1024 * 1024) \
        .read_all()
    peak = tracemalloc.get_traced_memory()[1]
    current = tracemalloc.take_snapshot()
    tracemalloc.stop()

    stats = current.compare_to(base, "lineno")
    attributed = sum(stat.size_diff for stat in stats if stat.size_diff > 0)
    # No allocation proportional to the 100 MiB advertised record.
    assert attributed < 2 * 1024 * 1024
    assert peak < 8 * 1024 * 1024


def test_interoperates_with_tframed_transport_wire_layout():
    framed = TFramedTransport(TMemoryBuffer())
    framed.write(b"frame-body")
    framed.flush()
    wire = framed.getvalue()

    sync = TArchiveVerifier(io.BytesIO(wire)).read_all()
    async_ = _run(TAsyncArchiveVerifier(
        AsyncChunkedSource(wire)).read_all())
    assert sync[0].status is RecordStatus.RECORD
    assert sync[0].payload == b"frame-body"
    assert [_key(r) for r in sync] == [_key(r) for r in async_]

    # And our encoder is accepted by the framed transport reader.
    decoded = TFramedTransport(TMemoryBuffer(encode_record(b"round-trip")))
    assert decoded.read(10) == b"round-trip"


def test_default_max_record_size_constant_is_bounded():
    assert DEFAULT_MAX_RECORD_SIZE == 64 * 1024 * 1024
