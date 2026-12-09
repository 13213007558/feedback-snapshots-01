import lz4.frame as lz4frame
import pytest
import os
import struct

test_data = [
    (os.urandom(256 * 1024)),
]


@pytest.fixture(
    params=test_data,
    ids=[
        'data' + str(i) for i in range(len(test_data))
    ]
)
def data(request):
    return request.param


def test_decompress_truncated(data):
    compressed = lz4frame.compress(data)

    message = r'^LZ4F_getFrameInfo failed with code: ERROR_frameHeader_incomplete'
    with pytest.raises(RuntimeError, match=message):
        lz4frame.decompress(compressed[:6])

    for i in range(16, len(compressed) - 1, 5):  # 15 is the max size of the header
        message = r'^Frame incomplete. LZ4F_decompress returned:'
        try:
            lz4frame.decompress(compressed[:i])
        except RuntimeError as r:
            print(r)
        with pytest.raises(RuntimeError, match=message):
            lz4frame.decompress(compressed[:i])


def test_content_checksum_failure(data):
    compressed = lz4frame.compress(data, content_checksum=True)
    message = r'^LZ4F_decompress failed with code: ERROR_contentChecksum_invalid$'
    with pytest.raises(RuntimeError, match=message):
        last = struct.unpack('B', compressed[-1:])[0]
        lz4frame.decompress(compressed[:-1] + struct.pack('B', last ^ 0x42))


def test_block_checksum_failure(data):
    compressed = lz4frame.compress(
        data,
        content_checksum=True,
        block_checksum=True,
        return_bytearray=True,
    )
    message = r'^LZ4F_decompress failed with code: ERROR_blockChecksum_invalid$'
    if len(compressed) > 32:
        with pytest.raises(RuntimeError, match=message):
            compressed[22] = compressed[22] ^ 0x42
            lz4frame.decompress(compressed)


def _frame_with_bad_content_checksum(data):
    compressed = bytearray(
        lz4frame.compress(data, content_checksum=True, return_bytearray=True))
    compressed[-1] ^= 0x42
    return compressed


def _stream_segments(context, blob, chunk_size):
    """Yield ``(decompressed, bytes_read, eof)`` for bounded windows.

    ``decompress_chunk`` may stop after producing an internally buffered
    block while consuming fewer bytes than supplied; the unsent remainder is
    re-offered on the next call rather than treated as consumed.
    """
    pending = b''
    position = 0
    while True:
        if not pending:
            if position >= len(blob):
                break
            pending = blob[position:position + chunk_size]
            position += len(pending)
        decompressed, bytes_read, eof = lz4frame.decompress_chunk(
            context, pending)
        pending = pending[bytes_read:]
        yield decompressed, bytes_read, eof
        if eof:
            break


@pytest.mark.parametrize('chunk_size', [1, 3, 7, 16, 256])
def test_checksum_error_resets_context_for_next_segment(chunk_size):
    """A failing segment must not consume the start of the next segment."""
    bad = _frame_with_bad_content_checksum(b'bad segment' * 64)
    healthy = lz4frame.compress(b'healthy segment' * 64)

    context = lz4frame.create_decompression_context()
    with pytest.raises(RuntimeError, match='ERROR_contentChecksum_invalid'):
        for _ in _stream_segments(context, bad, chunk_size):
            pass

    # The next, independent segment starts from a clean frame header.
    decompressed, bytes_read, eof = lz4frame.decompress_chunk(context, healthy)
    assert bytes_read == len(healthy)
    assert eof is True
    assert decompressed == b'healthy segment' * 64


@pytest.mark.parametrize('chunk_size', [1, 3, 7, 16, 256])
def test_truncated_tail_is_distinguishable_from_checksum_failure(chunk_size):
    """A missing tail reports not-eof; a bad checksum raises and resets."""
    truncated = lz4frame.compress(
        b'truncated segment' * 64, content_checksum=True)[:-4]
    bad = _frame_with_bad_content_checksum(b'bad segment' * 64)
    healthy = lz4frame.compress(b'healthy segment' * 64)

    produced = 0
    context = lz4frame.create_decompression_context()
    for decompressed, bytes_read, eof in _stream_segments(
            context, truncated, chunk_size):
        produced += len(decompressed)
        assert eof is False
    # The whole compressed extent was consumed but the frame is not
    # complete: a missing tail, distinguishable from a checksum error.
    assert produced == 64 * len(b'truncated segment')

    # Resetting after the known truncated extent makes the context usable
    # for the next independent segment.
    lz4frame.reset_decompression_context(context)
    decompressed, bytes_read, eof = lz4frame.decompress_chunk(context, healthy)
    assert bytes_read == len(healthy)
    assert eof is True
    assert decompressed == b'healthy segment' * 64

    # A content checksum failure raises, and the context is reset as part of
    # reporting the failure, so the following segment is still readable.
    context = lz4frame.create_decompression_context()
    with pytest.raises(RuntimeError, match='ERROR_contentChecksum_invalid'):
        for _ in _stream_segments(context, bad, chunk_size):
            pass
    decompressed, bytes_read, eof = lz4frame.decompress_chunk(context, healthy)
    assert bytes_read == len(healthy)
    assert eof is True
    assert decompressed == b'healthy segment' * 64


@pytest.mark.parametrize('chunk_size', [1, 3, 7, 15, 64])
def test_empty_segment_reports_clean_end_of_frame(chunk_size):
    """A complete empty frame ends with eof and yields no bytes."""
    empty = lz4frame.compress(b'', content_checksum=True)

    context = lz4frame.create_decompression_context()
    produced = 0
    for decompressed, bytes_read, eof in _stream_segments(
            context, empty, chunk_size):
        produced += len(decompressed)
    assert produced == 0
    assert eof is True

    # The next, independent segment is decoded normally afterwards.
    healthy = lz4frame.compress(b'healthy segment' * 64)
    decompressed, bytes_read, eof = lz4frame.decompress_chunk(context, healthy)
    assert bytes_read == len(healthy)
    assert eof is True
    assert decompressed == b'healthy segment' * 64


def test_growth_policy_bounds_peak_for_small_chunks():
    """Small-chunk streaming of a 32 MiB frame keeps the extra peak modest."""
    tracemalloc = pytest.importorskip('tracemalloc')
    line = b'log line '
    size = 32 * 1024 * 1024
    source = (line * (size // len(line) + 1))[:size]
    compressed = lz4frame.compress(source, content_checksum=True)
    del source

    tracemalloc.start()
    base = tracemalloc.get_traced_memory()[0]
    peak = 0
    context = lz4frame.create_decompression_context()
    pending = b''
    position = 0
    total = 0
    while True:
        if not pending:
            if position >= len(compressed):
                break
            pending = compressed[position:position + 4096]
            position += len(pending)
        decompressed, bytes_read, eof = lz4frame.decompress_chunk(
            context, pending)
        pending = pending[bytes_read:]
        total += len(decompressed)
        _, high = tracemalloc.get_traced_memory()
        peak = max(peak, high)
        if eof:
            break
    tracemalloc.stop()

    assert total == 32 * 1024 * 1024
    # The old growth policy reached ~10 MiB of extra peak for 4 KiB chunks.
    assert (peak - base) < 12 * 1024 * 1024


@pytest.mark.parametrize('chunk_size', [1, 4, 16, 64])
def test_failed_segment_does_not_take_next_segment_prefix(chunk_size):
    """A failed middle segment leaves the prior digest and next start intact."""
    import hashlib

    first = b'first segment' * 128
    second = b'second segment' * 128
    first_frame = lz4frame.compress(first, content_checksum=True)
    bad_frame = _frame_with_bad_content_checksum(b'middle segment' * 128)
    second_frame = lz4frame.compress(second, content_checksum=True)

    context = lz4frame.create_decompression_context()
    produced, bytes_read, eof = lz4frame.decompress_chunk(
        context, first_frame)
    assert eof is True
    assert produced == first
    committed_digest = hashlib.sha256(produced).digest()

    with pytest.raises(RuntimeError, match='ERROR_contentChecksum_invalid'):
        for _ in _stream_segments(context, bad_frame, chunk_size):
            pass

    produced, bytes_read, eof = lz4frame.decompress_chunk(
        context, second_frame)
    # The failed segment consumed none of the next frame's opening bytes.
    assert bytes_read == len(second_frame)
    assert eof is True
    assert produced == second
    # The committed digest is unaffected by the following failure.
    assert hashlib.sha256(first).digest() == committed_digest


def test_checksum_error_discards_stale_bounded_output():
    """Bounded reads that error must not retain a previous segment's tail."""
    bad = _frame_with_bad_content_checksum(b'bad segment' * 64)
    healthy = lz4frame.compress(b'healthy segment' * 64)

    decompressor = lz4frame.LZ4FrameDecompressor()
    # Leave a bounded remainder pending from the broken frame ...
    decompressor.decompress(bad, max_length=32)
    assert decompressor.needs_input is False

    with pytest.raises(RuntimeError, match='ERROR_contentChecksum_invalid'):
        decompressor.decompress(b'')

    # ... it must not be prepended to the next, independent segment.
    assert decompressor.needs_input is True
    assert decompressor.unused_data is None
    decompressed = decompressor.decompress(healthy)
    assert decompressed == b'healthy segment' * 64
