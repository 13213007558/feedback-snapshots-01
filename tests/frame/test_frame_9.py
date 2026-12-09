import array
import os
import io
import pickle
import sys
import threading
import lz4.frame
import pytest


def test_issue_172_1(tmp_path):
    """Test reproducer for issue 172

    Issue 172 is a reported failure occurring on Windows 10 only. This bug was
    due to incorrect handling of Py_ssize_t types when doing comparisons and
    using them as a size when allocating memory.

    """
    input_data = 8 * os.urandom(1024)
    thread_id = threading.get_native_id()

    with lz4.frame.open(tmp_path / f'testfile_small_{thread_id}', 'wb') as fp:
        bytes_written = fp.write(input_data)  # noqa: F841

    with lz4.frame.open(tmp_path / f'testfile_small_{thread_id}', 'rb') as fp:
        data = fp.read(10)
        assert len(data) == 10


def test_issue_172_2(tmp_path):
    input_data = 9 * os.urandom(1024)
    thread_id = threading.get_native_id()
    with lz4.frame.open(tmp_path / f'testfile_small_{thread_id}', 'w') as fp:
        bytes_written = fp.write(input_data)  # noqa: F841

    with lz4.frame.open(tmp_path / f'testfile_small_{thread_id}', 'r') as fp:
        data = fp.read(10)
        assert len(data) == 10


def test_issue_172_3(tmp_path):
    input_data = 9 * os.urandom(1024)
    thread_id = threading.get_native_id()
    with lz4.frame.open(tmp_path / f'testfile_small_{thread_id}', 'wb') as fp:
        bytes_written = fp.write(input_data)  # noqa: F841

    with lz4.frame.open(tmp_path / f'testfile_small_{thread_id}', 'rb') as fp:
        data = fp.read(10)
        assert len(data) == 10

    with lz4.frame.open(tmp_path / f'testfile_small_{thread_id}', 'rb') as fp:
        data = fp.read(16 * 1024 - 1)
        assert len(data) == 9 * 1024
        assert data == input_data


def test_issue_227_1():
    q = array.array('Q', [1, 2, 3, 4, 5])
    LENGTH = len(q) * q.itemsize

    with lz4.frame.open(io.BytesIO(), 'w') as f:
        assert f.write(q) == LENGTH
        assert f.tell() == LENGTH


@pytest.mark.skipif(
    sys.version_info < (3, 8),
    reason="PickleBuffer only available in Python 3.8 or greater"
)
def test_issue_227_2():
    q = array.array('Q', [1, 2, 3, 4, 5])

    c = lz4.frame.compress(q)
    d = lz4.frame.LZ4FrameDecompressor().decompress(pickle.PickleBuffer(c))

    assert memoryview(q).tobytes() == d


def _decompress_chunks_max_length(compressed, max_length):
    """Decompress feeding the whole input once at a time, honoring needs_input.

    Returns the concatenated output. Raises if needs_input is reported while
    decompression can still yield buffered output without further input.
    """
    decompressor = lz4.frame.LZ4FrameDecompressor()
    output = bytearray()
    source = compressed
    while not decompressor.eof:
        chunk = decompressor.decompress(source, max_length=max_length)
        output += chunk
        if decompressor.eof:
            break
        if decompressor.needs_input:
            # No more compressed input exists; buffered output must be drained
            # via empty-input calls or the tail of the frame would be lost.
            while True:
                tail = decompressor.decompress(b"", max_length=max_length)
                if not tail:
                    break
                output += tail
                if decompressor.eof:
                    break
            break
        source = b""
    return bytes(output)


@pytest.mark.parametrize("max_length", [1, 3, 257, 4096])
@pytest.mark.parametrize("compression_level", [0, 9, 16])
def test_max_length_does_not_truncate_output(max_length, compression_level):
    """Reaching max_length must not be reported as needing more input."""
    data = b"A" * (256 * 1024)
    compressed = lz4.frame.compress(data, compression_level=compression_level)

    assert _decompress_chunks_max_length(compressed, max_length) == data


@pytest.mark.parametrize("max_length", [1, 3, 257, 4096])
def test_max_length_chunks_match_output(max_length):
    """Each chunk must be bounded by max_length and be the next true bytes."""
    data = bytes(range(256)) * 2048
    compressed = lz4.frame.compress(data)

    decompressor = lz4.frame.LZ4FrameDecompressor()
    output = bytearray()
    source = compressed
    while not decompressor.eof:
        chunk = decompressor.decompress(source, max_length=max_length)
        assert len(chunk) <= max_length
        assert bytes(chunk) == data[len(output):len(output) + len(chunk)]
        output += chunk
        if decompressor.eof:
            break
        source = b""
    assert bytes(output) == data


def test_max_length_at_block_boundary_keeps_buffered_output():
    """Input ending at a block boundary must not hide buffered output.

    A small downstream input buffer can end exactly where one compressed block
    ends. LZ4F then has decoded output still pending internally. Reporting
    ``needs_input`` in that situation makes the caller stop early and drop the
    tail of the block.
    """
    context = lz4.frame.create_compression_context()
    header = lz4.frame.compress_begin(
        context, auto_flush=True, block_size=lz4.frame.BLOCKSIZE_MAX1MB
    )
    block = lz4.frame.compress_chunk(context, b"A" * 20000)
    footer = lz4.frame.compress_flush(context)

    decompressor = lz4.frame.LZ4FrameDecompressor()
    output = bytearray()
    source = header + block  # input ends exactly at a block boundary
    while True:
        output += decompressor.decompress(source, max_length=300)
        source = b""
        if decompressor.eof:
            break
        if decompressor.needs_input:
            # No more input bytes are available; any remaining output must
            # already have been delivered in this call.
            break
    assert len(output) == 20000
    assert bytes(output) == b"A" * 20000

    # Sanity check the footer is still consumable and completes the frame.
    tail = decompressor.decompress(footer, max_length=300)
    assert tail == b""


def test_decompressor_recovers_after_bad_frame():
    """A failed frame must not poison the next, independent frame."""
    good = lz4.frame.compress(b"HEALTHY-DATA-" * 1000)

    corrupt_frame = lz4.frame.compress(b"junk" * 5000, content_checksum=True)
    corrupt_frame = corrupt_frame[:-1] + bytes([corrupt_frame[-1] ^ 0xff])

    decompressor = lz4.frame.LZ4FrameDecompressor()

    with pytest.raises(RuntimeError, match="contentChecksum_invalid"):
        decompressor.decompress(corrupt_frame)

    # No explicit reset: the failed state must already have been cleared.
    assert decompressor.decompress(good) == b"HEALTHY-DATA-" * 1000


def _drain_empty_input(decompressor, max_length):
    """Consume buffered output until the frame fails or completes."""
    while not decompressor.eof:
        if not decompressor.decompress(b"", max_length=max_length):
            break


def test_decompressor_no_stale_input_after_bad_frame():
    """Stale compressed input retained across a failure must be discarded.

    A corrupt frame followed by a healthy frame may leave the healthy frame's
    bytes in the decompressor's carry-over buffer. After the failure those
    bytes must be dropped rather than prepended to the next call.
    """
    corrupt_frame = lz4.frame.compress(b"junk" * 5000, content_checksum=True)
    corrupt_frame = corrupt_frame[:-1] + bytes([corrupt_frame[-1] ^ 0xff])
    trailing = lz4.frame.compress(b"TRAILING" * 100)
    combined = corrupt_frame + trailing

    decompressor = lz4.frame.LZ4FrameDecompressor()
    with pytest.raises(RuntimeError, match="contentChecksum_invalid"):
        decompressor.decompress(combined, max_length=400)
        _drain_empty_input(decompressor, max_length=400)

    # The carry-over buffer held bytes past the corrupt frame; it must be
    # empty now so a fresh frame is decoded verbatim.
    assert decompressor._unconsumed_data == b""

    fresh = lz4.frame.compress(b"FRESH" * 1000)
    assert decompressor.decompress(fresh) == b"FRESH" * 1000
