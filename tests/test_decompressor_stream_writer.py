import hashlib
import io
import os
import struct
import tempfile
import unittest

import zstandard as zstd

from .common import (
    CustomBytesIO,
    NonClosingBytesIO,
)


class ShortWriteBuffer:
    """File-like destination that accepts at most ``limit`` bytes per write.

    Mirrors a destination whose ``write()`` performs short writes and reports
    the number of bytes it accepted via its return value.
    """

    def __init__(self, limit=7, fail_after=None):
        self._buffer = bytearray()
        self.limit = limit
        self.fail_after = fail_after
        self.accepted = 0
        self.write_count = 0
        self.short_write_count = 0
        self.flush_count = 0

    def write(self, data):
        self.write_count += 1

        if self.fail_after is not None and self.accepted >= self.fail_after:
            raise OSError("short write destination failure")

        count = min(len(data), self.limit)
        if count < len(data):
            self.short_write_count += 1

        self._buffer.extend(data[:count])
        self.accepted += count

        if self.fail_after is not None and self.accepted >= self.fail_after:
            raise OSError("short write destination failure")

        return count

    def flush(self):
        self.flush_count += 1

    def close(self):
        pass

    def truncate(self, size=None):
        if size is None:
            size = len(self._buffer)
        del self._buffer[size:]
        self.accepted = len(self._buffer)
        return size

    def getvalue(self):
        return bytes(self._buffer)


def decompress_via_writer(data):
    buffer = io.BytesIO()
    dctx = zstd.ZstdDecompressor()
    decompressor = dctx.stream_writer(buffer)
    decompressor.write(data)

    return buffer.getvalue()


def deterministic_payload(seed, size):
    """Deterministic pseudo-random bytes that do not compress away."""
    state = seed & 0xFFFFFFFF
    chunks = []
    remaining = size
    while remaining > 0:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        chunk = struct.pack(">I", state)
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)[:size]


def multi_frame_stream(frame_count=4, frame_size=262144):
    payloads = [
        deterministic_payload(1000 + index, frame_size)
        for index in range(frame_count)
    ]
    frames = [
        zstd.ZstdCompressor(level=1, write_checksum=True).compress(payload)
        for payload in payloads
    ]
    return b"".join(frames), payloads, frames


class TestDecompressor_stream_writer(unittest.TestCase):
    def test_io_api(self):
        buffer = io.BytesIO()
        dctx = zstd.ZstdDecompressor()
        writer = dctx.stream_writer(buffer)

        self.assertFalse(writer.closed)
        self.assertFalse(writer.isatty())
        self.assertFalse(writer.readable())

        with self.assertRaises(io.UnsupportedOperation):
            writer.__iter__()

        with self.assertRaises(io.UnsupportedOperation):
            writer.__next__()

        with self.assertRaises(io.UnsupportedOperation):
            writer.readline()

        with self.assertRaises(io.UnsupportedOperation):
            writer.readline(42)

        with self.assertRaises(io.UnsupportedOperation):
            writer.readline(size=42)

        with self.assertRaises(io.UnsupportedOperation):
            writer.readlines()

        with self.assertRaises(io.UnsupportedOperation):
            writer.readlines(42)

        with self.assertRaises(io.UnsupportedOperation):
            writer.readlines(hint=42)

        with self.assertRaises(io.UnsupportedOperation):
            writer.seek(0)

        with self.assertRaises(io.UnsupportedOperation):
            writer.seek(10, os.SEEK_SET)

        self.assertFalse(writer.seekable())

        with self.assertRaises(io.UnsupportedOperation):
            writer.tell()

        with self.assertRaises(io.UnsupportedOperation):
            writer.truncate()

        with self.assertRaises(io.UnsupportedOperation):
            writer.truncate(42)

        with self.assertRaises(io.UnsupportedOperation):
            writer.truncate(size=42)

        self.assertTrue(writer.writable())

        with self.assertRaises(io.UnsupportedOperation):
            writer.writelines([])

        with self.assertRaises(io.UnsupportedOperation):
            writer.read()

        with self.assertRaises(io.UnsupportedOperation):
            writer.read(42)

        with self.assertRaises(io.UnsupportedOperation):
            writer.read(size=42)

        with self.assertRaises(io.UnsupportedOperation):
            writer.readall()

        with self.assertRaises(io.UnsupportedOperation):
            writer.readinto(None)

        with self.assertRaises(io.UnsupportedOperation):
            writer.fileno()

    def test_fileno_file(self):
        with tempfile.TemporaryFile("wb") as tf:
            dctx = zstd.ZstdDecompressor()
            writer = dctx.stream_writer(tf)

            self.assertEqual(writer.fileno(), tf.fileno())

    def test_close(self):
        foo = zstd.ZstdCompressor().compress(b"foo")

        buffer = NonClosingBytesIO()
        dctx = zstd.ZstdDecompressor()
        writer = dctx.stream_writer(buffer)

        writer.write(foo)
        self.assertFalse(writer.closed)
        self.assertFalse(buffer.closed)
        writer.close()
        self.assertTrue(writer.closed)
        self.assertTrue(buffer.closed)

        with self.assertRaisesRegex(ValueError, "stream is closed"):
            writer.write(b"")

        with self.assertRaisesRegex(ValueError, "stream is closed"):
            writer.flush()

        with self.assertRaisesRegex(ValueError, "stream is closed"):
            with writer:
                pass

        self.assertEqual(buffer.getvalue(), b"foo")

        # Context manager exit should close stream.
        buffer = CustomBytesIO()
        writer = dctx.stream_writer(buffer)

        with writer:
            writer.write(foo)

        self.assertTrue(writer.closed)
        self.assertTrue(buffer.closed)
        self.assertEqual(buffer._flush_count, 0)

        # Context manager exit should close stream if an exception raised.
        buffer = CustomBytesIO()
        writer = dctx.stream_writer(buffer)

        with self.assertRaisesRegex(Exception, "ignore"):
            with writer:
                writer.write(foo)
                raise Exception("ignore")

        self.assertTrue(writer.closed)
        self.assertTrue(buffer.closed)
        self.assertEqual(buffer._flush_count, 0)

    def test_close_closefd_false(self):
        foo = zstd.ZstdCompressor().compress(b"foo")

        buffer = NonClosingBytesIO()
        dctx = zstd.ZstdDecompressor()
        writer = dctx.stream_writer(buffer, closefd=False)

        writer.write(foo)
        self.assertFalse(writer.closed)
        self.assertFalse(buffer.closed)
        writer.close()
        self.assertTrue(writer.closed)
        self.assertFalse(buffer.closed)

        with self.assertRaisesRegex(ValueError, "stream is closed"):
            writer.write(b"")

        with self.assertRaisesRegex(ValueError, "stream is closed"):
            writer.flush()

        with self.assertRaisesRegex(ValueError, "stream is closed"):
            with writer:
                pass

        self.assertEqual(buffer.getvalue(), b"foo")

        # Context manager exit should close stream.
        buffer = CustomBytesIO()
        writer = dctx.stream_writer(buffer, closefd=False)

        with writer:
            writer.write(foo)

        self.assertTrue(writer.closed)
        self.assertFalse(buffer.closed)
        self.assertEqual(buffer._flush_count, 0)

        # Context manager exit should close stream if an exception raised.
        buffer = CustomBytesIO()
        writer = dctx.stream_writer(buffer, closefd=False)

        with self.assertRaisesRegex(Exception, "ignore"):
            with writer:
                writer.write(foo)
                raise Exception("ignore")

        self.assertTrue(writer.closed)
        self.assertFalse(buffer.closed)
        self.assertEqual(buffer._flush_count, 0)

    def test_flush(self):
        buffer = CustomBytesIO()
        dctx = zstd.ZstdDecompressor()
        writer = dctx.stream_writer(buffer)

        writer.flush()
        self.assertEqual(buffer._flush_count, 1)
        writer.flush()
        self.assertEqual(buffer._flush_count, 2)

    def test_empty_roundtrip(self):
        cctx = zstd.ZstdCompressor()
        empty = cctx.compress(b"")
        self.assertEqual(decompress_via_writer(empty), b"")

    def test_input_types(self):
        cctx = zstd.ZstdCompressor(level=1)
        compressed = cctx.compress(b"foo")

        mutable_array = bytearray(len(compressed))
        mutable_array[:] = compressed

        sources = [
            memoryview(compressed),
            bytearray(compressed),
            mutable_array,
        ]

        dctx = zstd.ZstdDecompressor()
        for source in sources:
            buffer = io.BytesIO()

            decompressor = dctx.stream_writer(buffer)
            decompressor.write(source)
            self.assertEqual(buffer.getvalue(), b"foo")

            buffer = io.BytesIO()

            with dctx.stream_writer(buffer, closefd=False) as decompressor:
                self.assertEqual(decompressor.write(source), len(source))

            self.assertEqual(buffer.getvalue(), b"foo")

            buffer = io.BytesIO()
            writer = dctx.stream_writer(buffer, write_return_read=False)
            self.assertEqual(writer.write(source), 3)
            self.assertEqual(buffer.getvalue(), b"foo")

    def test_large_roundtrip(self):
        chunks = []
        for i in range(255):
            chunks.append(struct.Struct(">B").pack(i) * 16384)
        orig = b"".join(chunks)
        cctx = zstd.ZstdCompressor()
        compressed = cctx.compress(orig)

        self.assertEqual(decompress_via_writer(compressed), orig)

    def test_multiple_calls(self):
        chunks = []
        for i in range(255):
            for j in range(255):
                chunks.append(struct.Struct(">B").pack(j) * i)

        orig = b"".join(chunks)
        cctx = zstd.ZstdCompressor()
        compressed = cctx.compress(orig)

        buffer = io.BytesIO()
        dctx = zstd.ZstdDecompressor()
        with dctx.stream_writer(buffer, closefd=False) as decompressor:
            pos = 0
            while pos < len(compressed):
                pos2 = pos + 8192
                decompressor.write(compressed[pos:pos2])
                pos += 8192
        self.assertEqual(buffer.getvalue(), orig)

        # Again with write_return_read=False
        buffer = io.BytesIO()
        writer = dctx.stream_writer(buffer, write_return_read=False)
        pos = 0
        buffer_len = len(buffer.getvalue())
        while pos < len(compressed):
            pos2 = pos + 8192
            chunk = compressed[pos:pos2]
            self.assertEqual(
                writer.write(chunk), len(buffer.getvalue()) - buffer_len
            )
            buffer_len = len(buffer.getvalue())
            pos += 8192
        self.assertEqual(buffer.getvalue(), orig)

    def test_dictionary(self):
        samples = []
        for i in range(128):
            samples.append(b"foo" * 64)
            samples.append(b"bar" * 64)
            samples.append(b"foobar" * 64)

        d = zstd.train_dictionary(8192, samples)

        orig = b"foobar" * 16384
        buffer = io.BytesIO()
        cctx = zstd.ZstdCompressor(dict_data=d)
        with cctx.stream_writer(buffer, closefd=False) as compressor:
            self.assertEqual(compressor.write(orig), len(orig))

        compressed = buffer.getvalue()
        buffer = io.BytesIO()

        dctx = zstd.ZstdDecompressor(dict_data=d)
        decompressor = dctx.stream_writer(buffer)
        self.assertEqual(decompressor.write(compressed), len(compressed))
        self.assertEqual(buffer.getvalue(), orig)

        buffer = io.BytesIO()

        with dctx.stream_writer(buffer, closefd=False) as decompressor:
            self.assertEqual(decompressor.write(compressed), len(compressed))

        self.assertEqual(buffer.getvalue(), orig)

    def test_memory_size(self):
        dctx = zstd.ZstdDecompressor()
        buffer = io.BytesIO()

        decompressor = dctx.stream_writer(buffer)
        size = decompressor.memory_size()
        self.assertGreater(size, 90000)

        with dctx.stream_writer(buffer) as decompressor:
            size = decompressor.memory_size()

        self.assertGreater(size, 90000)

    def test_write_size(self):
        source = zstd.ZstdCompressor().compress(b"foobarfoobar")
        dest = CustomBytesIO()
        dctx = zstd.ZstdDecompressor()
        with dctx.stream_writer(
            dest, write_size=1, closefd=False
        ) as decompressor:
            s = struct.Struct(">B")
            for c in source:
                if not isinstance(c, str):
                    c = s.pack(c)
                decompressor.write(c)

        self.assertEqual(dest.getvalue(), b"foobarfoobar")
        self.assertEqual(dest._write_count, len(dest.getvalue()))

    def test_write_exception(self):
        frame = zstd.ZstdCompressor().compress(b"foo" * 1024)

        b = CustomBytesIO()
        b.write_exception = IOError("write")

        dctx = zstd.ZstdDecompressor()

        writer = dctx.stream_writer(b)

        with self.assertRaisesRegex(IOError, "write"):
            writer.write(frame)

    def test_short_write_destination_counts_match_receipt(self):
        expected = b"".join(
            struct.Struct(">B").pack(i % 256) * 16384 for i in range(16)
        )
        frame = zstd.ZstdCompressor(level=1, write_checksum=True).compress(
            expected
        )

        for write_return_read in (True, False):
            sink = ShortWriteBuffer(limit=7)
            dctx = zstd.ZstdDecompressor()
            writer = dctx.stream_writer(
                sink,
                write_return_read=write_return_read,
                closefd=False,
            )

            cursor = 0
            total_return = 0
            while cursor < len(frame):
                chunk = frame[cursor:cursor + 4096]
                returned = writer.write(chunk)
                total_return += returned
                if write_return_read:
                    cursor += returned
                else:
                    cursor += len(chunk)

            writer.close()

            self.assertEqual(sink.getvalue(), expected)
            self.assertGreater(sink.short_write_count, 0)
            self.assertEqual(sink.accepted, len(expected))

            # Cumulative counters describe exactly what the decoder consumed
            # and what the destination actually received.
            self.assertEqual(writer.bytes_read, len(frame))
            self.assertEqual(writer.bytes_written, len(expected))
            self.assertEqual(
                writer.last_complete_frame_read, len(frame)
            )
            self.assertEqual(
                writer.last_complete_frame_written, len(expected)
            )

            if write_return_read:
                # The outer proxy moves its input cursor by the return value.
                self.assertEqual(total_return, len(frame))
            else:
                # The alternate mode reports output bytes accepted.
                self.assertEqual(total_return, len(expected))

    def test_counting_modes_produce_identical_output(self):
        expected = b"log-line-%08d " * 8192
        frame = zstd.ZstdCompressor(level=3, write_checksum=True).compress(
            expected
        )

        hashes = []
        for write_return_read in (True, False):
            buffer = io.BytesIO()
            writer = zstd.ZstdDecompressor().stream_writer(
                buffer,
                write_return_read=write_return_read,
                closefd=False,
            )
            writer.write(frame)
            writer.close()
            output = buffer.getvalue()
            self.assertEqual(output, expected)
            hashes.append(hashlib.sha256(output).hexdigest())

        self.assertEqual(hashes[0], hashes[1])

    def test_truncated_frame_reports_last_complete_frame_boundary(self):
        stream, payloads, frames = multi_frame_stream()

        boundary_output = sum(len(payload) for payload in payloads[:-1])
        boundary_input = sum(len(frame) for frame in frames[:-1])
        complete_prefix = b"".join(payloads[:-1])

        for cut in (1, 16, 4096):
            for write_return_read in (True, False):
                sink = io.BytesIO()
                writer = zstd.ZstdDecompressor().stream_writer(
                    sink,
                    write_return_read=write_return_read,
                    closefd=False,
                )

                with self.assertRaises(zstd.ZstdError):
                    writer.write(stream[:-cut])
                    writer.close()

                # The truncated final frame is never marked complete; the
                # boundary of the last fully decoded frame is retained.
                self.assertEqual(
                    writer.last_complete_frame_read, boundary_input
                )
                self.assertEqual(
                    writer.last_complete_frame_written, boundary_output
                )

                # A recovery layer can truncate the destination at the saved
                # boundary and recover exactly the complete frames.
                sink.truncate(writer.last_complete_frame_written)
                self.assertEqual(sink.getvalue(), complete_prefix)

    def test_write_failure_preserves_last_complete_frame_boundary(self):
        stream, payloads, frames = multi_frame_stream()

        boundary_output = sum(len(payload) for payload in payloads[:-1])
        boundary_input = sum(len(frame) for frame in frames[:-1])
        complete_prefix = b"".join(payloads[:-1])

        sink = ShortWriteBuffer(limit=1 << 20, fail_after=boundary_output + 4096)
        writer = zstd.ZstdDecompressor().stream_writer(sink, closefd=False)

        with self.assertRaises(OSError):
            writer.write(stream)
            writer.close()

        self.assertEqual(
            writer.last_complete_frame_read, boundary_input
        )
        self.assertEqual(
            writer.last_complete_frame_written, boundary_output
        )
        self.assertEqual(
            sink.getvalue()[:boundary_output], complete_prefix
        )

    def test_empty_stream_close_still_succeeds(self):
        sink = ShortWriteBuffer()
        writer = zstd.ZstdDecompressor().stream_writer(sink, closefd=False)
        self.assertEqual(writer.write(b""), 0)
        writer.close()
        self.assertEqual(sink.getvalue(), b"")
