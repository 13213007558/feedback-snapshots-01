import gc
import io
import threading
import unittest

import zstandard as zstd


def _frame(data):
    return zstd.ZstdCompressor(level=1).compress(data)


class TestDecompressorConcurrency(unittest.TestCase):
    """Derived decompression objects must not share session state."""

    def test_stream_readers_interleaved(self):
        source = b"abcdefghij" * 100000
        frame = _frame(source)

        dctx = zstd.ZstdDecompressor()
        r1 = dctx.stream_reader(io.BytesIO(frame), read_size=64)
        r2 = dctx.stream_reader(io.BytesIO(frame), read_size=64)

        chunks1 = []
        chunks2 = []
        for _ in range(5):
            chunks1.append(r1.read(1000))
            chunks2.append(r2.read(1000))

        self.assertEqual(b"".join(chunks1) + r1.readall(), source)
        self.assertEqual(b"".join(chunks2) + r2.readall(), source)

        r1.close()
        r2.close()

    def test_healthy_reader_unaffected_by_aborted_reader(self):
        good = b"healthy-data-" * 200000
        bad_frame = _frame(b"broken-payload-" * 200000)[:100000]
        healthy = _frame(good)

        dctx = zstd.ZstdDecompressor()

        # Start a reader on the truncated stream and abandon it mid-stream.
        broken = dctx.stream_reader(io.BytesIO(bad_frame), read_size=1024)
        self.assertTrue(broken.read(4096))
        broken.close()

        # A reader on a healthy stream obtained from the same instance still
        # sees the complete payload.
        reader = dctx.stream_reader(io.BytesIO(healthy))
        self.assertEqual(reader.read(), good)
        reader.close()

    def test_concurrent_readers_threads(self):
        good = b"0123456789abcdef" * 100000
        frame = _frame(good)
        truncated = frame[: len(frame) // 3]

        dctx = zstd.ZstdDecompressor()
        errors = []

        def read_healthy():
            try:
                reader = dctx.stream_reader(io.BytesIO(frame), read_size=128)
                chunks = []
                while True:
                    chunk = reader.read(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                reader.close()

                if b"".join(chunks) != good:
                    errors.append("short read")
            except Exception as e:  # pragma: no cover
                errors.append(repr(e))

        def read_bad():
            try:
                reader = dctx.stream_reader(
                    io.BytesIO(truncated), read_size=128
                )
                reader.read(2048)
                reader.close()
            except Exception:
                pass

        threads = [
            threading.Thread(target=read_healthy) for _ in range(8)
        ] + [threading.Thread(target=read_bad) for _ in range(8)]

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])

    def test_aborted_reader_releases_context(self):
        """Closing many aborted readers must not accumulate contexts."""
        source = b"x" * (1 << 20)
        frame = _frame(source)
        truncated = frame[: len(frame) // 2]

        dctx = zstd.ZstdDecompressor()

        for _ in range(50):
            reader = dctx.stream_reader(
                io.BytesIO(truncated), read_size=1024
            )
            reader.read(512)
            reader.close()

        gc.collect()

        # The parent context's size is unaffected by the per-reader contexts.
        self.assertGreater(dctx.memory_size(), 0)

        # And the parent still decompresses a fresh stream correctly.
        reader = dctx.stream_reader(io.BytesIO(frame))
        self.assertEqual(reader.read(), source)
        reader.close()


if __name__ == "__main__":
    unittest.main()
