from __future__ import annotations

import io

import pytest
from dissect.util import lznt1
from dissect.util.stream import RunlistStream

from dissect.ntfs.exceptions import RestrictedReadError
from dissect.ntfs.stream import CompressedRunlistStream, RestrictedStream

CLUSTER_SIZE = 512
COMPRESSION_UNIT = 4
CU_SIZE = CLUSTER_SIZE << COMPRESSION_UNIT  # 16 clusters, 8192 bytes


class TracingStream:
    """File-like wrapper around bytes that records every read as an (offset, size) tuple."""

    def __init__(self, data: bytes):
        self._fh = io.BytesIO(data)
        self.reads: list[tuple[int, int]] = []

    def seek(self, pos: int, whence: int = io.SEEK_SET) -> int:
        return self._fh.seek(pos, whence)

    def tell(self) -> int:
        return self._fh.tell()

    def read(self, n: int = -1) -> bytes:
        pos = self._fh.tell()
        data = self._fh.read(n)
        self.reads.append((pos, len(data)))
        return data


def make_image(extents: dict[int, bytes], clusters: int = 64) -> bytes:
    """Build a synthetic disk image with the given extents placed at their logical cluster numbers."""
    image = bytearray(clusters * CLUSTER_SIZE)
    for lcn, data in extents.items():
        image[lcn * CLUSTER_SIZE : lcn * CLUSTER_SIZE + len(data)] = data
    return bytes(image)


def lznt1_compress(data: bytes) -> bytes:
    """Compress data as LZNT1 using a simple greedy matcher."""
    out = bytearray()

    for chunk_start in range(0, len(data), 4096):
        chunk = data[chunk_start : chunk_start + 4096]
        body = bytearray()
        pos = 0

        while pos < len(chunk):
            flag_pos = len(body)
            body.append(0)  # flag byte placeholder
            flags = 0

            for bit in range(8):
                if pos >= len(chunk):
                    break

                displacement = lznt1.DISPLACEMENT_TABLE[pos - 1] if pos else 0
                max_length = min((0xFFF >> displacement) + 3, len(chunk) - pos)
                max_offset = 1 << (4 + displacement)

                best_offset = best_length = 0
                if max_length >= 3:
                    for offset in range(1, min(pos, max_offset) + 1):
                        length = 0
                        while length < max_length and chunk[pos + length] == chunk[pos - offset + (length % offset)]:
                            length += 1
                        if length > best_length:
                            best_offset, best_length = offset, length

                if best_length >= 3:
                    flags |= 1 << bit
                    pointer = ((best_offset - 1) << (12 - displacement)) | (best_length - 3)
                    body += pointer.to_bytes(2, "little")
                    pos += best_length
                else:
                    body.append(chunk[pos])
                    pos += 1

            body[flag_pos] = flags

        assert len(body) - 1 <= 0xFFF
        out += (0xB000 | (len(body) - 1)).to_bytes(2, "little") + body

    return bytes(out)


def make_compressed_cu() -> tuple[bytes, bytes, list[tuple[int, int]], dict[int, bytes]]:
    """Build a compressed CU stored in exactly two physical extents (LCN 20 and 30) plus a sparse tail."""
    original = bytes(range(256)) * (CU_SIZE // 256)
    compressed = lznt1_compress(original)
    assert lznt1.decompress(compressed) == original

    split = max(CLUSTER_SIZE, len(compressed) // 2 // CLUSTER_SIZE * CLUSTER_SIZE)
    first = compressed[:split]
    second = compressed[split:]
    assert first
    assert second

    c1 = len(first) // CLUSTER_SIZE
    c2 = (len(second) + CLUSTER_SIZE - 1) // CLUSTER_SIZE
    assert c1 + c2 < CU_SIZE // CLUSTER_SIZE

    runlist = [(20, c1), (30, c2), (None, CU_SIZE // CLUSTER_SIZE - c1 - c2)]
    extents = {
        20: first,
        30: second.ljust(c2 * CLUSTER_SIZE, b"\x00"),
    }
    return original, compressed, runlist, extents


def assert_reads_within(reads: list[tuple[int, int]], ranges: list[tuple[int, int]]) -> None:
    for offset, size in reads:
        registered = any(start <= offset and offset + size <= start + length for start, length in ranges)
        assert registered, f"read ({offset:#x}, {size:#x}) outside registered ranges {ranges!r}"


def test_restricted_stream() -> None:
    image = TracingStream(bytes(range(256)) * 4)
    fh = RestrictedStream(image, [(256, 256)])

    assert fh.readable()
    assert fh.seekable()
    assert not fh.writable()

    fh.seek(256)
    assert fh.read(128) == bytes(range(128))
    assert fh.tell() == 384

    # A read without size is clamped to the end of the containing registered range
    assert fh.read() == bytes(range(128, 256))
    assert fh.tell() == 512

    # A zero-length read is always fine, even outside registered ranges
    fh.seek(0)
    assert fh.read(0) == b""

    # Reads outside or spanning beyond the registered range are denied
    for pos, size in ((0, 1), (256 + 200, 100), (768, 1)):
        fh.seek(pos)
        num_reads = len(image.reads)
        with pytest.raises(RestrictedReadError):
            fh.read(size)
        # The denied read neither advanced the cursor nor touched the source
        assert fh.tell() == pos
        assert len(image.reads) == num_reads

    # Unregistering a subrange splits the registered range
    fh.discard(256, 128)
    fh.seek(256)
    with pytest.raises(RestrictedReadError):
        fh.read(1)
    fh.seek(384)
    assert fh.read(128) == bytes(range(128, 256))

    # Registering an adjacent range merges it, allowing reads that span both
    fh.add(512, 256)
    fh.seek(384)
    assert fh.read(256) == bytes(range(128, 256)) + bytes(range(128))


def test_runlist_stream_sparse_preview() -> None:
    data = b"A" * (4 * CLUSTER_SIZE)
    image = TracingStream(make_image({10: data}))
    registered = [(10 * CLUSTER_SIZE, len(data))]
    fh = RestrictedStream(image, registered)

    runlist = [(None, 4), (10, 4)]
    stream = RunlistStream(fh, runlist, 8 * CLUSTER_SIZE, CLUSTER_SIZE)

    # A preview fully inside the hole returns zeroes without touching the source
    assert stream.read(2 * CLUSTER_SIZE) == b"\x00" * (2 * CLUSTER_SIZE)
    assert image.reads == []

    # A preview crossing the hole into the data extent only reads the registered extent
    stream.seek(CLUSTER_SIZE)
    preview = stream.read(4 * CLUSTER_SIZE)
    assert preview == b"\x00" * (3 * CLUSTER_SIZE) + data[:CLUSTER_SIZE]
    assert stream.tell() == 5 * CLUSTER_SIZE
    assert_reads_within(image.reads, registered)


def test_compressed_runlist_stream_two_extents_preview() -> None:
    original, _, runlist, extents = make_compressed_cu()
    c1 = runlist[0][1] * CLUSTER_SIZE
    c2 = runlist[1][1] * CLUSTER_SIZE
    registered = [(20 * CLUSTER_SIZE, c1), (30 * CLUSTER_SIZE, c2)]

    image = TracingStream(make_image(extents))
    fh = RestrictedStream(image, registered)
    stream = CompressedRunlistStream(fh, runlist, CU_SIZE, CLUSTER_SIZE, COMPRESSION_UNIT)

    # A small logical preview forces reading the whole compression unit,
    # which is stored in two registered physical extents outside the preview window
    stream.seek(4000)
    preview = stream.read(200)
    assert preview == original[4000:4200]
    assert stream.tell() == 4200

    read_offsets = {offset for offset, _ in image.reads}
    assert 20 * CLUSTER_SIZE in read_offsets
    assert 30 * CLUSTER_SIZE in read_offsets
    assert_reads_within(image.reads, registered)

    image.reads.clear()
    stream.seek(0)
    assert stream.read() == original
    assert_reads_within(image.reads, registered)


def test_compressed_runlist_stream_disabled_extent() -> None:
    original, _, runlist, extents = make_compressed_cu()
    c1 = runlist[0][1] * CLUSTER_SIZE
    c2 = runlist[1][1] * CLUSTER_SIZE

    image = TracingStream(make_image(extents))
    # Only the first of the two physical extents is registered, the second is disabled
    fh = RestrictedStream(image, [(20 * CLUSTER_SIZE, c1)])
    stream = CompressedRunlistStream(fh, runlist, CU_SIZE, CLUSTER_SIZE, COMPRESSION_UNIT)

    stream.seek(4000)
    with pytest.raises(RestrictedReadError):
        stream.read(200)

    # The failed preview did not advance the visible cursor
    assert stream.tell() == 4000

    # The disabled extent was never read
    assert_reads_within(image.reads, [(20 * CLUSTER_SIZE, c1)])
    assert not any(30 * CLUSTER_SIZE <= offset < 30 * CLUSTER_SIZE + c2 for offset, _ in image.reads)

    # The failure did not pollute the stream: once permitted, the same preview succeeds
    fh.add(30 * CLUSTER_SIZE, c2)
    assert stream.read(200) == original[4000:4200]
    assert stream.tell() == 4200
