from __future__ import annotations

import io
import json
import zlib
from dataclasses import dataclass
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from dissect.util import stream

if TYPE_CHECKING:
    from pytest_benchmark.fixture import BenchmarkFixture


def test_range_stream() -> None:
    buf = io.BytesIO(b"\x01" * 10 + b"\x02" * 10 + b"\x03" * 10)
    fh = stream.RangeStream(buf, 5, 15)

    assert fh.read(10) == b"\x01" * 5 + b"\x02" * 5
    assert fh.read(10) == b"\x02" * 5
    assert fh.read() == b""

    fh.seek(0)
    assert len(fh.read()) == 15
    fh.seek(0)
    assert len(fh.readall()) == 15

    fh.seek(3, io.SEEK_SET)
    assert fh.tell() == 3
    assert fh.read(10) == b"\x01" * 2 + b"\x02" * 8

    fh.seek(-8, io.SEEK_CUR)
    assert fh.tell() == 5
    assert fh.read(10) == b"\x02" * 10

    fh.seek(-5, io.SEEK_END)
    assert fh.read(5) == b"\x02" * 5

    fh.seek(20, io.SEEK_SET)
    assert fh.read(10) == b""

    fh.seek(-50, io.SEEK_CUR)
    assert fh.tell() == 0

    fh.seek(-50, io.SEEK_END)
    assert fh.tell() == 0


def test_relative_stream() -> None:
    buf = io.BytesIO(b"\x01" * 10 + b"\x02" * 10 + b"\x03" * 10)
    fh = stream.RelativeStream(buf, 5)

    assert fh.read(10) == b"\x01" * 5 + b"\x02" * 5

    fh.seek(3, io.SEEK_SET)
    assert fh.tell() == 3
    assert fh.read(10) == b"\x01" * 2 + b"\x02" * 8

    fh.seek(-8, io.SEEK_CUR)
    assert fh.tell() == 5
    assert fh.read(10) == b"\x02" * 10

    fh.seek(-15, io.SEEK_END)
    assert fh.tell() == 10
    assert fh.read(15) == b"\x02" * 5 + b"\x03" * 10
    assert fh.read(1) == b""

    fh.seek(0)
    fh._buf = None
    assert fh.read() == b"\x01" * 5 + b"\x02" * 10 + b"\x03" * 10


def test_buffered_stream() -> None:
    buf = io.BytesIO(b"\x01" * 512 + b"\x02" * 512 + b"\x03" * 512)
    fh = stream.BufferedStream(buf, size=None)

    assert fh.read(10) == b"\x01" * 10
    assert fh._buf == buf.getvalue()
    assert fh.read() == buf.getvalue()[10:]
    assert fh.read(1) == b""


def test_mapping_stream() -> None:
    buffers = [
        io.BytesIO(b"\x01" * 512),
        io.BytesIO(b"\x02" * 512),
        io.BytesIO(b"\x03" * 512),
        io.BytesIO(b"\x04" * 512),
    ]
    fh = stream.MappingStream()
    # Add them in different orders to test if sorting works
    fh.add(0, 512, buffers[0])
    fh.add(1536, 512, buffers[3])
    fh.add(1024, 512, buffers[2])
    fh.add(512, 512, buffers[1])

    assert fh.read() == (b"\x01" * 512) + (b"\x02" * 512) + (b"\x03" * 512) + (b"\x04" * 512)

    fh.add(2048, 412, io.BytesIO(b"\x05" * 512), 100)
    assert fh.read(512) == b"\x05" * 412
    assert fh.read(1) == b""


def test_mapping_stream_same_offset() -> None:
    buffers = [
        io.BytesIO(b"\x01" * 512),
        io.BytesIO(b"\x02" * 512),
    ]
    fh = stream.MappingStream()
    # Add them in different orders to test if sorting works
    fh.add(0, 1024, buffers[0])
    fh.add(0, 1024, buffers[1])  # This should not raise an exception in add()

    assert fh._runs[0][2] == buffers[0]
    assert fh._runs[1][2] == buffers[1]


def test_runlist_stream() -> None:
    buf = io.BytesIO(b"\x01" * 512 + b"\x02" * 512 + b"\x03" * 512)
    fh = stream.RunlistStream(buf, [(0, 32), (32, 16), (48, 48)], 1536, 16)

    assert fh.read(32) == b"\x01" * 32
    assert fh.read(512) == b"\x01" * 480 + b"\x02" * 32

    fh.seek(-768, io.SEEK_END)
    assert fh.read(768) == b"\x02" * 256 + b"\x03" * 512

    fh.runlist += [(0, 32)]
    fh.size += 32 * 16
    assert fh.read(512) == b"\x01" * 512
    assert fh.read(1) == b""


def test_aligned_stream_buffer() -> None:
    buf = io.BytesIO(b"\x01" * 512 + b"\x02" * 512 + b"\x03" * 512 + b"\x04" * 512)
    fh = stream.RelativeStream(buf, 0, align=512)

    # Fill buffer
    fh.read(256)
    assert fh._buf == b"\x01" * 512
    # Reset to aligned offset from where the buffer was read
    fh.seek(0)
    # Read aligned blocks so we move past the offset from where the buffer was read
    fh.read(1024)
    # Buffer should be reset
    assert fh._buf is None
    # Buffer should now be from the 3rd aligned block
    assert fh.read(256) == b"\x03" * 256
    assert fh._buf == b"\x03" * 512


def test_overlay_stream() -> None:
    buf = io.BytesIO(b"\x00" * 512 * 8)
    fh = stream.OverlayStream(buf, size=512 * 8, align=512)

    # Sanity check
    assert fh.read() == b"\x00" * 512 * 8
    fh.seek(0)

    # Add a small overlay
    fh.add(512, b"\xff" * 4)

    assert fh.read(512) == b"\x00" * 512
    assert fh.read(512) == (b"\xff" * 4) + (b"\x00" * 508)

    fh.seek(510)
    assert fh.read(4) == b"\x00\x00\xff\xff"

    # Add a large unaligned overlay
    fh.add(1000, b"\x01" * 1024)

    fh.seek(1000)
    assert fh.read(1024) == b"\x01" * 1024
    fh.seek(1024)
    assert fh.read(512) == b"\x01" * 512
    fh.seek(2000)
    assert fh.read(512) == (b"\x01" * 24) + (b"\x00" * 488)

    fh.seek(2048)
    assert fh.read(512) == b"\x00" * 512

    # Add a consecutive overlay
    fh.add(516, b"\x02" * 10)

    fh.seek(510)
    assert fh.read(32) == b"\x00\x00" + (b"\xff" * 4) + (b"\x02" * 10) + (b"\x00" * 16)

    with pytest.raises(ValueError, match="Overlap with existing overlay: \\(\\(512, 4\\)\\)"):
        fh.add(500, b"\x03" * 100)

    fh.add((512 * 8) - 4, b"\x04" * 100)
    fh.seek((512 * 8) - 4)
    assert fh.read(100) == b"\x04" * 4


def test_overlay_stream_add_at_offset_zero() -> None:
    buf = io.BytesIO(b"\x00" * 100)
    fh = stream.OverlayStream(buf, size=100)

    # Add a small overlay at offset zero
    fh.add(0, b"MZ")

    assert fh.read(2) == b"MZ"

    fh.seek(0)
    assert fh.read(100) == b"MZ" + (b"\x00" * 98)

    fh.seek(0)
    assert fh.read() == b"MZ" + (b"\x00" * 98)


def test_zlib_stream() -> None:
    data = b"\x01" * 8192 + b"\x02" * 8192 + b"\x03" * 8192 + b"\x04" * 8192
    fh = stream.ZlibStream(io.BytesIO(zlib.compress(data)), size=8192 * 4, align=512)

    assert fh.read(8192) == b"\x01" * 8192
    assert fh.read(8192) == b"\x02" * 8192
    assert fh.read(8192) == b"\x03" * 8192
    assert fh.read(8192) == b"\x04" * 8192
    assert fh.read(1) == b""

    fh.seek(0)
    assert fh.read(8192) == b"\x01" * 8192

    fh.seek(1024)
    assert fh.read(8192) == b"\x01" * 7168 + b"\x02" * 1024

    fh.seek(512)
    assert fh.read(1024) == b"\x01" * 1024

    fh.seek(0)
    assert fh.readall() == data

    fh.seek(512)
    assert fh.read(1024) == b"\x01" * 1024
    with patch("io.DEFAULT_BUFFER_SIZE", 8):
        assert fh.read(1024) == b"\x01" * 1024

    fh.seek(0)
    assert fh.read() == data


def test_bitstream() -> None:
    """Test for correct bit reading behavior."""
    data = bytes([0b10101010, 0b11001100, 0b11110000, 0b00001111, 0b11111111, 0b00000000, 0b10101010, 0b01010101])
    fh = io.BytesIO(data)
    bitstream = stream.BitStream(fh)

    assert bitstream.peek(4) == 0b1010
    assert bitstream.tell() == 0

    assert bitstream.peek(4) == 0b1010
    assert bitstream.tell() == 0

    assert bitstream.read(4) == 0b1010
    assert bitstream.tell() == 4

    assert bitstream.peek(8) == 0b10101100
    assert bitstream.tell() == 4

    assert bitstream.read(4) == 0b1010
    assert bitstream.tell() == 8

    assert bitstream.peek(8) == 0b11001100
    assert bitstream.tell() == 8

    assert bitstream.read(8) == 0b11001100
    assert bitstream.tell() == 16

    assert bitstream.peek(4) == 0b1111
    assert bitstream.tell() == 16

    bitstream.remove(4)
    assert bitstream.tell() == 20

    assert bitstream.peek(4) == 0b0000
    assert bitstream.tell() == 20

    assert bitstream.read(8) == 0b00000000
    assert bitstream.tell() == 28

    assert bitstream.read(33) == 0b11111111_11110000_00001010_10100101_0
    assert bitstream.tell() == 61

    assert bitstream.seek(0) == 0
    assert bitstream.peek(16) == 0b10101010_11001100

    assert bitstream.seek(4, io.SEEK_CUR) == 4
    assert bitstream.peek(8) == 0b10101100

    assert bitstream.seek(-8, io.SEEK_END) == 56
    assert bitstream.peek(8) == 0b01010101

    fh = io.BytesIO(b"\x00\xe0")
    bitstream = stream.BitStream(fh)
    assert bitstream.read(16) == 0x00E0


def test_bitstream_empty() -> None:
    """Test reading from an empty bit stream."""
    fh = io.BytesIO(b"")
    bitstream = stream.BitStream(fh)

    assert bitstream.peek(8) == 0
    assert bitstream.read(8) == 0


def test_bitstream_eof() -> None:
    """Test reading past the end of a bit stream."""
    fh = io.BytesIO(b"\xab")
    bitstream = stream.BitStream(fh)

    assert bitstream.read(4) == 0xA
    assert bitstream.peek(8) == 0xB0
    assert bitstream.read(8) == 0xB0
    assert bitstream.tell() == 8


@pytest.mark.parametrize(
    ("byteorder", "expected", "expected_partial"),
    [
        ("big", 0b10101010_11001100_11110000_00001111, 0b11111111_00000000),
        ("little", 0b11001100_10101010_00001111_11110000, 0b00000000_11111111),
    ],
)
def test_bitstream_word_size(byteorder: str, expected: int, expected_partial: int) -> None:
    """Test reading bits from 16-bit words."""
    fh = io.BytesIO(bytes([0b10101010, 0b11001100, 0b11110000, 0b00001111, 0b11111111]))
    bitstream = stream.BitStream(fh, word_size=2, byteorder=byteorder)

    assert bitstream.peek(32) == expected
    assert bitstream.read(4) == expected >> 28
    assert bitstream.tell() == 4

    # Words are always read whole
    assert bitstream.seek(20) == 20
    assert bitstream.bits == 12
    assert bitstream.read(12) == expected & 0xFFF

    # A partial word at the end of the stream is padded with zero bytes
    assert bitstream.read(16) == expected_partial
    assert bitstream.tell() == 48


def test_bitstream_read_bytes() -> None:
    """Test reading bytes interleaved with the bit stream."""
    fh = io.BytesIO(b"\x12\x34\x56\x78\x9a\xbc")
    bitstream = stream.BitStream(fh, word_size=2, byteorder="little")

    assert bitstream.read(4) == 0x3
    assert bitstream.read_bytes(1) == b"\x56"
    assert bitstream.read(12) == 0x412
    assert bitstream.read(16) == 0x9A78
    assert bitstream.read_bytes(2) == b"\xbc"


class NullStream(stream.AlignedStream):
    def __init__(self, size: int | None, align: int = stream.STREAM_BUFFER_SIZE):
        super().__init__(size)

    def _read(self, offset: int, length: int) -> bytes:
        return b"\x00" * length


@pytest.mark.benchmark
def test_aligned_stream_read_fixed_size_benchmark(benchmark: BenchmarkFixture) -> None:
    fh = NullStream(1024 * 1024)

    @benchmark
    def run() -> None:
        fh.seek(0)
        fh.read(1234)

    assert run is None


@pytest.mark.benchmark
def test_aligned_stream_read_none_size_benchmark(benchmark: BenchmarkFixture) -> None:
    fh = NullStream(None)

    @benchmark
    def run() -> None:
        fh.seek(0)
        fh.read(1234)

    assert run is None


# ---------------------------------------------------------------------------
# Forensic read provenance (optional read_forensic API)
# ---------------------------------------------------------------------------

BLOCK = 8
ORIGINAL_A = b"0123456789ABCDEF"
ORIGINAL_B = b"abcdefghijklmnop"
HOLE_OFFSET = 16
HOLE_LENGTH = 8
SECOND_ORIGIN_OFFSET = 24
LAYER2_OFFSET = 8
LAYER2_SIZE = 32


class CountingFile:
    """File-like wrapper that records every actual ``read`` call with the position it read at."""

    def __init__(self, data: bytes) -> None:
        self._file = io.BytesIO(data)
        self.reads: list[tuple[int, int]] = []

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def read(self, length: int = -1) -> bytes:
        self.reads.append((self._file.tell(), length))
        return self._file.read(length)


@dataclass
class ForensicCase:
    original_a: bytes
    original_b: bytes
    source_a: CountingFile
    source_b: CountingFile
    mapping: stream.MappingStream
    layer1: stream.RangeStream
    layer2: stream.RangeStream


def build_case(*, align: int = BLOCK) -> ForensicCase:
    """Build two short in-memory originals stitched into a sparse mapping with a hole.

    Layout of the sparse mapping (``align`` bytes per alignment block)::

        mapping logical:  [0,16)   original-a (16 bytes)
                          [16,24)  hole (8 zero bytes)
                          [24,40)  original-b (16 bytes)

    The first range layer wraps the whole mapping and the second layer slices mapping
    ``[8,40)`` into its local ``[0,32)``, so the second-layer layout is::

        layer2 local:     [0,8)    original-a[8:16]
                          [8,16)   hole
                          [16,32)  original-b[0:16]
    """
    source_a = CountingFile(ORIGINAL_A)
    source_b = CountingFile(ORIGINAL_B)

    mapping = stream.MappingStream(align=align)
    mapping.forensic_label = "sparse-mapping"
    mapping.add(0, len(ORIGINAL_A), source_a, name="original-a")
    mapping.add(SECOND_ORIGIN_OFFSET, len(ORIGINAL_B), source_b, name="original-b")

    layer1 = stream.RangeStream(mapping, 0, SECOND_ORIGIN_OFFSET + len(ORIGINAL_B), align=align)
    layer1.forensic_label = "range-layer-1"

    layer2 = stream.RangeStream(layer1, LAYER2_OFFSET, LAYER2_SIZE, align=align)
    layer2.forensic_label = "range-layer-2"

    return ForensicCase(
        original_a=ORIGINAL_A,
        original_b=ORIGINAL_B,
        source_a=source_a,
        source_b=source_b,
        mapping=mapping,
        layer1=layer1,
        layer2=layer2,
    )


def independently_verify_report(report: dict, originals: dict[str, bytes]) -> list[str]:
    """Reviewer-side checker that uses only a serialized report and the original bytes.

    It does not touch any stream or mapping code: every returned byte range is re-derived by
    indexing the supplied originals with the anchors from the report.
    """
    problems: list[str] = []

    for result in report["results"]:
        data = bytes.fromhex(result["data_hex"])
        covered = 0

        for segment in result["segments"]:
            start = segment["start"]
            end = segment["end"]
            length = segment["length"]

            if end - start != length:
                problems.append(f"segment length mismatch at {start}")

            chunk = data[start:end]
            covered += length

            if segment["kind"] == stream.FORENSIC_SEGMENT_HOLE:
                if chunk != b"\x00" * length:
                    problems.append(f"hole segment at data[{start}:{end}] is not zero-filled")
                continue

            anchor = segment["anchor"]
            original = originals[anchor["source"]]
            expected = original[anchor["offset"] : anchor["offset"] + anchor["length"]]
            if chunk != expected:
                problems.append(f"segment data[{start}:{end}] does not match anchor {anchor}")

        if covered != len(data):
            problems.append(f"segments cover {covered} of {len(data)} returned bytes")

    return problems


def test_forensic_acceptance_scenario_with_hole_and_reread() -> None:
    """Exact acceptance sequence from the task: small read, seek-back re-read, cross the hole
    from the second-layer view, with independent verification from output plus originals.
    """
    case = build_case()
    inner = case.layer2
    originals = {"original-a": case.original_a, "original-b": case.original_b}
    log = stream.ForensicLog()

    # Step 1: read a few bytes at the start of the second-layer view (inside original A).
    first = log.add(inner.read_forensic(3))
    assert first.data == case.original_a[LAYER2_OFFSET : LAYER2_OFFSET + 3] == b"89A"
    assert first.verify(originals) == []

    # A 3-byte request at an aligned start still fills a full alignment block: the top-layer
    # operation is an aligned fetch of BLOCK bytes, i.e. alignment over-read of 5 bytes.
    top_layer_ops = [op for op in first.operations if op.layer == "range-layer-2"]
    assert any(
        op.kind == stream.FORENSIC_OP_ALIGNED_READ and op.length == BLOCK and op.detail["purpose"] == "aligned_buffer"
        for op in top_layer_ops
    )
    assert first.operations_of(stream.FORENSIC_OP_CACHE_DELIVERY) == []

    # Step 2: seek back and re-read; the retained alignment buffer delivers the bytes.
    assert inner.seek(0) == 0
    reread = log.add(inner.read_forensic(4))
    assert reread.data == case.original_a[8:12] == b"89AB"
    assert reread.verify(originals) == []

    cache_ops = reread.operations_of(stream.FORENSIC_OP_CACHE_DELIVERY)
    assert len(cache_ops) == 1
    assert cache_ops[0].layer == "range-layer-2"
    assert cache_ops[0].offset == 0
    assert cache_ops[0].length == 4
    # A pure cache delivery issues no backing aligned read at any layer.
    assert reread.operations_of(stream.FORENSIC_OP_ALIGNED_READ) == []

    # Step 3: seek to 6 and read 14 bytes across the layer-2 hole: A-tail + zeros + B-head.
    assert inner.seek(6) == 6
    cross = log.add(inner.read_forensic(14))
    expected_cross = case.original_a[14:16] + b"\x00" * HOLE_LENGTH + case.original_b[:4]
    assert cross.data == expected_cross == b"EF" + b"\x00" * 8 + b"abcd"
    assert cross.verify(originals) == []

    assert [(segment.kind, segment.start, segment.length) for segment in cross.segments] == [
        (stream.FORENSIC_SEGMENT_SOURCE, 0, 2),
        (stream.FORENSIC_SEGMENT_HOLE, 2, 8),
        (stream.FORENSIC_SEGMENT_SOURCE, 10, 4),
    ]

    a_anchor = cross.segments[0].anchor
    assert a_anchor is not None
    assert a_anchor.source == "original-a"
    assert a_anchor.offset == 14
    assert a_anchor.length == 2

    b_anchor = cross.segments[2].anchor
    assert b_anchor is not None
    assert b_anchor.source == "original-b"
    assert b_anchor.offset == 0
    assert b_anchor.length == 4

    hole_ops = cross.operations_of(stream.FORENSIC_OP_HOLE_FILL)
    assert len(hole_ops) == 1
    assert hole_ops[0].layer == "sparse-mapping"
    assert hole_ops[0].offset == HOLE_OFFSET
    assert hole_ops[0].length == HOLE_LENGTH

    # The two leading A bytes of the cross-hole read are served from the layer-2 cache that was
    # filled by the first small read (buffer offset 6 in the retained block).
    assert any(
        op.kind == stream.FORENSIC_OP_CACHE_DELIVERY
        and op.layer == "range-layer-2"
        and op.offset == 6
        and op.length == 2
        for op in cross.operations
    )

    # Independent physical I/O accounting agrees with the forensic record: original A is read
    # exactly once (one full aligned block at offset 8); the re-read and the A-tail of the
    # cross read are cache deliveries. Original B is read once for the B-head block.
    assert case.source_a.reads == [(8, BLOCK)]
    assert case.source_b.reads == [(0, BLOCK)]

    # The reviewer receives only the serialized output and the two originals and can reproduce
    # every returned byte without the stream objects or their mapping code.
    report = json.loads(json.dumps(log.to_dict()))
    assert independently_verify_report(report, originals) == []

    recorded_kinds = {op.kind for op in log.operations}
    assert {
        stream.FORENSIC_OP_ALIGNED_READ,
        stream.FORENSIC_OP_CACHE_DELIVERY,
        stream.FORENSIC_OP_HOLE_FILL,
    } <= recorded_kinds


def test_forensic_bytes_always_match_plain_read_sequence() -> None:
    forensic_case = build_case()
    plain_case = build_case()
    forensic_view = forensic_case.layer2
    plain_view = plain_case.layer2

    assert forensic_view.read_forensic(3).data == plain_view.read(3)

    forensic_view.seek(0)
    plain_view.seek(0)
    assert forensic_view.read_forensic(4).data == plain_view.read(4)

    forensic_view.seek(6)
    plain_view.seek(6)
    assert forensic_view.read_forensic(14).data == plain_view.read(14)


def test_readinto_keeps_its_return_convention() -> None:
    case = build_case()
    inner = case.layer2

    inner.seek(0)
    small_buffer = bytearray(4)
    read_count = inner.readinto(small_buffer)
    assert read_count == 4
    assert bytes(small_buffer[:read_count]) == b"89AB"
    assert inner.tell() == 4

    inner.seek(0)
    full_block_buffer = bytearray(BLOCK)
    read_count = inner.readinto(full_block_buffer)
    assert read_count == BLOCK
    assert bytes(full_block_buffer) == b"89ABCDEF"
    assert inner.tell() == BLOCK


def test_forensic_verify_detects_mismatched_originals() -> None:
    case = build_case()
    result = case.layer2.read_forensic(3)

    assert result.verify({"original-a": b"\x00" * len(ORIGINAL_A), "original-b": ORIGINAL_B})
    assert result.verify({"original-a": ORIGINAL_A, "original-b": ORIGINAL_B}) == []


def test_read_forensic_default_read_to_end() -> None:
    case = build_case()
    result = case.layer2.read_forensic()

    assert result.requested == -1
    assert len(result.data) == LAYER2_SIZE
    assert result.data == b"89ABCDEF" + b"\x00" * HOLE_LENGTH + ORIGINAL_B
    assert result.verify({"original-a": ORIGINAL_A, "original-b": ORIGINAL_B}) == []
    assert sum(segment.length for segment in result.segments) == LAYER2_SIZE


def test_read_forensic_unknown_size_default_read() -> None:
    view = stream.RangeStream(io.BytesIO(b"abcdefghij"), 2, None, align=4)
    result = view.read_forensic()

    assert result.data == b"cdefghij"
    assert result.verify({result.segments[0].anchor.source: view._fh}) == []
    assert result.segments[0].anchor is not None
    assert result.segments[0].anchor.offset == 2


def test_runlist_stream_sparse_hole_forensics() -> None:
    source = io.BytesIO(ORIGINAL_A + ORIGINAL_B)
    view = stream.RunlistStream(
        source,
        [(0, 1), (None, 1), (1, 1)],
        size=24,
        block_size=BLOCK,
        align=BLOCK,
        name="combined-original",
    )

    result = view.read_forensic(24)
    assert result.data == ORIGINAL_A[:8] + b"\x00" * BLOCK + ORIGINAL_A[8:16]
    assert result.verify({"combined-original": source}) == []

    holes = result.segments_of(stream.FORENSIC_SEGMENT_HOLE)
    assert len(holes) == 1
    assert holes[0].length == BLOCK

    assert result.operations_of(stream.FORENSIC_OP_HOLE_FILL)
    source_segments = result.segments_of(stream.FORENSIC_SEGMENT_SOURCE)
    assert source_segments[-1].anchor is not None
    assert source_segments[-1].anchor.source == "combined-original"
    assert source_segments[-1].anchor.offset == BLOCK


def test_direct_range_stream_anchor() -> None:
    source = io.BytesIO(ORIGINAL_A)
    view = stream.RangeStream(source, 5, 11, align=4)

    result = view.read_forensic(3)
    assert result.data == ORIGINAL_A[5:8] == b"567"
    assert result.segments[0].anchor is not None
    assert result.segments[0].anchor.offset == 5
    assert result.verify({result.segments[0].anchor.source: source}) == []


def test_mapping_stream_gap_is_zero_filled_for_plain_read() -> None:
    mapping = stream.MappingStream(align=BLOCK)
    mapping.add(0, len(ORIGINAL_A), io.BytesIO(ORIGINAL_A), name="a")
    mapping.add(SECOND_ORIGIN_OFFSET, len(ORIGINAL_B), io.BytesIO(ORIGINAL_B), name="b")

    assert mapping.read() == ORIGINAL_A + b"\x00" * HOLE_LENGTH + ORIGINAL_B

    mapping.seek(HOLE_OFFSET - 2)
    assert mapping.read(HOLE_LENGTH + 4) == b"EF" + b"\x00" * HOLE_LENGTH + ORIGINAL_B[:2]


@pytest.mark.parametrize("align", [4, 8])
def test_forensic_cross_hole_works_at_multiple_alignments(align: int) -> None:
    original_a = bytes(65 + (index % 26) for index in range(16))
    original_b = bytes(97 + (index % 26) for index in range(16))

    mapping = stream.MappingStream(align=align)
    mapping.add(0, 16, io.BytesIO(original_a), name="a")
    mapping.add(16 + align, 16, io.BytesIO(original_b), name="b")

    layer1 = stream.RangeStream(mapping, 0, 32 + align, align=align)
    layer2 = stream.RangeStream(layer1, align, 32, align=align)

    first = layer2.read_forensic(2)
    assert first.data == original_a[align : align + 2]
    layer2.seek(0)
    assert layer2.read_forensic(3).data == original_a[align : align + 3]

    cross_position = 16 - align - 2
    layer2.seek(cross_position)
    cross = layer2.read_forensic(align + 5)
    expected = original_a[14:16] + b"\x00" * align + original_b[:3]
    assert cross.data == expected

    report = json.loads(json.dumps({"results": [cross.to_dict()]}))
    assert independently_verify_report(report, {"a": original_a, "b": original_b}) == []
    assert cross.operations_of(stream.FORENSIC_OP_HOLE_FILL)


def test_read_forensic_rejects_invalid_length() -> None:
    case = build_case()
    with pytest.raises(ValueError, match="invalid number of bytes"):
        case.layer2.read_forensic(-2)


def test_forensic_log_serialization_round_trip() -> None:
    case = build_case()
    log = stream.ForensicLog()
    log.add(case.layer2.read_forensic(3))
    case.layer2.seek(0)
    log.add(case.layer2.read_forensic(4))

    serialized = json.dumps(log.to_dict())
    restored = json.loads(serialized)
    assert len(restored["results"]) == 2
    assert restored["results"][0]["segments"][0]["anchor"]["source"] == "original-a"
    assert restored["operations"][0]["kind"] == stream.FORENSIC_OP_ALIGNED_READ
    assert restored["operations"][-1]["kind"] == stream.FORENSIC_OP_CACHE_DELIVERY


def test_stream_module_exports_forensic_api() -> None:
    assert stream.ForensicReadResult is not None
    assert stream.ForensicLog is not None
    assert callable(stream.AlignedStream.read_forensic)
