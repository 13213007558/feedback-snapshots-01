# -*- coding: utf-8 -*-
"""
Regression tests for SS-261208-B29.

Telemetry frame shape: a bit-field segment (``Bitwise``/``BitStruct`` with legal
non-byte-multiple field widths) followed by an ordinary byte field.  The tests
drive parsing through handles that record the actual read ranges, sweep the
short-read/truncation point across every split position, and check that:

* the bit-level and byte-level views agree on the same physical input at the
  segment boundary;
* healthy templates round-trip byte-for-byte, including non-byte-aligned totals;
* every missing suffix is reported as a precise ``StreamError`` (incomplete),
  never as a raw ``ValueError``/``IOError`` or a silent mis-parse;
* the next byte field starts at the explainable physical boundary;
* error handling does not buffer or scale with a large unread trailing tail.
"""

import io
import os
import tracemalloc

import pytest

from construct import (
    Array,
    BitStruct,
    Bitwise,
    BitsInteger,
    Byte,
    Bytes,
    Const,
    ConstructError,
    GreedyRange,
    Nibble,
    StreamError,
    Struct,
    this,
)


PAYLOAD = b"\x11\x22\x33\x44"


# --------------------------------------------------------------------------- #
# Recording handles: each one logs the actual (start, end) range of every read.
# --------------------------------------------------------------------------- #
class RangeMemoryHandle:
    """Exact-read, seekable in-memory handle (BytesIO semantics)."""

    kind = "memory"

    def __init__(self, data):
        self._io = io.BytesIO(bytes(data))
        self.data = bytes(data)
        self.ranges = []
        self._seq = 0

    def read(self, n=-1):
        before = self._io.tell()
        out = self._io.read() if n is None or n < 0 else self._io.read(n)
        after = self._io.tell()
        self.ranges.append((self._seq, n, before, after, len(out)))
        self._seq += 1
        return out

    def write(self, data):
        return self._io.write(data)

    def seek(self, *args):
        return self._io.seek(*args)

    def tell(self):
        return self._io.tell()

    def seekable(self):
        return True

    def close(self):
        self._io.close()


class RangeFileHandle:
    """Real regular-file handle wrapped with range recording."""

    kind = "file"

    def __init__(self, data, directory):
        self._path = os.path.join(str(directory), "range-handle-%d.bin" % id(self))
        self._file = open(self._path, "w+b")
        self._file.write(bytes(data))
        self._file.flush()
        self._file.seek(0)
        self.data = bytes(data)
        self.ranges = []
        self._seq = 0

    def read(self, n=-1):
        before = self._file.tell()
        out = self._file.read() if n is None or n < 0 else self._file.read(n)
        after = self._file.tell()
        self.ranges.append((self._seq, n, before, after, len(out)))
        self._seq += 1
        return out

    def write(self, data):
        return self._file.write(data)

    def seek(self, *args):
        return self._file.seek(*args)

    def tell(self):
        return self._file.tell()

    def seekable(self):
        return True

    def close(self):
        self._file.close()
        try:
            os.unlink(self._path)
        except OSError:
            pass


class RangeChunkHandle:
    """Handle whose ``read(n)`` returns at most ``chunk`` bytes (short reads)."""

    kind = "chunk"

    def __init__(self, data, chunk=1):
        self._io = io.BytesIO(bytes(data))
        self.chunk = chunk
        self.data = bytes(data)
        self.ranges = []
        self._seq = 0

    def read(self, n=-1):
        before = self._io.tell()
        if n is None or n < 0:
            out = self._io.read()
        else:
            out = self._io.read(min(n, self.chunk))
        after = self._io.tell()
        self.ranges.append((self._seq, n, before, after, len(out)))
        self._seq += 1
        return out

    def write(self, data):
        return self._io.write(data)

    def seek(self, *args):
        return self._io.seek(*args)

    def tell(self):
        return self._io.tell()

    def seekable(self):
        return True

    def close(self):
        self._io.close()


class ShortPointBackedHandle:
    """
    Backed by a large buffer but only serves bytes up to ``limit`` (the configured
    short-read point).  The large backing tail is therefore never reachable.
    """

    kind = "shortpoint"

    def __init__(self, backing, limit):
        self._io = io.BytesIO(bytes(backing))
        self.limit = limit
        self.ranges = []
        self._seq = 0
        self.total_returned = 0

    def read(self, n=-1):
        pos = self._io.tell()
        available = max(0, self.limit - pos)
        if available == 0:
            out = b""
        elif n is None or n < 0:
            out = self._io.read(available)
        else:
            out = self._io.read(min(n, available))
        self.total_returned += len(out)
        self.ranges.append((self._seq, n, pos, self._io.tell(), len(out)))
        self._seq += 1
        return out

    def seek(self, *args):
        return self._io.seek(*args)

    def tell(self):
        return self._io.tell()

    def seekable(self):
        return True

    def close(self):
        self._io.close()


def make_handle(kind, data, tmp_path):
    if kind == "memory":
        return RangeMemoryHandle(data)
    if kind == "file":
        return RangeFileHandle(data, tmp_path)
    if kind == "chunk":
        return RangeChunkHandle(data, chunk=1)
    raise ValueError("unknown handle kind %r" % kind)


# --------------------------------------------------------------------------- #
# Telemetry layouts.  ``bit_bits`` is the total logical bit width of the bit
# segment; the physical segment size is ceil(bit_bits / 8).
# --------------------------------------------------------------------------- #
LAYOUT_DATA = [
    (
        "aligned-32",
        Struct(
            "bitseg" / Bitwise(Struct(
                "sync" / BitsInteger(8),
                "flags" / BitsInteger(3),
                "mode" / BitsInteger(5),
                "sens" / BitsInteger(12),
                "pad" / BitsInteger(4),
            )),
            "payload" / Bytes(4),
        ),
        dict(bitseg=dict(sync=0xA5, flags=0b101, mode=0b11010, sens=0xABC, pad=0xF),
             payload=PAYLOAD),
        32,
    ),
    (
        "unaligned-36",
        Struct(
            "bitseg" / Bitwise(Struct(
                "sync" / BitsInteger(8),
                "flags" / BitsInteger(3),
                "seq" / BitsInteger(13),
                "sens" / BitsInteger(12),
            )),
            "payload" / Bytes(4),
        ),
        dict(bitseg=dict(sync=0xA5, flags=0b101, seq=1234, sens=4095), payload=PAYLOAD),
        36,
    ),
    (
        "nibble-mix-20",
        Struct(
            "bitseg" / BitStruct(
                "magic" / Nibble,
                "code" / BitsInteger(12),
                "tail" / Nibble,
            ),
            "payload" / Bytes(4),
        ),
        dict(bitseg=dict(magic=0xA, code=0xBCD, tail=0xF), payload=PAYLOAD),
        20,
    ),
    (
        "dynamic-count-40",
        Struct(
            "bitseg" / Bitwise(Struct(
                "sync" / BitsInteger(8),
                "count" / BitsInteger(8),
                "samples" / Array(this.count, BitsInteger(12)),
            )),
            "payload" / Bytes(4),
        ),
        dict(bitseg=dict(sync=0xA5, count=2, samples=[0x123, 0x456]), payload=PAYLOAD),
        40,
    ),
]

LAYOUTS = [pytest.param(*row, id=row[0]) for row in LAYOUT_DATA]

HANDLE_KINDS = ("memory", "file", "chunk")


def physical_bit_bytes(bit_bits):
    return (bit_bits + 7) // 8


def assert_ranges_within_cut(handle, cut):
    for seq, requested, start, end, got in handle.ranges:
        assert 0 <= start <= end <= cut, (
            "read range %d..%d escapes truncated input of length %d (req=%r)" % (start, end, cut, requested)
        )
        assert end - start == got, "recorder range length mismatch: %r" % (handle.ranges,)


# --------------------------------------------------------------------------- #
# Healthy templates: byte-identical round trip for every legal width layout.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name,template,obj,bit_bits", LAYOUTS)
def test_healthy_roundtrip_byte_identical(name, template, obj, bit_bits):
    blob = template.build(obj)
    assert len(blob) == physical_bit_bytes(bit_bits) + 4
    parsed = template.parse(blob)
    assert template.build(parsed) == blob
    compiled = template.compile()
    assert compiled.build(compiled.parse(blob)) == blob


@pytest.mark.parametrize("name,template,obj,bit_bits", LAYOUTS)
@pytest.mark.parametrize("kind", HANDLE_KINDS)
def test_full_handle_parse_matches_bytes(name, template, obj, bit_bits, kind, tmp_path):
    blob = template.build(obj)
    handle = make_handle(kind, blob, tmp_path)
    try:
        parsed = template.parse_stream(handle)
        assert template.build(parsed) == blob
        assert handle.tell() == len(blob)
    finally:
        handle.close()


# --------------------------------------------------------------------------- #
# The core sweep: move the short-read point across every split position.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name,template,obj,bit_bits", LAYOUTS)
@pytest.mark.parametrize("kind", HANDLE_KINDS)
def test_short_read_sweep_marks_incomplete(name, template, obj, bit_bits, kind, tmp_path):
    blob = template.build(obj)
    failures = []
    for cut in range(0, len(blob) + 1):
        handle = make_handle(kind, blob[:cut], tmp_path)
        try:
            try:
                parsed = template.parse_stream(handle)
            except StreamError as exc:
                if cut == len(blob):
                    failures.append("cut=%d: full input raised StreamError: %s" % (cut, exc))
                message = str(exc)
                if "less than specified" not in message and "read() failed" not in message:
                    failures.append("cut=%d: error lacks expected/found detail: %s" % (cut, message))
                continue
            except ConstructError as exc:
                failures.append("cut=%d: %s: %s" % (cut, type(exc).__name__, str(exc).splitlines()[-1]))
                continue
            except Exception as exc:  # noqa: BLE001 - the contract is ConstructError only
                failures.append("cut=%d: raw %s escaped: %s" % (cut, type(exc).__name__, exc))
                continue
            if cut < len(blob):
                failures.append("cut=%d: truncated input parsed successfully" % cut)
            else:
                if template.build(parsed) != blob:
                    failures.append("cut=%d: full-handle round trip diverged" % cut)
        finally:
            assert_ranges_within_cut(handle, cut)
            handle.close()
    assert not failures, "short-read sweep failures for %s/%s:\n%s" % (
        name, kind, "\n".join(failures),
    )


# --------------------------------------------------------------------------- #
# Boundary explainability: the ordinary byte field's first read starts exactly
# at the physical byte where the bit segment ends.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name,template,obj,bit_bits", LAYOUTS)
def test_next_byte_field_starts_at_explainable_boundary(name, template, obj, bit_bits):
    blob = template.build(obj)
    boundary = physical_bit_bytes(bit_bits)
    handle = RangeMemoryHandle(blob)
    try:
        template.parse_stream(handle)
    finally:
        handle.close()

    payload_reads = [
        (start, end, requested)
        for _, requested, start, end, got in handle.ranges
        if requested == 4 and got == 4 and start >= boundary - 1
    ]
    assert any(start == boundary for start, end, requested in payload_reads), (
        "payload field did not start at physical boundary %d; ranges=%r" % (boundary, handle.ranges)
    )
    # The physical ranges consumed for the bit segment tile [0, boundary).
    bit_ranges = [(s, e) for _, req, s, e, g in handle.ranges if e <= boundary or s < boundary]
    covered = 0
    for start, end in sorted(bit_ranges):
        if start <= covered:
            covered = max(covered, end)
    assert covered == boundary, "bit segment physical coverage %d != boundary %d; ranges=%r" % (
        covered, boundary, handle.ranges,
    )


# --------------------------------------------------------------------------- #
# Several independent records concatenated: a truncated trailing record must
# not consume the neighbour's first byte; complete prefix records stay intact.
# --------------------------------------------------------------------------- #
def test_independent_records_sweep(tmp_path):
    record = LAYOUT_DATA[0][1]
    first_obj = LAYOUT_DATA[0][2]
    first = record.build(first_obj)
    second_obj = dict(
        bitseg=dict(sync=0x5A, flags=0b001, mode=0b00001, sens=0x001, pad=0x0),
        payload=b"\xaa\xbb\xcc\xdd",
    )
    second = record.build(second_obj)
    stream = GreedyRange(record)
    blob = first + second
    assert len(first) == 8 and len(second) == 8

    for kind in HANDLE_KINDS:
        for cut in range(0, len(blob) + 1):
            handle = make_handle(kind, blob[:cut], tmp_path)
            try:
                result = stream.parse_stream(handle)
            except Exception as exc:  # noqa: BLE001 - GreedyRange should contain failures
                raise AssertionError("multi-record %s cut=%d leaked %s: %s"
                                     % (kind, cut, type(exc).__name__, exc))
            finally:
                assert_ranges_within_cut(handle, cut)
                handle.close()

            if cut >= len(first):
                assert len(result) >= 1, "cut=%d: complete first record missing" % cut
                assert record.build(result[0]) == first, "cut=%d: first record bytes altered" % cut
            else:
                assert len(result) == 0, "cut=%d: no complete record expected" % cut

    memory_handle = RangeMemoryHandle(blob)
    try:
        result = stream.parse_stream(memory_handle)
        assert stream.build(result) == blob
    finally:
        memory_handle.close()


# --------------------------------------------------------------------------- #
# Memory: an error on a bad/truncated input must not allocate proportional to
# an unread 32 MiB trailing region.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("tail_mib", [1, 32])
def test_error_memory_does_not_grow_with_unread_tail(tail_mib):
    name, template, obj, bit_bits = LAYOUT_DATA[1]  # unaligned-36: 5 physical bit bytes
    blob = template.build(obj)
    short_point = 4  # cut inside the bit segment (needs 5 bytes)
    backing = blob[:short_point] + b"\x00" * (tail_mib << 20)

    tracemalloc.start(15)
    try:
        handle = ShortPointBackedHandle(backing, limit=short_point)
        with pytest.raises(StreamError):
            template.parse_stream(handle)
        current, peak = tracemalloc.get_traced_memory()
        total_read = handle.total_returned
    finally:
        tracemalloc.stop()
        handle.close()

    assert total_read <= short_point + 16, (
        "parser read %d bytes although the short-read point is %d and a %d MiB tail "
        "was supposed to stay unread" % (total_read, short_point, tail_mib)
    )
    assert peak < 16 * 1024 * 1024, (
        "parse-error extra peak %.1f MiB scales with the %d MiB tail" % (peak / 1e6, tail_mib)
    )


def test_bad_magic_error_leaves_large_tail_unread():
    template = Struct(
        "magic" / Const(0xA5, Byte),
        "bitseg" / Bitwise(Struct("a" / BitsInteger(8), "b" / BitsInteger(8))),
        "payload" / Bytes(4),
    )
    big_input = b"\x00" + b"\x00" * (32 << 20)
    handle = RangeMemoryHandle(big_input)
    tracemalloc.start(15)
    try:
        with pytest.raises(ConstructError):
            template.parse_stream(handle)
        current, peak = tracemalloc.get_traced_memory()
        final_tell = handle.tell()
    finally:
        tracemalloc.stop()
        handle.close()
    assert final_tell <= 2
    assert peak < 16 * 1024 * 1024


# --------------------------------------------------------------------------- #
# Direct adapter-level boundary semantics.
# --------------------------------------------------------------------------- #
def test_restreamed_reader_returns_available_prefix_on_eof():
    from construct.lib.bitstream import RestreamedBytesIO
    from construct.lib.binary import bytes2bits, bits2bytes

    physical = RangeMemoryHandle(bytes.fromhex("a5ba"))
    stream = RestreamedBytesIO(physical, bytes2bits, 1, bits2bytes, 8)
    # 36 virtual bits requested but only 16 decoded bits available.
    data = stream.read(36)
    assert len(data) == 16
    assert data == bytes2bits(b"\xa5\xba")
    # A subsequent read sees clean EOF instead of resurrecting the buffer.
    assert stream.read(4) == b""
    stream.close()  # read-side surplus must not raise


def test_restreamed_writer_flushes_partial_group_as_zero_padding():
    from construct.lib.bitstream import RestreamedBytesIO
    from construct.lib.binary import bytes2bits, bits2bytes

    sink = RangeMemoryHandle(b"")
    stream = RestreamedBytesIO(sink, bytes2bits, 1, bits2bytes, 8)
    stream.write(bytes([0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1]))  # 12 bit-bytes
    stream.close()
    # First 8 bits 01001101 -> 0x4D; remaining 4 bits 1111 are zero-padded to
    # 11110000 -> 0xF0 (padding occupies the low bits of the final byte).
    assert sink._io.getvalue() == bytes([0b01001101, 0b11110000])


def test_bitwise_non_aligned_total_roundtrip_and_sizeof():
    template = Bitwise(Struct(
        "a" / BitsInteger(8),
        "b" / BitsInteger(3),
        "c" / BitsInteger(13),
        "d" / BitsInteger(12),
    ))
    assert template.sizeof() == 5  # ceil(36/8) physical bytes
    obj = dict(a=0xA5, b=5, c=1234, d=4095)
    blob = template.build(obj)
    assert len(blob) == 5
    parsed = template.parse(blob)
    assert parsed == obj
    assert template.build(parsed) == blob
