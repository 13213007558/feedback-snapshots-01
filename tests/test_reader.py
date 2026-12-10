import pytest

import bitstring
from bitstring import Array, BitArray, Bits, Dtype, Reader, pack


def test_creation_and_bits_property():
    bits = Bits("0x12345")
    r = Reader(bits, 4)
    assert r.bits is bits
    assert len(r) == 20
    assert r.pos == 4
    assert repr(r) == "Reader(<Bits of length 20 bits>, pos=4)"

    with pytest.raises(TypeError):
        Reader("0x234")
    with pytest.raises(TypeError):
        Reader(b"hello")


def test_bits_is_read_only():
    r = Reader(Bits("0x12345"))
    with pytest.raises(AttributeError):
        r.bits = BitArray("0xff")


def test_position_is_range_checked():
    r = Reader(Bits("0xf"))
    r.pos = 4
    assert r.pos == 4
    with pytest.raises(ValueError):
        r.pos = 5
    with pytest.raises(ValueError):
        r.pos = -1
    assert r.pos == 4

    with pytest.raises(ValueError):
        Reader(Bits("0xf"), pos=100)
    with pytest.raises(TypeError):
        r.pos = "4"


def test_bytepos():
    r = Reader(Bits("0xff"), pos=3)
    with pytest.raises(ValueError):
        _ = r.bytepos
    r.pos = 8
    assert r.bytepos == 1

    r = Reader(Bits.from_zeros(64))
    r.bytepos = 6
    assert r.pos == 48
    assert r.bytepos == 6
    with pytest.raises(ValueError):
        r.bytepos = 9


def test_remaining_and_at_end():
    r = Reader(Bits("0x160120f"), pos=12)
    assert r.remaining == 16
    assert not r.at_end
    r.pos += 16
    assert r.remaining == 0
    assert r.at_end


def test_read_value():
    r = Reader(Bits("0x12345"), 4)
    assert r.read_value("u4") == 2
    assert r.pos == 8
    assert r.read_value(Dtype("hex4")) == "3"
    assert r.pos == 12
    # An unsized dtype takes everything that is left.
    assert r.read_value("hex") == "45"
    assert r.pos == 20


def test_read_value_of_variable_length_dtype():
    r = Reader(Bits("ue=12, ue=3"))
    assert r.read_value("ue") == 12
    assert r.read_value("ue") == 3
    assert r.at_end


def test_read_value_rejects_multiple_dtypes():
    r = Reader(Bits("0x1234"))
    with pytest.raises(ValueError):
        r.read_value("u8, u8")
    assert r.pos == 0


def test_read_value_rejects_a_bit_count():
    r = Reader(Bits("0x1234"))
    with pytest.raises(TypeError):
        r.read_value(8)


def test_read_bits():
    r = Reader(Bits("0x160120f"))
    assert r.read_bits(12).hex == "160"
    assert r.pos == 12
    assert r.read_bits(0) == Bits()
    # Equivalent to the fixed-length bits dtype.
    r.pos = 0
    assert r.read_value("bits12").hex == "160"


def test_read_bits_rejects_a_bitstring():
    r = Reader(Bits("0x1234"))
    with pytest.raises(TypeError):
        r.read_bits(Bits("0x12"))
    with pytest.raises(ValueError):
        r.read_bits(-1)


def test_short_reads_raise_and_leave_pos_alone():
    r = Reader(Bits("0xff"), 4)
    for call in (lambda: r.read_bits(5),
                 lambda: r.read_value("u5"),
                 lambda: r.peek_value("u5"),
                 lambda: r.read_list("u2, u3")):
        with pytest.raises(bitstring.ReadError):
            call()
        assert r.pos == 4


def test_read_list():
    r = Reader(Bits("0b10001111001"))
    assert r.read_list("pad:1, uint:3, pad:4, uint:3") == [0, 1]
    assert r.pos == 11

    r.pos = 0
    assert r.read_list(["5", "3", 3]) == [Bits("0b10001"), Bits("0b111"), Bits("0b001")]
    assert r.pos == 11

    r = Reader(Bits("0x0102"))
    assert r.read_list("bits8, hex:b", b=4) == [Bits("0x01"), "0"]
    assert r.pos == 12


def test_read_array():
    r = Reader(Bits("0x0102030405"))
    assert r.read_array("u8", 3).equals(Array("u8", [1, 2, 3]))
    assert r.pos == 24
    assert r.read_array("u8").equals(Array("u8", [4, 5]))
    assert r.at_end


def test_read_array_leaves_a_partial_item():
    r = Reader(Bits("0x0102") + Bits("0b101"))
    assert r.read_array("u8").equals(Array("u8", [1, 2]))
    assert r.remaining == 3


def test_read_array_errors():
    r = Reader(Bits("0x0102"))
    with pytest.raises(bitstring.ReadError):
        r.read_array("u8", 3)
    assert r.pos == 0
    with pytest.raises(ValueError):
        r.read_array("u8", -1)
    with pytest.raises(ValueError):
        r.read_array("ue", 2)


def test_peeking():
    r = Reader(Bits("0x01ff"))
    assert r.peek_value("u8") == 1
    assert r.pos == 0
    assert r.peek_bits(4).bin == "0000"
    assert r.pos == 0
    r.pos = 8
    assert r.peek_value("u8") == 255
    assert r.pos == 8


def test_bookmark():
    r = Reader(Bits("0x01ff02"))
    with r.bookmark() as same_reader:
        assert same_reader is r
        assert r.read_list("u8, u16") == [1, 65282]
        assert r.pos == 24
    assert r.pos == 0


def test_bookmark_restores_after_an_exception():
    r = Reader(Bits("0x01ff02"), pos=8)
    with pytest.raises(bitstring.ReadError):
        with r.bookmark():
            r.read_bits(8)
            r.read_bits(100)
    assert r.pos == 8


def test_align():
    r = Reader(Bits.from_zeros(64), pos=3)
    assert r.align() == 5
    assert r.pos == 8
    assert r.align() == 0
    assert r.align(32) == 24
    assert r.pos == 32

    with pytest.raises(ValueError):
        r.align(0)
    with pytest.raises(ValueError):
        r.align(-8)
    assert r.pos == 32


def test_align_past_the_end_raises():
    r = Reader(Bits("0b1"), pos=1)
    with pytest.raises(ValueError):
        r.align()
    assert r.pos == 1


def test_seek_to_and_seek_past():
    r = Reader(Bits("0xaabbcc00dd"))
    assert r.seek_to("0x00", bytealigned=True) is True
    assert r.bytepos == 3
    # A match under the cursor is found where it is.
    assert r.seek_to("0x00", bytealigned=True) is True
    assert r.bytepos == 3
    assert r.seek_past("0x00", bytealigned=True) is True
    assert r.bytepos == 4


def test_seek_past_makes_progress_in_a_loop():
    r = Reader(Bits("0x0000010c0000011f"))
    values = []
    while r.seek_past("0x000001", bytealigned=True):
        values.append(r.read_value("u8"))
    assert values == [12, 31]


def test_seek_back_to():
    r = Reader(Bits("0x00ff00ff"), pos=32)
    assert r.seek_back_to("0xff") is True
    assert r.pos == 24
    assert r.seek_back_to("0xff") is True
    assert r.pos == 8
    assert r.seek_back_to("0xff") is False
    assert r.pos == 8


def test_a_missed_seek_returns_false_and_does_not_move():
    r = Reader(Bits("0b000111000111"), pos=5)
    assert r.seek_to("0b101") is False
    assert r.pos == 5
    assert r.seek_past("0b101") is False
    assert r.pos == 5
    assert r.seek_back_to("0b101") is False
    assert r.pos == 5


def test_seeks_search_forwards_from_pos_only():
    r = Reader(Bits("0b000111000111"), pos=5)
    assert r.seek_to("0b111") is True
    assert r.pos == 9


def test_bytealigned_is_keyword_only():
    # A bare True at the call site says nothing about what it means.
    r = Reader(Bits("0x00aa"))
    assert r.seek_to("0xaa", bytealigned=True) is True
    assert r.pos == 8
    for call in (lambda: r.seek_to("0xaa", True),
                 lambda: r.seek_past("0xaa", True),
                 lambda: r.seek_back_to("0xaa", True),
                 lambda: r.read_to("0xaa", True),
                 lambda: r.read_past("0xaa", True)):
        with pytest.raises(TypeError):
            call()


def test_item_counts_are_spelled_n_and_result_limits_count():
    # 'n' is a number of items, 'count' is a cap on results, 'length'/'bits' are bits.
    import inspect
    from bitstring import Array
    r = Reader(Bits("0xffee"))
    assert r.read_array("u8", n=2).to_list() == [255, 238]
    with pytest.raises(TypeError):
        Reader(Bits("0xffee")).read_array("u8", count=2)
    # Array uses 'n' for the same job.
    assert "n" in inspect.signature(Array.from_file).parameters
    assert "n" in inspect.signature(Array.from_zeros).parameters
    # 'count' is left meaning a limit on how many results come back.
    assert list(Bits("0xffff").findall("0xf", count=2)) == [0, 1]  # overlapping
    assert len(list(Bits("0xffff").cut(4, count=2))) == 2


def test_reader_uses_the_bitstring_spellings():
    # Not byte_aligned/byte_pos, which are the tibs spellings.
    r = Reader(Bits("0x00aa"), pos=8)
    assert r.bytepos == 1
    assert not hasattr(r, "byte_pos")
    r.bytepos = 0
    assert r.pos == 0
    assert r.seek_to("0xaa", bytealigned=True) is True
    with pytest.raises(TypeError):
        r.seek_to("0xaa", byte_aligned=True)


def test_searching_rejects_empty_and_integer_needles():
    r = Reader(Bits("0x1234"))
    for call in (lambda bs: r.seek_to(bs),
                 lambda bs: r.seek_past(bs),
                 lambda bs: r.seek_back_to(bs),
                 lambda bs: r.read_to(bs),
                 lambda bs: r.read_past(bs)):
        with pytest.raises(ValueError):
            call(Bits())
        with pytest.raises(TypeError):
            call(4)


def test_read_to_and_read_past():
    r = Reader(Bits("0xaabbcc00dd"))
    assert r.read_to("0x00", bytealigned=True).hex == "aabbcc"
    assert r.bytepos == 3
    assert r.read_past("0x00", bytealigned=True).hex == "00"
    assert r.bytepos == 4

    r = Reader(Bits("0xaabb"))
    assert r.read_to("0xaa", bytealigned=True) == Bits()
    assert r.pos == 0
    assert r.read_past("0xaa", bytealigned=True) == "0xaa"
    assert r.bytepos == 1


def test_a_missed_read_to_raises_and_does_not_move():
    r = Reader(Bits("0xaabb00aa00bb"), pos=8)
    with pytest.raises(bitstring.ReadError):
        r.read_to("0xcc", bytealigned=True)
    assert r.pos == 8
    with pytest.raises(bitstring.ReadError):
        r.read_past("0xcc", bytealigned=True)
    assert r.pos == 8


def test_from_file(tmp_path):
    path = tmp_path / "data.bin"
    path.write_bytes(b"\x01\x02\x03\x04")
    r = Reader.from_file(path)
    assert len(r) == 32
    assert r.pos == 0
    assert r.read_value("u16") == 258

    r = Reader.from_file(path, offset=8, length=8)
    assert len(r) == 8
    assert r.read_value("u8") == 2

    with open(path, "rb") as f:
        r = Reader.from_file(f)
    assert r.read_bits(8) == "0x01"


def test_mutable_bits_are_exposed_directly():
    bits = BitArray("0x00ff")
    r = Reader(bits)
    assert r.bits is bits
    assert r.read_value("u8") == 0
    assert r.pos == 8

    r.bits.append("0xff")
    assert bits == "0x00ffff"
    assert r.pos == 8
    assert r.read_value("u8") == 255


def test_reading_a_bitarray_that_has_shrunk():
    bits = BitArray("0x00ff")
    r = Reader(bits, pos=16)
    bits.clear()
    assert r.pos == 16
    with pytest.raises(bitstring.ReadError):
        r.read_bits(1)
    assert r.pos == 16
    assert r.remaining == 0
    assert r.at_end
    # A search clamps the stale position rather than raising.
    assert r.seek_to("0x00") is False


def test_reader_with_pack_result():
    bits = pack("uint8, uint8", 1, 2)
    assert type(bits) is Bits
    r = Reader(bits)
    assert r.read_value("uint8") == 1
    assert r.read_value("uint8") == 2


@pytest.mark.parametrize(
    "name",
    ["read", "readlist", "peek", "peek_list", "peeklist", "readto",
     "byte_align", "bytealign", "find", "rfind", "bitpos"],
)
def test_version_4_names_explain_themselves(name):
    r = Reader(Bits("0x1234"))
    with pytest.raises(AttributeError, match="bitstring 5"):
        getattr(r, name)


def test_unknown_attribute_still_raises_a_plain_error():
    r = Reader(Bits("0x1234"))
    with pytest.raises(AttributeError):
        r.no_such_thing


# ---------------------------------------------------------------------------
# Variable-length business codes with a preview-then-consume viewer (feedback
# UID 77735 / question 400-B033).
#
# A device archive record is a variable-length id, modelled by the library's
# unsigned exponential-Golomb 'ue' code (a legal zero id is the single bit 1),
# followed by a fixed 8-bit amplitude field. The viewer previews the id
# speculatively and only then hands the confirmed boundary to the real reader.
# Every case is replayed both on a byte boundary and at a non-byte-aligned bit
# offset, and positions are checked against the actual bit layout.
# ---------------------------------------------------------------------------

B033_UE = "ue"


def _b033_id(value):
    return Bits(f"{B033_UE}={value}")


def _b033_record(uid, amplitude):
    return _b033_id(uid) + Bits(uint=amplitude, length=8)


@pytest.mark.parametrize("offset", [0, 1, 3, 7])
@pytest.mark.parametrize("uid, amplitude", [
    (0, 0x11),
    (0, 0xFF),
    (1, 0x22),
    (7, 0x33),
    (12, 0x44),
    (1000, 0x55),
])
def test_b033_preview_does_not_move_cursor_and_consume_matches_bit_positions(offset, uid, amplitude):
    record = _b033_record(uid, amplitude)
    fragment = Bits.from_zeros(offset) + record if offset else record
    reader = Reader(fragment, pos=offset)
    boundary = offset
    code_length = len(_b033_id(uid))

    # Repeated previews only observe the data; the confirmed cursor is untouched.
    assert reader.peek_value(B033_UE) == uid
    assert reader.peek_value(B033_UE) == uid
    assert reader.pos == boundary

    # The real read starts at the original boundary and ends exactly past the code.
    assert reader.read_value(B033_UE) == uid
    assert reader.pos == boundary + code_length

    # The following fixed field starts at that verified bit position.
    assert reader.read_value("u8") == amplitude
    assert reader.pos == boundary + code_length + 8

    # Opening the same framed record without the alignment prefix agrees.
    standalone = Reader(record)
    assert standalone.peek_value(B033_UE) == uid
    assert standalone.read_value(B033_UE) == uid
    assert standalone.read_value("u8") == amplitude


@pytest.mark.parametrize("offset", [0, 3])
@pytest.mark.parametrize("pattern", ["0b00000", "0b0001", "0b00000010"])
def test_b033_confirmed_incomplete_code_fails_at_clear_boundary(offset, pattern):
    bad_id = Bits(pattern)
    fragment = Bits.from_zeros(offset) + bad_id if offset else bad_id
    reader = Reader(fragment, pos=offset)
    boundary = offset

    # A failed preview is a definite failure state and leaves the confirmed cursor.
    with pytest.raises(bitstring.ReadError):
        reader.peek_value(B033_UE)
    assert reader.pos == boundary

    # Repeated previews and the subsequent real read from the same boundary agree.
    with pytest.raises(bitstring.ReadError):
        reader.peek_value(B033_UE)
    with pytest.raises(bitstring.ReadError):
        reader.read_value(B033_UE)
    assert reader.pos == boundary

    # A fresh handle re-reading from the original boundary reaches the same point.
    fresh = Reader(fragment, pos=offset)
    with pytest.raises(bitstring.ReadError):
        fresh.read_value(B033_UE)
    assert fresh.pos == offset


def test_b033_failed_preview_does_not_consume_independent_records():
    bad_record = Bits("0b0001")
    good_record = _b033_record(42, 0x7E)

    # An archive is a collection of independently framed records. The bad record's
    # failure must not touch the next record's data or its own confirmed boundary.
    bad_reader = Reader(bad_record)
    with pytest.raises(bitstring.ReadError):
        bad_reader.peek_value(B033_UE)
    assert bad_reader.pos == 0
    with pytest.raises(bitstring.ReadError):
        bad_reader.read_value(B033_UE)
    assert bad_reader.pos == 0

    good_reader = Reader(good_record)
    assert good_reader.read_value(B033_UE) == 42
    assert good_reader.read_value("u8") == 0x7E
    assert good_reader.at_end


def test_b033_concatenated_healthy_records_then_terminal_truncation():
    archive = (_b033_record(0, 1)
               + _b033_record(7, 2)
               + _b033_record(1000, 3)
               + Bits("0b0001"))
    reader = Reader(archive)

    assert (reader.read_value(B033_UE), reader.read_value("u8")) == (0, 1)
    assert (reader.read_value(B033_UE), reader.read_value("u8")) == (7, 2)
    assert (reader.read_value(B033_UE), reader.read_value("u8")) == (1000, 3)

    boundary = reader.pos
    assert reader.remaining == 4
    with pytest.raises(bitstring.ReadError):
        reader.peek_value(B033_UE)
    assert reader.pos == boundary
    with pytest.raises(bitstring.ReadError):
        reader.read_value(B033_UE)
    assert reader.pos == boundary
    assert reader.remaining == 4


def test_b033_preview_then_consume_sweep_keeps_every_field():
    records = [_b033_record(uid, amp) for uid, amp in [
        (0, 0), (0, 255), (1, 1), (7, 9), (12, 200), (1000, 123), (10**6, 7)]]
    archive = Bits.from_joined(records)
    reader = Reader(archive)
    for uid, amplitude in [(0, 0), (0, 255), (1, 1), (7, 9), (12, 200), (1000, 123), (10**6, 7)]:
        assert reader.peek_value(B033_UE) == uid
        assert reader.read_value(B033_UE) == uid
        assert reader.read_value("u8") == amplitude
    assert reader.at_end
    assert reader.pos == len(archive)


def test_b033_five_thousand_mixed_samples_are_correct_with_bounded_work():
    import tracemalloc

    sample_count = 5000
    healthy = 0
    incomplete = 0
    digest = 0
    tracemalloc.start()
    try:
        for index in range(sample_count):
            kind = index % 10
            if kind < 8:
                uid = [0, 1, 2, 3, 7, 8, 15, 16][kind]
                amplitude = (index * 13) & 0xFF
                record = _b033_record(uid, amplitude)
                reader = Reader(record)
                assert reader.peek_value(B033_UE) == uid
                assert reader.read_value(B033_UE) == uid
                assert reader.read_value("u8") == amplitude
                digest = (digest * 1_000_003 + uid * 256 + amplitude) & 0xFFFFFFFFFFFFFFFF
                healthy += 1
            else:
                reader = Reader(Bits("0b0001"))
                with pytest.raises(bitstring.ReadError):
                    reader.peek_value(B033_UE)
                assert reader.pos == 0
                incomplete += 1
        _, traced_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert healthy == 4000
    assert incomplete == 1000
    assert digest == 0xBEBC9C4BE3F417D0
    # The per-record loop must not retain the sample corpus: the Python-level
    # allocation high-water mark stays far below the 12 MiB RSS budget.
    assert traced_peak < 2 * 1024 * 1024


def test_b033_bookmarked_preview_of_segmented_code_rolls_back():
    # A generic segmented variable-length id built from fixed-width segments:
    # each segment is one continuation bit followed by 7 payload bits, and the
    # final segment has continuation 0. A speculative multi-segment preview is
    # wrapped in bookmark() so a missing final segment leaves the confirmed cursor.
    def encode_segments(value):
        chunks = []
        while True:
            low = value & 0x7F
            value >>= 7
            if value:
                chunks.append(Bits("0b1") + Bits(uint=low, length=7))
            else:
                chunks.append(Bits("0b0") + Bits(uint=low, length=7))
                break
        return Bits.from_joined(chunks)

    def preview_segmented_id(reader):
        with reader.bookmark():
            result = 0
            shift = 0
            while True:
                continuation = reader.read_bits(1).u
                payload = reader.read_bits(7).u
                result |= payload << shift
                shift += 7
                if not continuation:
                    return result

    good = encode_segments(0)          # legal zero id: one segment, continuation 0
    reader = Reader(good)
    assert preview_segmented_id(reader) == 0
    assert reader.pos == 0              # the bookmarked preview restored the cursor
    assert reader.read_bits(8) == good  # the real read from the boundary gets it all

    positive = encode_segments(123456)
    reader = Reader(positive)
    assert preview_segmented_id(reader) == 123456
    assert reader.pos == 0
    assert reader.read_bits(len(positive)) == positive

    truncated = encode_segments(123456)[:-3]  # cut part of the final segment
    reader = Reader(truncated)
    with pytest.raises(bitstring.ReadError):
        preview_segmented_id(reader)
    assert reader.pos == 0
    # Re-reading from the original boundary reproduces the same failure.
    with pytest.raises(bitstring.ReadError):
        preview_segmented_id(reader)
    assert reader.pos == 0
