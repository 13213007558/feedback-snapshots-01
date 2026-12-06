"""Deterministic synthetic hive for REG_MULTI_SZ source-range acceptance.

The builder lays out one minimal hive with three values on the root key:

* ``SurrogateSplit`` (RegMultiSZ, large data): the logical stream is longer
  than ``0x3FD8`` bytes and is stored through a ``db`` DBRecord and a
  DBIndirectBlock with two data segments.  The UTF-16LE encoding of ``😀``
  (``3D D8 00 DE``) is split by the segment boundary: the high surrogate
  bytes end the first segment and the low surrogate bytes begin the second.
  A recognizable ``PAD!`` run follows the list terminator inside the declared
  length, and the last segment cell keeps zero slack.
* ``InlineEmpty`` (RegMultiSZ, inline): the ``0x80000004`` length marker with
  four zero bytes in the VK data-offset field, i.e. one valid empty element
  terminator followed by the list terminator.
* ``CellPadded`` (RegMultiSZ, single data cell): one ordinary HBIN data cell
  holding ``X``, a valid empty element, the list terminator and ``PAD!``
  trailing bytes.

All offsets below are absolute file offsets; stored cell pointers are
relative to the first HBIN base at ``0x1000``.  Run this module to (re)write
``testing/reg_samples/multistring_sources/acceptance-multistring.hive``.
"""
import os
import struct

HBIN_BASE = 0x1000
REGF_SIZE = 0x1000
HBIN_SIZE = 0x6000
FILE_SIZE = REGF_SIZE + HBIN_SIZE

ROOT_NK_CELL = 0x1020
ROOT_NK_TOTAL = 0x50
VALUE_LIST_CELL = 0x1070
VALUE_LIST_TOTAL = 0x18
VK_SPLIT_CELL = 0x1088
VK_SPLIT_TOTAL = 0x28
VK_INLINE_CELL = 0x10B0
VK_INLINE_TOTAL = 0x28
VK_CELL_CELL = 0x10D8
VK_CELL_TOTAL = 0x28
DB_CELL = 0x1100
DB_TOTAL = 0x10
DB_INDIRECT_CELL = 0x1110
DB_INDIRECT_TOTAL = 0x10
SEGMENT_ONE_CELL = 0x1200
SEGMENT_ONE_TOTAL = 0x3FE0
SEGMENT_TWO_CELL = 0x51E0
SEGMENT_TWO_TOTAL = 0x48
CELL_VALUE_CELL = 0x5228
CELL_VALUE_TOTAL = 0x28

SEGMENT_LIMIT = 0x3FD8
FILLER_CHAR_COUNT = 8170
PADDING = b"PAD!" * 4

SURROGATE_TEXT = "\U0001F600"  # 😀 U+1F600 -> UTF-16LE 3D D8 00 DE
TAIL_TEXT = "TAIL"
CELL_ELEMENT_TEXT = "X"

VK_SPLIT_NAME = "SurrogateSplit"
VK_INLINE_NAME = "InlineEmpty"
VK_CELL_NAME = "CellPadded"

SURROGATE_ENCODING = SURROGATE_TEXT.encode("utf-16-le")
SURROGATE_FULL = SURROGATE_ENCODING + b"\x00\x00"
TAIL_ENCODING = TAIL_TEXT.encode("utf-16-le") + b"\x00\x00"
LIST_TERMINATOR = b"\x00\x00"

SPLIT_PREFIX_BYTES = ("A" * FILLER_CHAR_COUNT).encode("utf-16-le") + b"\x00\x00"
SPLIT_STREAM = (SPLIT_PREFIX_BYTES + SURROGATE_FULL + TAIL_ENCODING
                + LIST_TERMINATOR + PADDING)
SPLIT_DECLARED_LENGTH = len(SPLIT_STREAM)  # 0x3FF8
assert SPLIT_DECLARED_LENGTH == 0x3FF8, hex(SPLIT_DECLARED_LENGTH)
assert len(SPLIT_PREFIX_BYTES) == SEGMENT_LIMIT - 2
assert SPLIT_STREAM[SEGMENT_LIMIT - 2:SEGMENT_LIMIT] == SURROGATE_ENCODING[:2]
assert SPLIT_STREAM[SEGMENT_LIMIT:SEGMENT_LIMIT + 2] == SURROGATE_ENCODING[2:]

SEGMENT_ONE_PAYLOAD = SPLIT_STREAM[:SEGMENT_LIMIT]
SEGMENT_TWO_PAYLOAD = SPLIT_STREAM[SEGMENT_LIMIT:]
assert len(SEGMENT_ONE_PAYLOAD) == SEGMENT_LIMIT
assert len(SEGMENT_TWO_PAYLOAD) == 0x20

INLINE_STREAM = b"\x00\x00\x00\x00"  # empty element terminator + list terminator

CELL_STREAM = (CELL_ELEMENT_TEXT.encode("utf-16-le") + b"\x00\x00"
               + b"\x00\x00"  # valid empty element terminator
               + LIST_TERMINATOR
               + b"PAD!")
CELL_DECLARED_LENGTH = len(CELL_STREAM)  # 12


def _dword(buf, offset, value):
    struct.pack_into("<I", buf, offset, value & 0xFFFFFFFF)


def _word(buf, offset, value):
    struct.pack_into("<H", buf, offset, value & 0xFFFF)


def _cell_size(buf, cell_offset, total):
    """Write a negative allocated cell size whose magnitude is the total cell
    size including the four-byte size header (the on-disk convention)."""
    struct.pack_into("<i", buf, cell_offset, -total)


def _vk_record(buf, cell_offset, total, name, data_length, data_pointer,
               data_type=7, inline_data=None):
    """Fill a VK cell. ``data_pointer`` is the raw DWORD at VK+0x8 (either a
    hive-relative cell pointer or a placeholder for inline data)."""
    record = cell_offset + 4
    payload = name.encode("ascii")
    _cell_size(buf, cell_offset, total)
    buf[record:record + 2] = b"vk"
    _word(buf, record + 0x02, len(payload))
    _dword(buf, record + 0x04, data_length)
    _dword(buf, record + 0x08, data_pointer)
    _dword(buf, record + 0x0C, data_type)
    _word(buf, record + 0x10, 0x0001)  # ASCII name flag
    name_offset = record + 0x14
    buf[name_offset:name_offset + len(payload)] = payload
    if inline_data is not None:
        field = record + 0x08
        buf[field:field + len(inline_data)] = inline_data
    return record


def build_acceptance_hive():
    """Return the deterministic acceptance hive as bytes."""
    buf = bytearray(FILE_SIZE)

    # REGF block (only the fields python-registry traverses are required).
    _dword(buf, 0x00, 0x66676572)                 # "regf"
    _dword(buf, 0x24, ROOT_NK_CELL - HBIN_BASE)   # root NK cell, HBIN-relative
    _dword(buf, 0x28, HBIN_SIZE)                  # hbins size

    # First (and only) HBIN.
    _dword(buf, HBIN_BASE + 0x00, 0x6E696268)     # "hbin"
    _dword(buf, HBIN_BASE + 0x04, 0)              # this is the first HBIN
    _dword(buf, HBIN_BASE + 0x08, HBIN_SIZE)      # next-HBIN relative offset

    # Root NK record: three values.
    _cell_size(buf, ROOT_NK_CELL, ROOT_NK_TOTAL)
    nk = ROOT_NK_CELL + 4
    buf[nk:nk + 2] = b"nk"
    _word(buf, nk + 0x02, 0x0004)                 # root key flag
    _dword(buf, nk + 0x24, 3)                     # values number
    _dword(buf, nk + 0x28, VALUE_LIST_CELL - HBIN_BASE)

    # Values list: three VK cell pointers (HBIN-relative).
    _cell_size(buf, VALUE_LIST_CELL, VALUE_LIST_TOTAL)
    values_list = VALUE_LIST_CELL + 4
    _dword(buf, values_list + 0x00, VK_SPLIT_CELL - HBIN_BASE)
    _dword(buf, values_list + 0x04, VK_INLINE_CELL - HBIN_BASE)
    _dword(buf, values_list + 0x08, VK_CELL_CELL - HBIN_BASE)

    # Value 1: large segmented MultiSZ.
    _vk_record(buf, VK_SPLIT_CELL, VK_SPLIT_TOTAL, VK_SPLIT_NAME,
               SPLIT_DECLARED_LENGTH, DB_CELL - HBIN_BASE)

    # Value 2: inline empty MultiSZ (high-bit length marker + zero field).
    _vk_record(buf, VK_INLINE_CELL, VK_INLINE_TOTAL, VK_INLINE_NAME,
               0x80000000 | len(INLINE_STREAM), 0,
               inline_data=INLINE_STREAM)

    # Value 3: single-cell MultiSZ with an empty element and padding.
    _vk_record(buf, VK_CELL_CELL, VK_CELL_TOTAL, VK_CELL_NAME,
               CELL_DECLARED_LENGTH, CELL_VALUE_CELL - HBIN_BASE)

    # DBRecord ("db") points at the DBIndirect cell.
    _cell_size(buf, DB_CELL, DB_TOTAL)
    db_record = DB_CELL + 4
    buf[db_record:db_record + 2] = b"db"
    _dword(buf, db_record + 0x04, DB_INDIRECT_CELL - HBIN_BASE)

    # DBIndirect block: table of two segment data-cell pointers.
    _cell_size(buf, DB_INDIRECT_CELL, DB_INDIRECT_TOTAL)
    indirect = DB_INDIRECT_CELL + 4
    _dword(buf, indirect + 0x00, SEGMENT_ONE_CELL - HBIN_BASE)
    _dword(buf, indirect + 0x04, SEGMENT_TWO_CELL - HBIN_BASE)

    # Segment one: full 0x3FD8 payload (ends with the high surrogate bytes).
    _cell_size(buf, SEGMENT_ONE_CELL, SEGMENT_ONE_TOTAL)
    buf[SEGMENT_ONE_CELL + 4:SEGMENT_ONE_CELL + 4 + len(SEGMENT_ONE_PAYLOAD)] = \
        SEGMENT_ONE_PAYLOAD

    # Segment two: 0x20 bytes including low surrogate, terminator, TAIL,
    # list terminator and PAD! padding; rest of the cell is zero slack.
    _cell_size(buf, SEGMENT_TWO_CELL, SEGMENT_TWO_TOTAL)
    buf[SEGMENT_TWO_CELL + 4:SEGMENT_TWO_CELL + 4 + len(SEGMENT_TWO_PAYLOAD)] = \
        SEGMENT_TWO_PAYLOAD

    # Single data cell for CellPadded.
    _cell_size(buf, CELL_VALUE_CELL, CELL_VALUE_TOTAL)
    buf[CELL_VALUE_CELL + 4:CELL_VALUE_CELL + 4 + len(CELL_STREAM)] = CELL_STREAM

    return bytes(buf)


def committed_fixture_path():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(repo_root, 'testing', 'reg_samples',
                        'multistring_sources', 'acceptance-multistring.hive')


def main():
    path = committed_fixture_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as handle:
        handle.write(build_acceptance_hive())
    print("wrote %s (%d bytes)" % (path, os.path.getsize(path)))


if __name__ == '__main__':
    main()
