"""Deterministic local hive fixture for the work-order value view.

Builds a small but real REGF hive image (header block, HBIN and cells) that
contains exactly the scenario required by the investigation work order:

* ``PlainString`` -- one ordinary ``REG_SZ`` value stored as canonical
  UTF-16-LE, which the regular parser decodes successfully;
* ``SegmentedMulti`` -- one ``REG_MULTI_SZ`` value larger than the
  ``CM_KEY_VALUE_BIG`` threshold, backed by a ``db`` BigData cell and two
  segment cells. The concatenated bytes contain a lone UTF-16 surrogate, so
  strict decoding raises ``UnicodeDecodeError`` only after the multiple
  cells have been joined;
* supporting values (a ``REG_DWORD`` number, a ``REG_BINARY`` blob, a
  registered-but-unimplemented resource type and an unregistered type id)
  that exercise the raw-bytes and unknown-type classifications.

The builder is intentionally dependency-light (``struct`` plus the package
type constants) so the same fixture can be used by the example script and by
acceptance tests without any external data file.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from dissect.regf.c_regf import (
    REG_BINARY,
    REG_DWORD,
    REG_FULL_RESOURCE_DESCRIPTOR,
    REG_MULTI_SZ,
    REG_SZ,
)

HBASE_BLOCK_SIZE = 4096
HBIN_SIZE = 20480
HBIN_SIGNATURE = 0x6E696268  # b"hbin" as a little-endian ULONG
HBASE_SIGNATURE = 0x66676572  # b"regf" as a little-endian ULONG

#: Public branch codename approved for the demo investigation branch.
BRANCH_CODENAME = "BRANCH-CASE-57175"
HIVE_FILENAME = "WO-57175-DEMO"
KEY_PATH = "WorkOrder"

PLAIN_VALUE_NAME = "PlainString"
PLAIN_EXPECTED = "WO-PLAIN-STRING-0001"

COUNTER_VALUE_NAME = "Counter"
COUNTER_EXPECTED = 0x12345678

RAW_VALUE_NAME = "RawBlob"
RAW_EXPECTED = bytes(range(8)) + b"\x00" * 8

UNKNOWN_VALUE_NAME = "UnknownType"
UNKNOWN_TYPE_ID = 0x7F
UNKNOWN_EXPECTED = bytes.fromhex("deadbeefcafe1234")

RESOURCE_VALUE_NAME = "Resource"
RESOURCE_DATA = b"RESOURCE-DESC-BYTES" * 2

SEGMENTED_VALUE_NAME = "SegmentedMulti"
SEGMENT_COUNT = 2
SEGMENT_SIZE = 8192
BIG_VALUE_TOTAL = SEGMENT_COUNT * SEGMENT_SIZE  # 16384 > 0x3FD8 big-value threshold

# A lone high surrogate U+D800 followed by a normal code unit (U+0042 'B')
# and the double-NUL string terminator. The surrogate is the final malformed
# code unit of the accumulated multi-string; strict UTF-16-LE decoding of the
# joined segment bytes raises a stable UnicodeDecodeError.
_BAD_SURROGATE_PAIR = b"\x00\xd8"
_AFTER_SURROGATE = b"B\x00"
_MULTI_TERMINATOR = b"\x00\x00"


@dataclass
class ControlledHive:
    """Coordinates and expected contents of the generated controlled hive."""

    path: Path | None
    data: bytes
    branch_codename: str
    hive_filename: str
    key_path: str
    offsets: dict[str, int] = field(default_factory=dict)
    segment_offsets: list[int] = field(default_factory=list)
    segmented_blob: bytes = b""

    def offset(self, name: str) -> int:
        """Return the hbin-relative HCELL_INDEX of the named cell."""
        return self.offsets[name]

    def file_offset(self, name: str) -> int:
        """Return the absolute stream offset of the named cell's size field."""
        return HBASE_BLOCK_SIZE + self.offsets[name]


class _HiveImage:
    """Tiny sequential REGF cell allocator over a fixed-size image."""

    def __init__(self) -> None:
        self.image = bytearray(HBASE_BLOCK_SIZE + HBIN_SIZE)
        self.cursor = 0x20  # first cell follows the 32-byte HBIN header

    def emit(self, payload: bytes) -> int:
        """Append an allocated cell (negative signed size) and return its offset."""
        offset = self.cursor
        struct.pack_into("<i", self.image, HBASE_BLOCK_SIZE + offset, -(4 + len(payload)))
        start = HBASE_BLOCK_SIZE + offset + 4
        self.image[start : start + len(payload)] = payload
        self.cursor += 4 + len(payload)
        return offset

    def patch_u32(self, cell_offset: int, payload_field_offset: int, value: int) -> None:
        """Patch a ULONG at ``payload_field_offset`` inside a cell payload."""
        struct.pack_into("<I", self.image, HBASE_BLOCK_SIZE + cell_offset + 4 + payload_field_offset, value)

    def patch_u16(self, cell_offset: int, payload_field_offset: int, value: int) -> None:
        """Patch a USHORT at ``payload_field_offset`` inside a cell payload."""
        struct.pack_into("<H", self.image, HBASE_BLOCK_SIZE + cell_offset + 4 + payload_field_offset, value)


def _key_node(
    name: bytes,
    flags: int,
    parent: int,
    stable_subkeys: int,
    subkey_list: int,
    value_count: int,
    value_list: int,
    hive_entry: bool = False,
) -> bytes:
    """Serialize a minimal CM_KEY_NODE with a compressed (ASCII) name."""
    payload = bytearray(76 + len(name))
    payload[0:2] = b"nk"
    node_flags = flags | (0x0004 if hive_entry else 0x0000)  # KEY.HIVE_ENTRY for the root
    struct.pack_into("<H", payload, 2, node_flags)
    struct.pack_into("<I", payload, 16, parent)
    struct.pack_into("<I", payload, 20, stable_subkeys)  # SubKeyCounts[STABLE]
    struct.pack_into("<I", payload, 24, 0)  # SubKeyCounts[VOLATILE]
    struct.pack_into("<I", payload, 28, subkey_list)  # SubKeyLists[STABLE]
    struct.pack_into("<I", payload, 32, 0)  # SubKeyLists[VOLATILE]
    struct.pack_into("<I", payload, 36, value_count)  # ValueList.Count
    struct.pack_into("<I", payload, 40, value_list)  # ValueList.List
    struct.pack_into("<I", payload, 44, 0xFFFFFFFF)  # Security (unused)
    struct.pack_into("<I", payload, 48, 0xFFFFFFFF)  # Class (unused)
    struct.pack_into("<H", payload, 72, len(name))  # NameLength
    struct.pack_into("<H", payload, 74, 0)  # ClassLength
    payload[76 : 76 + len(name)] = name
    return bytes(payload)


def _value_cell(name: bytes, value_type: int, data_length: int, data_ref: int) -> bytes:
    """Serialize a minimal CM_KEY_VALUE with a compressed (ASCII) name."""
    payload = bytearray(20 + len(name))
    payload[0:2] = b"vk"
    struct.pack_into("<H", payload, 2, len(name))  # NameLength
    struct.pack_into("<I", payload, 4, data_length)  # DataLength
    struct.pack_into("<I", payload, 8, data_ref)  # Data (cell index or inline)
    struct.pack_into("<I", payload, 12, value_type)  # Type
    struct.pack_into("<H", payload, 16, 0x0001)  # VALUE.COMP_NAME
    struct.pack_into("<H", payload, 18, 0)  # Spare
    payload[20 : 20 + len(name)] = name
    return bytes(payload)


def build_segmented_blob() -> bytes:
    """Build the joined multi-cell REG_MULTI_SZ payload with one bad surrogate."""
    prefix = "JOIN-OK".encode("utf-16-le") + _MULTI_TERMINATOR
    segment_one = bytearray(SEGMENT_SIZE)
    segment_one[0 : len(prefix)] = prefix
    filler = b"Q\x00"
    position = len(prefix)
    while position + len(filler) <= SEGMENT_SIZE:
        segment_one[position : position + 2] = filler
        position += 2
    if position != SEGMENT_SIZE:
        raise RuntimeError("segment one filler did not fill exactly")

    segment_two = bytearray(SEGMENT_SIZE)
    head = _BAD_SURROGATE_PAIR + _AFTER_SURROGATE + _MULTI_TERMINATOR
    segment_two[0 : len(head)] = head

    blob = bytes(segment_one) + bytes(segment_two)
    if len(blob) != BIG_VALUE_TOTAL:
        raise RuntimeError("segmented blob has unexpected length")
    return blob


def build_controlled_hive(path: str | Path | None = None) -> ControlledHive:
    """Build the controlled hive and optionally write it to ``path``.

    The returned :class:`ControlledHive` records every cell offset so callers
    can cross-check provenance locations against the raw file bytes.
    """
    image = _HiveImage()

    # HBIN header (32 bytes) at the start of the hbin area.
    struct.pack_into("<I", image.image, HBASE_BLOCK_SIZE + 0, HBIN_SIGNATURE)
    struct.pack_into("<I", image.image, HBASE_BLOCK_SIZE + 4, 0)  # FileOffset
    struct.pack_into("<I", image.image, HBASE_BLOCK_SIZE + 8, HBIN_SIZE)  # Size

    segmented_blob = build_segmented_blob()
    segment_one = segmented_blob[:SEGMENT_SIZE]
    segment_two = segmented_blob[SEGMENT_SIZE:]

    offsets: dict[str, int] = {}

    # Root key node at the first cell (RootCell == 0x20). Its index and value
    # list references are patched once the referenced cells are allocated.
    offsets["root"] = image.emit(
        _key_node(
            b"ROOT",
            flags=0x0020,
            parent=0,
            stable_subkeys=1,
            subkey_list=0,
            value_count=0,
            value_list=0,
            hive_entry=True,
        )
    )

    # IndexLeaf ("li") with one entry pointing at the WorkOrder key.
    offsets["index_leaf"] = image.emit(struct.pack("<2sHI", b"li", 1, 0))

    # The investigation branch key that owns all demo values.
    offsets["workorder_key"] = image.emit(
        _key_node(
            KEY_PATH.encode("ascii"),
            flags=0x0020,
            parent=offsets["root"],
            stable_subkeys=0,
            subkey_list=0,
            value_count=6,
            value_list=0,
        )
    )

    # Value list: raw array of six CM_KEY_VALUE cell offsets (no header).
    offsets["value_list"] = image.emit(struct.pack("<6I", 0, 0, 0, 0, 0, 0))

    # 1) Ordinary REG_SZ string in its own data cell.
    plain_data = PLAIN_EXPECTED.encode("utf-16-le") + _MULTI_TERMINATOR
    offsets["plain_data"] = image.emit(plain_data)
    offsets["plain_value"] = image.emit(
        _value_cell(PLAIN_VALUE_NAME.encode("ascii"), REG_SZ, len(plain_data), offsets["plain_data"])
    )

    # 2) REG_DWORD stored inline via CM_KEY_VALUE_SPECIAL_SIZE (0x80000000).
    offsets["counter_value"] = image.emit(
        _value_cell(
            COUNTER_VALUE_NAME.encode("ascii"),
            REG_DWORD,
            4 | 0x80000000,
            COUNTER_EXPECTED,
        )
    )

    # 3) Registered REG_BINARY value returned as original bytes.
    offsets["raw_data"] = image.emit(RAW_EXPECTED)
    offsets["raw_value"] = image.emit(
        _value_cell(RAW_VALUE_NAME.encode("ascii"), REG_BINARY, len(RAW_EXPECTED), offsets["raw_data"])
    )

    # 4) Unregistered type id (not present in the package type catalog).
    offsets["unknown_data"] = image.emit(UNKNOWN_EXPECTED)
    offsets["unknown_value"] = image.emit(
        _value_cell(
            UNKNOWN_VALUE_NAME.encode("ascii"),
            UNKNOWN_TYPE_ID,
            len(UNKNOWN_EXPECTED),
            offsets["unknown_data"],
        )
    )

    # 5) Registered but unimplemented resource descriptor (raw fallback).
    offsets["resource_data"] = image.emit(RESOURCE_DATA)
    offsets["resource_value"] = image.emit(
        _value_cell(
            RESOURCE_VALUE_NAME.encode("ascii"),
            REG_FULL_RESOURCE_DESCRIPTOR,
            len(RESOURCE_DATA),
            offsets["resource_data"],
        )
    )

    # 6) Segmented REG_MULTI_SZ: vk -> db -> segment list -> two segments.
    offsets["segment_one"] = image.emit(segment_one)
    offsets["segment_two"] = image.emit(segment_two)
    offsets["segment_list"] = image.emit(struct.pack("<2i", offsets["segment_one"], offsets["segment_two"]))
    offsets["big_data"] = image.emit(struct.pack("<2sHI", b"db", SEGMENT_COUNT, offsets["segment_list"]))
    offsets["segmented_value"] = image.emit(
        _value_cell(
            SEGMENTED_VALUE_NAME.encode("ascii"),
            REG_MULTI_SZ,
            len(segmented_blob),
            offsets["big_data"],
        )
    )

    # Patch all cross-cell references.
    image.patch_u32(offsets["root"], 28, offsets["index_leaf"])  # Root SubKeyLists[STABLE]
    image.patch_u32(offsets["index_leaf"], 4, offsets["workorder_key"])  # IndexLeaf.List[0]
    image.patch_u32(offsets["workorder_key"], 40, offsets["value_list"])  # ValueList.List

    value_entries = [
        offsets["plain_value"],
        offsets["counter_value"],
        offsets["raw_value"],
        offsets["unknown_value"],
        offsets["resource_value"],
        offsets["segmented_value"],
    ]
    for index, value_offset in enumerate(value_entries):
        image.patch_u32(offsets["value_list"], index * 4, value_offset)

    # HBASE_BLOCK at the start of the file. Checksum is left zero; parsing
    # does not depend on it and the parser only emits a dirty-hive warning.
    header = bytearray(HBASE_BLOCK_SIZE)
    struct.pack_into("<I", header, 0, HBASE_SIGNATURE)
    struct.pack_into("<I", header, 4, 1)  # Sequence1
    struct.pack_into("<I", header, 8, 1)  # Sequence2
    struct.pack_into("<I", header, 20, 1)  # Major
    struct.pack_into("<I", header, 24, 5)  # Minor = 5 so big-value rules apply
    struct.pack_into("<I", header, 28, 0)  # Type
    struct.pack_into("<I", header, 32, 1)  # Format
    struct.pack_into("<I", header, 36, offsets["root"])  # RootCell
    struct.pack_into("<I", header, 40, HBIN_SIZE)  # Length
    struct.pack_into("<I", header, 44, 1)  # Cluster
    filename_utf16 = (HIVE_FILENAME + "\x00").encode("utf-16-le")
    header[48 : 48 + len(filename_utf16)] = filename_utf16
    image.image[0:HBASE_BLOCK_SIZE] = header

    hive_bytes = bytes(image.image)

    target_path = Path(path) if path is not None else None
    if target_path is not None:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(hive_bytes)

    return ControlledHive(
        path=target_path,
        data=hive_bytes,
        branch_codename=BRANCH_CODENAME,
        hive_filename=HIVE_FILENAME,
        key_path=KEY_PATH,
        offsets=offsets,
        segment_offsets=[offsets["segment_one"], offsets["segment_two"]],
        segmented_blob=segmented_blob,
    )
