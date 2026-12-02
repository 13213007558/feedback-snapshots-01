#!/usr/bin/env python

from io import BytesIO

import pytest

from msgpack import Packer, Unpacker, packb, unpackb
from msgpack.exceptions import OutOfData


class LineItem:
    def __init__(self, sku, digest):
        self.sku = sku
        self.digest = digest


def encode_manifest_value(obj):
    if isinstance(obj, LineItem):
        return {"sku": obj.sku, "digest": obj.digest}
    raise TypeError(f"cannot serialize {obj!r}")


def manifest():
    # "note" and b"note" have the same visible name, but only the current
    # (str/bin) wire format can keep them apart.
    return {
        "kind": "manifest",
        "note": "révision",
        b"note": b"r\xc3\xa9vision",
        "summary": "x" * 40,  # long enough to need str8 under use_bin_type=True
        "details": {
            "label": "café",
            "attachment": b"\x00\xff",
        },
        "item": LineItem("A-1", b"\x01\x02"),
    }


def legacy_projection(record):
    # A receiver that only understands raw/string headers gets text fields
    # that it can read byte-for-byte. Binary fields stay on the new pipeline.
    return {
        "kind": record["kind"],
        "note": record["note"],
        "summary": record["summary"],
        "details": {"label": record["details"]["label"]},
        "item": {"sku": record["item"].sku},
    }


def expected_current_record():
    return {
        "kind": "manifest",
        "note": "révision",
        b"note": b"r\xc3\xa9vision",
        "summary": "x" * 40,
        "details": {
            "label": "café",
            "attachment": b"\x00\xff",
        },
        "item": {"sku": "A-1", "digest": b"\x01\x02"},
    }


def _wire_node(buf, pos):
    """Parse enough of one object to report its MessagePack header types."""
    start = pos
    header = buf[pos]
    pos += 1

    if header <= 0x7F:
        return ("uint", header), pos
    if header >= 0xE0:
        return ("int", header - 0x100), pos
    if 0xA0 <= header <= 0xBF:
        n = header & 0x1F
        return ("fixstr", bytes(buf[pos : pos + n])), pos + n
    if 0x90 <= header <= 0x9F:
        n = header & 0x0F
        items = []
        for _ in range(n):
            item, pos = _wire_node(buf, pos)
            items.append(item)
        return ("array", items), pos
    if 0x80 <= header <= 0x8F:
        n = header & 0x0F
        pairs = []
        for _ in range(n):
            key, pos = _wire_node(buf, pos)
            value, pos = _wire_node(buf, pos)
            pairs.append((key, value))
        return ("map", pairs), pos
    if header == 0xC0:
        return ("nil", None), pos
    if header in (0xC2, 0xC3):
        return ("bool", header == 0xC3), pos
    if header in (0xC4, 0xC5, 0xC6):
        width = {0xC4: 1, 0xC5: 2, 0xC6: 4}[header]
        n = int.from_bytes(buf[pos : pos + width], "big")
        pos += width
        return (f"bin{width * 8}", bytes(buf[pos : pos + n])), pos + n
    if header in (0xD9, 0xDA, 0xDB):
        width = {0xD9: 1, 0xDA: 2, 0xDB: 4}[header]
        n = int.from_bytes(buf[pos : pos + width], "big")
        pos += width
        return (f"str{width * 8}", bytes(buf[pos : pos + n])), pos + n
    if header in (0xDC, 0xDD):
        width = 2 if header == 0xDC else 4
        n = int.from_bytes(buf[pos : pos + width], "big")
        pos += width
        items = []
        for _ in range(n):
            item, pos = _wire_node(buf, pos)
            items.append(item)
        return ("array", items), pos
    if header in (0xDE, 0xDF):
        width = 2 if header == 0xDE else 4
        n = int.from_bytes(buf[pos : pos + width], "big")
        pos += width
        pairs = []
        for _ in range(n):
            key, pos = _wire_node(buf, pos)
            value, pos = _wire_node(buf, pos)
            pairs.append((key, value))
        return ("map", pairs), pos

    raise AssertionError(f"unexpected MessagePack header {header:#x} at byte {start}")


def _wire_shape(payload):
    node, end = _wire_node(payload, 0)
    assert end == len(payload)
    return node


def _wire_tags(node):
    kind, value = node
    if kind == "map":
        for key, item in value:
            yield from _wire_tags(key)
            yield from _wire_tags(item)
    elif kind == "array":
        for item in value:
            yield from _wire_tags(item)
    else:
        yield kind


def _decode_stream(payload, **options):
    unpacker = Unpacker(BytesIO(payload), **options)
    objects = []
    boundaries = []
    while True:
        try:
            objects.append(unpacker.unpack())
        except OutOfData:
            break
        boundaries.append(unpacker.tell())
    return objects, boundaries


def _two_record_stream(packer, record):
    first = packer.pack(record)
    second = packer.pack_map_pairs(list(record.items()))
    return first, second, first + second


def _as_wire_bytes(value):
    if isinstance(value, dict):
        return {_as_wire_bytes(k): _as_wire_bytes(v) for k, v in value.items()}
    if isinstance(value, str):
        return value.encode()
    return value


@pytest.mark.parametrize("use_bin_type", [False, True])
def test_pack_and_pack_map_pairs_use_the_same_wire_format(use_bin_type):
    record = manifest()
    packer = Packer(use_bin_type=use_bin_type, default=encode_manifest_value)

    via_pack = packer.pack(record)
    via_pairs = packer.pack_map_pairs(list(record.items()))

    assert via_pack == via_pairs
    shape = _wire_shape(via_pack)
    note_key_kinds = [kind for (kind, value), _ in shape[1] if value == b"note"]
    if use_bin_type:
        # The text key is str, the binary key is bin; both are visible as "note".
        assert note_key_kinds == ["fixstr", "bin8"]
    else:
        # The old raw format writes both keys identically, so old readers
        # cannot tell them apart.
        assert note_key_kinds == ["fixstr", "fixstr"]


def test_legacy_reader_reads_safe_fields_and_record_boundaries():
    projection = legacy_projection(manifest())
    packer = Packer(use_bin_type=False, default=encode_manifest_value)

    first, second, payload = _two_record_stream(packer, projection)

    tags = set(_wire_tags(_wire_shape(first)))
    assert {"fixstr", "str16"} <= tags
    assert "str8" not in tags
    assert not any(tag.startswith("bin") for tag in tags)

    # The old reader keeps every raw value as bytes, as an old raw-only
    # implementation would. It can read these fields without loss.
    legacy_objects, legacy_boundaries = _decode_stream(payload, raw=True, strict_map_key=False)
    expected_bytes = _as_wire_bytes(projection)
    assert legacy_objects == [expected_bytes, expected_bytes]
    assert legacy_boundaries == [len(first), len(first) + len(second)]

    # A text-only legacy stream also works when raw is decoded as UTF-8.
    text_objects, text_boundaries = _decode_stream(payload, raw=False, strict_map_key=False)
    assert text_objects == [projection, projection]
    assert text_boundaries == legacy_boundaries


def test_current_reader_keeps_new_only_fields_and_record_boundaries():
    record = manifest()
    packer = Packer(use_bin_type=True, default=encode_manifest_value)

    first, second, payload = _two_record_stream(packer, record)

    shape = _wire_shape(first)
    tags = set(_wire_tags(shape))
    assert "str8" in tags
    assert "bin8" in tags
    assert [kind for (kind, value), _ in shape[1] if value == b"note"] == [
        "fixstr",
        "bin8",
    ]

    objects, boundaries = _decode_stream(payload, raw=False, strict_map_key=True)
    assert objects == [expected_current_record(), expected_current_record()]
    assert boundaries == [len(first), len(first) + len(second)]

    current = objects[0]
    assert isinstance(current["note"], str)
    assert isinstance(current[b"note"], bytes)
    assert current["note"].encode() == current[b"note"]
    assert isinstance(current["details"]["label"], str)
    assert isinstance(current["details"]["attachment"], bytes)
    assert current["item"]["sku"] == "A-1"
    assert isinstance(current["item"]["digest"], bytes)


def test_legacy_projection_excludes_new_only_fields():
    record = manifest()
    projection = legacy_projection(record)

    assert b"note" not in projection
    assert "attachment" not in projection["details"]
    assert "digest" not in projection["item"]


def test_binary_fields_cannot_be_coerced_to_text_or_merged_by_old_readers():
    record = manifest()
    legacy_payload = Packer(use_bin_type=False, default=encode_manifest_value).pack(record)

    # Both keys have the same raw bytes in the old format. An old bytes reader
    # therefore sees one key and cannot recover the field that was binary.
    duplicate_keys = [
        kind for (kind, value), _ in _wire_shape(legacy_payload)[1] if value == b"note"
    ]
    assert duplicate_keys == ["fixstr", "fixstr"]

    old_view = unpackb(legacy_payload, raw=True, strict_map_key=False)
    assert [key for key in old_view if key == b"note"] == [b"note"]
    assert old_view[b"note"] == b"r\xc3\xa9vision"
    assert b"attachment" in old_view[b"details"]

    # The current wire distinguishes str from bin, so the new reader keeps the
    # same visible name as two different keys and preserves binary values.
    current_payload = packb(record, default=encode_manifest_value)
    current = unpackb(current_payload, raw=False)
    assert current["note"] == current[b"note"].decode()
    assert isinstance(current["note"], str)
    assert isinstance(current[b"note"], bytes)

    # An old-style reader using raw=True also loses the distinction when it
    # reads the current wire: both keys become the same bytes key.
    old_on_current = unpackb(current_payload, raw=True, strict_map_key=False)
    assert [key for key in old_on_current if key == b"note"] == [b"note"]

    # Decoding every raw value as UTF-8 is not a migration strategy: the
    # binary attachment is not text.
    with pytest.raises(UnicodeDecodeError):
        unpackb(legacy_payload, raw=False, strict_map_key=False)
