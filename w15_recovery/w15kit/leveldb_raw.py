"""Streaming, dependency-free readers for the physical LevelDB file formats.

This module is the "independent readback" channel for the W15 recovery drill.
It never opens a database through Plyvel/LevelDB, so reading an evidence
directory cannot create LOCK/LOG state or mutate any file.

Supported physical artifacts:
  * *.log / MANIFEST-* : LevelDB log framing (32 KiB blocks, CRC headers,
    fragmented records) and WriteBatch payloads (sequence + count + put/del).
  * *.ldb / *.sst      : SSTable footer/index/data blocks with prefix
    compression and raw or Snappy-compressed blocks.

All readers are block-oriented: files are traversed in fixed-size chunks and
only one block/record is resident at a time. Nothing here loads a whole
database or a whole SST into memory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator, Optional

LOG_BLOCK_SIZE = 32 * 1024
LOG_HEADER_SIZE = 7
LOG_TYPE_FULL = 1
LOG_TYPE_FIRST = 2
LOG_TYPE_MIDDLE = 3
LOG_TYPE_LAST = 4

SST_FOOTER_SIZE = 48
SST_MAGIC = 0xDB4775248B80FB57
SST_TRAILER_SIZE = 5
COMPRESSION_NONE = 0
COMPRESSION_SNAPPY = 1

INTERNAL_TYPE_DELETION = 0
INTERNAL_TYPE_VALUE = 1


class LevelDBFormatError(ValueError):
    """Raised when a physical artifact violates the LevelDB encoding."""


def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """Decode an unsigned LEB128 varint; returns (value, new_pos)."""
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise LevelDBFormatError("truncated varint")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise LevelDBFormatError("varint too long")


def iter_varints_from_file(fh: BinaryIO, count_hint: int = ...):  # pragma: no cover
    raise NotImplementedError


def snappy_decompress(data: bytes) -> bytes:
    """Minimal raw Snappy block decoder (no framing), enough for LevelDB blocks."""
    pos = 0
    uncompressed_len, pos = read_varint(data, pos)
    out = bytearray()

    def copy_overlap(dst: bytearray, offset: int, length: int) -> None:
        if offset == 0 or offset > len(dst):
            raise LevelDBFormatError(f"snappy copy offset {offset} invalid for output length {len(dst)}")
        start = len(dst) - offset
        for _ in range(length):
            dst.append(dst[start])
            start += 1

    while pos < len(data):
        tag = data[pos]
        pos += 1
        tag_type = tag & 0x03
        if tag_type == 0:  # literal
            length_code = tag >> 2
            if length_code < 60:
                length = length_code + 1
            else:
                nbytes = length_code - 59  # 1..4
                if pos + nbytes > len(data):
                    raise LevelDBFormatError("truncated snappy literal length")
                length = 1 + int.from_bytes(data[pos:pos + nbytes], "little")
                pos += nbytes
            if pos + length > len(data):
                raise LevelDBFormatError("truncated snappy literal")
            out.extend(data[pos:pos + length])
            pos += length
        elif tag_type == 1:  # copy with 3-bit length and 11-bit offset
            length = 4 + ((tag >> 2) & 0x07)
            if pos >= len(data):
                raise LevelDBFormatError("truncated snappy copy offset")
            offset = ((tag & 0xE0) << 3) | data[pos]
            pos += 1
            copy_overlap(out, offset, length)
        elif tag_type == 2:  # copy with 2-byte offset
            length = 1 + (tag >> 2)
            if pos + 2 > len(data):
                raise LevelDBFormatError("truncated snappy copy offset")
            offset = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            copy_overlap(out, offset, length)
        else:  # tag_type == 3: copy with 4-byte offset
            length = 1 + (tag >> 2)
            if pos + 4 > len(data):
                raise LevelDBFormatError("truncated snappy copy offset")
            offset = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            copy_overlap(out, offset, length)

    if uncompressed_len and len(out) != uncompressed_len:
        raise LevelDBFormatError(
            f"snappy length mismatch: declared {uncompressed_len}, got {len(out)}"
        )
    return bytes(out)


@dataclass
class PhysicalEntry:
    source_file: str
    source_role: str
    offset: int
    user_key: bytes
    internal_seq: Optional[int]
    entry_type: Optional[int]  # 0=deletion, 1=value (internal key type)
    value: bytes
    batch_seq: Optional[int] = None
    note: str = ""

    def ack_token(self) -> Optional[int]:
        """Extract the business confirmation number embedded as ``ack<N>``."""
        for blob in (self.user_key, self.value):
            idx = blob.find(b"ack")
            if idx >= 0:
                digits = b""
                j = idx + 3
                while j < len(blob) and 0x30 <= blob[j] <= 0x39:
                    digits += bytes([blob[j]])
                    j += 1
                if digits:
                    return int(digits)
        return None


@dataclass
class ScanEvent:
    kind: str  # entry | log_record | corruption | manifest_edit | file
    source_file: str
    offset: int = 0
    detail: dict = field(default_factory=dict)


def _read_log_records(path: str) -> Iterator[tuple[int, bytes, int]]:
    """Yield ``(record_offset, payload, header_type)`` reassembled from log frames.

    The offset is the start of the first frame header for the record. Corrupt
    frames raise ``LevelDBFormatError`` at the offending position; callers that
    want a forensic boundary can catch and record it.
    """
    pending = bytearray()
    pending_start = 0
    with open(path, "rb") as fh:
        block_index = 0
        while True:
            block = fh.read(LOG_BLOCK_SIZE)
            if not block:
                break
            block_base = block_index * LOG_BLOCK_SIZE
            block_index += 1
            pos = 0
            while pos + LOG_HEADER_SIZE <= len(block):
                crc_masked, length, rec_type = struct.unpack_from("<IHB", block, pos)
                header_start = block_base + pos
                pos += LOG_HEADER_SIZE
                if rec_type == 0 and length == 0:
                    # Zero-filled padding at the end of a 32 KiB block.
                    break
                if length > LOG_BLOCK_SIZE - LOG_HEADER_SIZE:
                    raise LevelDBFormatError(
                        f"{path}: bad log record length {length} at offset {header_start}"
                    )
                if pos + length > len(block):
                    # A well-formed physical frame always fits inside its
                    # 32 KiB block.  A header claiming more bytes than remain
                    # is a torn/garbage frame boundary (crash damage).
                    raise LevelDBFormatError(
                        f"{path}: log frame length {length} overruns block at offset {header_start}"
                    )
                payload = block[pos:pos + length]
                pos += length
                if rec_type == LOG_TYPE_FULL:
                    yield header_start, bytes(payload), rec_type
                elif rec_type == LOG_TYPE_FIRST:
                    pending = bytearray(payload)
                    pending_start = header_start
                elif rec_type == LOG_TYPE_MIDDLE:
                    if not pending:
                        raise LevelDBFormatError(
                            f"{path}: middle record without first at {header_start}"
                        )
                    pending.extend(payload)
                elif rec_type == LOG_TYPE_LAST:
                    if not pending:
                        raise LevelDBFormatError(
                            f"{path}: last record without first at {header_start}"
                        )
                    pending.extend(payload)
                    yield pending_start, bytes(pending), rec_type
                    pending = bytearray()
                    pending_start = 0
                else:
                    raise LevelDBFormatError(
                        f"{path}: unknown log record type {rec_type} at {header_start}"
                    )
            # Remaining bytes in a block are zero padding (or a torn tail).
    if pending:
        raise LevelDBFormatError(f"{path}: fragmented log record never completed")


def parse_write_batch(payload: bytes, source_file: str, offset: int) -> Iterator[PhysicalEntry]:
    """Decode one LevelDB WriteBatch payload into physical entries."""
    if len(payload) < 12:
        raise LevelDBFormatError(f"{source_file}@{offset}: batch shorter than 12 bytes")
    batch_seq, count = struct.unpack_from("<QI", payload, 0)
    pos = 12
    for index in range(count):
        if pos >= len(payload):
            raise LevelDBFormatError(f"{source_file}@{offset}: batch truncated at record {index}")
        tag = payload[pos]
        pos += 1
        key_len, pos = read_varint(payload, pos)
        key = payload[pos:pos + key_len]
        pos += key_len
        seq = batch_seq + index
        if tag == INTERNAL_TYPE_VALUE:
            val_len, pos = read_varint(payload, pos)
            value = payload[pos:pos + val_len]
            pos += val_len
            yield PhysicalEntry(source_file, "wal", offset, key, seq,
                                INTERNAL_TYPE_VALUE, value, batch_seq=batch_seq)
        elif tag == INTERNAL_TYPE_DELETION:
            yield PhysicalEntry(source_file, "wal", offset, key, seq,
                                INTERNAL_TYPE_DELETION, b"", batch_seq=batch_seq)
        elif tag == 2:  # kTypeMerge
            val_len, pos = read_varint(payload, pos)
            value = payload[pos:pos + val_len]
            pos += val_len
            yield PhysicalEntry(source_file, "wal", offset, key, seq, 2, value,
                                batch_seq=batch_seq, note="merge")
        else:
            raise LevelDBFormatError(
                f"{source_file}@{offset}: unsupported write tag {tag} at batch record {index}"
            )


def iter_wal(path: str) -> Iterator[dict]:
    """Stream a *.log file; yield ``{"type": "entry"|"event", ...}`` dicts."""
    try:
        for offset, payload, rec_type in _read_log_records(path):
            try:
                for entry in parse_write_batch(payload, path, offset):
                    yield {"type": "entry", "entry": entry}
                yield {"type": "event", "event": {"kind": "log_record", "offset": offset,
                                                  "payload_len": len(payload), "rec_type": rec_type}}
            except LevelDBFormatError as exc:
                yield {"type": "event", "event": {"kind": "corruption", "offset": offset,
                                                  "error": str(exc)}}
    except LevelDBFormatError as exc:
        yield {"type": "event", "event": {"kind": "corruption", "offset": -1, "error": str(exc)}}


def scan_wal(path: str) -> tuple[list[PhysicalEntry], list[dict]]:
    """Collecting wrapper around :func:`iter_wal` (small fixtures/tests)."""
    entries: list[PhysicalEntry] = []
    events: list[dict] = []
    for item in iter_wal(path):
        if item["type"] == "entry":
            entries.append(item["entry"])
        else:
            events.append(item["event"])
    return entries, events


def _parse_block_entries(block: bytes) -> list[tuple[bytes, bytes]]:
    if len(block) < 4:
        raise LevelDBFormatError("block too small for restart array")
    num_restarts = struct.unpack_from("<I", block, len(block) - 4)[0]
    restarts_start = len(block) - 4 * (1 + num_restarts)
    if restarts_start < 0:
        raise LevelDBFormatError("bad restart count")
    entries: list[tuple[bytes, bytes]] = []
    pos = 0
    prev_key = b""
    while pos < restarts_start:
        shared, pos = read_varint(block, pos)
        non_shared, pos = read_varint(block, pos)
        value_len, pos = read_varint(block, pos)
        if pos + non_shared + value_len > restarts_start:
            raise LevelDBFormatError("block entry overruns entry region")
        key_delta = block[pos:pos + non_shared]
        pos += non_shared
        value = block[pos:pos + value_len]
        pos += value_len
        key = prev_key[:shared] + key_delta
        prev_key = key
        entries.append((key, value))
    return entries


def _read_block(fh: BinaryIO, handle_offset: int, handle_size: int,
                source_file: str, block_label: str) -> bytes:
    fh.seek(handle_offset)
    content = fh.read(handle_size)
    trailer = fh.read(SST_TRAILER_SIZE)
    if len(content) != handle_size or len(trailer) < 1:
        raise LevelDBFormatError(f"{source_file}: truncated {block_label} block")
    compression = trailer[0]
    if compression == COMPRESSION_NONE:
        return content
    if compression == COMPRESSION_SNAPPY:
        try:
            return snappy_decompress(content)
        except LevelDBFormatError as exc:
            raise LevelDBFormatError(f"{source_file}: snappy {block_label}: {exc}") from exc
    raise LevelDBFormatError(f"{source_file}: unsupported block compression {compression}")


def iter_sst(path: str) -> Iterator[dict]:
    """Stream an SSTable block by block; yield entry/event dicts."""
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        file_size = fh.tell()
        if file_size < SST_FOOTER_SIZE:
            raise LevelDBFormatError(f"{path}: file smaller than SST footer")
        fh.seek(file_size - SST_FOOTER_SIZE)
        footer = fh.read(SST_FOOTER_SIZE)
        magic = struct.unpack_from("<Q", footer, SST_FOOTER_SIZE - 8)[0]
        if magic != SST_MAGIC:
            raise LevelDBFormatError(f"{path}: bad SST magic {magic:#x}")
        pos = 0
        meta_off, pos = read_varint(footer, pos)
        meta_size, pos = read_varint(footer, pos)
        index_off, pos = read_varint(footer, pos)
        index_size, pos = read_varint(footer, pos)
        yield {"type": "event", "event": {"kind": "sst_footer",
               "meta_handle": [meta_off, meta_size], "index_handle": [index_off, index_size],
               "file_size": file_size}}

        index_block = _read_block(fh, index_off, index_size, path, "index")
        index_entries = _parse_block_entries(index_block)
        data_handles: list[tuple[int, int]] = []
        for sep_key, handle_value in index_entries:
            hp = 0
            off, hp = read_varint(handle_value, hp)
            size, hp = read_varint(handle_value, hp)
            data_handles.append((off, size))
        yield {"type": "event", "event": {"kind": "sst_index", "data_blocks": len(data_handles)}}

        for block_index, (off, size) in enumerate(data_handles):
            block = _read_block(fh, off, size, path, f"data#{block_index}")
            try:
                raw_entries = _parse_block_entries(block)
            except LevelDBFormatError as exc:
                yield {"type": "event", "event": {"kind": "corruption", "offset": off,
                                                  "error": str(exc)}}
                continue
            for key, value in raw_entries:
                if len(key) < 8:
                    yield {"type": "event", "event": {"kind": "corruption", "offset": off,
                                                      "error": f"internal key too short: {key!r}"}}
                    continue
                user_key = key[:-8]
                trailer = struct.unpack("<Q", key[-8:])[0]
                seq = trailer >> 8
                entry_type = trailer & 0xFF
                yield {"type": "entry", "entry": PhysicalEntry(
                    path, "sst", off, user_key, seq, entry_type, value)}


def scan_sst(path: str) -> tuple[list[PhysicalEntry], list[dict]]:
    """Collecting wrapper around :func:`iter_sst` (small fixtures/tests)."""
    entries: list[PhysicalEntry] = []
    events: list[dict] = []
    for item in iter_sst(path):
        if item["type"] == "entry":
            entries.append(item["entry"])
        else:
            events.append(item["event"])
    return entries, events


def scan_manifest(path: str) -> tuple[list[dict], list[dict]]:
    """Best-effort decode of a MANIFEST log into VersionEdit summaries."""
    edits: list[dict] = []
    events: list[dict] = []
    try:
        for offset, payload, _ in _read_log_records(path):
            edit = {"offset": offset, "new_files": [], "deleted_files": [],
                    "log_number": None, "next_file": None, "last_seq": None,
                    "prev_log_number": None, "comparator": None}
            pos = 0
            ok = True
            while pos < len(payload):
                try:
                    tag, pos = read_varint(payload, pos)
                except LevelDBFormatError:
                    ok = False
                    break
                if tag == 1:  # comparator
                    length, pos = read_varint(payload, pos)
                    edit["comparator"] = payload[pos:pos + length].decode("utf-8", "replace")
                    pos += length
                elif tag == 2:
                    edit["log_number"], pos = read_varint(payload, pos)
                elif tag == 3:
                    edit["next_file"], pos = read_varint(payload, pos)
                elif tag == 4:
                    edit["last_seq"], pos = read_varint(payload, pos)
                elif tag == 5:  # compact pointer: level + internal key
                    _level, pos = read_varint(payload, pos)
                    klen, pos = read_varint(payload, pos)
                    pos += klen
                elif tag == 6:  # deleted file: level + number
                    _level, pos = read_varint(payload, pos)
                    fnum, pos = read_varint(payload, pos)
                    edit["deleted_files"].append(fnum)
                elif tag in (7, 10, 11):  # NewFile variants (level,num,size,keys)
                    try:
                        level, pos = read_varint(payload, pos)
                        fnum, pos = read_varint(payload, pos)
                        fsize, pos = read_varint(payload, pos)
                        sk_len, pos = read_varint(payload, pos)
                        smallest = payload[pos:pos + sk_len]; pos += sk_len
                        lk_len, pos = read_varint(payload, pos)
                        largest = payload[pos:pos + lk_len]; pos += lk_len
                        edit["new_files"].append(
                            {"level": level, "number": fnum, "size": fsize,
                             "smallest": smallest[:-8].decode("utf-8", "replace") if len(smallest) >= 8 else "",
                             "largest": largest[:-8].decode("utf-8", "replace") if len(largest) >= 8 else ""})
                    except LevelDBFormatError:
                        ok = False
                        break
                elif tag in (8, 9):
                    # kPrevLogNumber scalar.  In the Homebrew LevelDB 1.23
                    # artifacts used here the field is emitted with tag 9;
                    # the mapping is validated against `leveldbutil dump`.
                    edit["prev_log_number"], pos = read_varint(payload, pos)
                else:
                    # Unknown tag: cannot safely skip; stop this edit.
                    ok = False
                    break
            if ok:
                edits.append(edit)
            else:
                events.append({"kind": "corruption", "offset": offset,
                               "error": "undecodable VersionEdit (torn/garbage MANIFEST)"})
    except LevelDBFormatError as exc:
        events.append({"kind": "corruption", "offset": -1, "error": str(exc)})
    return edits, events


def classify_file_role(name: str) -> str:
    if name == "CURRENT":
        return "current"
    if name.startswith("MANIFEST-"):
        return "manifest"
    if name.endswith(".log"):
        return "wal"
    if name.endswith(".ldb") or name.endswith(".sst"):
        return "sstable"
    if name == "LOCK":
        return "lock"
    if name.startswith("LOG"):
        return "log_text"
    return "other"
