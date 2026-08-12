"""Write-ahead log: the durability layer underneath the memtable.

Every put/delete is appended here *before* it's applied to the in-memory
skip list, and fsynced so it survives a crash. On restart, the engine
replays whichever WAL segment(s) haven't yet been flushed to an SSTable to
rebuild the memtable exactly as it was.

Each record is length-prefixed and checksummed so a crash mid-write (a
process killed while `write()` was only partially through flushing pages
to disk) leaves a detectable, truncatable tail rather than silently
corrupting the log: replay stops at the first record that is either
short (file ends before `length` bytes are available) or fails its CRC32
check, and everything read up to that point is still valid.

Wire format per record, all integers big-endian:

    [4 bytes total_len][4 bytes crc32(payload)][payload]

    payload = [1 byte op][4 bytes key_len][key bytes][4 bytes value_len][value bytes]

`op` is 1 for PUT and 2 for DELETE; DELETE always has value_len == 0.
"""

from __future__ import annotations

import os
import struct
import zlib
from pathlib import Path
from typing import BinaryIO, Iterator, Optional

OP_PUT = 1
OP_DELETE = 2

_HEADER = struct.Struct(">II")
_PAYLOAD_PREFIX = struct.Struct(">BI")
_VALUE_LEN = struct.Struct(">I")


def _encode(key: bytes, value: Optional[bytes]) -> bytes:
    if value is None:
        payload = _PAYLOAD_PREFIX.pack(OP_DELETE, len(key)) + key + _VALUE_LEN.pack(0)
    else:
        payload = (
            _PAYLOAD_PREFIX.pack(OP_PUT, len(key))
            + key
            + _VALUE_LEN.pack(len(value))
            + value
        )
    return _HEADER.pack(len(payload), zlib.crc32(payload)) + payload


def _decode_payload(payload: bytes) -> tuple[bytes, Optional[bytes]]:
    op, key_len = _PAYLOAD_PREFIX.unpack_from(payload, 0)
    offset = _PAYLOAD_PREFIX.size
    key = payload[offset : offset + key_len]
    offset += key_len
    (value_len,) = _VALUE_LEN.unpack_from(payload, offset)
    offset += _VALUE_LEN.size
    if op == OP_DELETE:
        return key, None
    value = payload[offset : offset + value_len]
    return key, value


class WriteAheadLog:
    def __init__(self, path: Path):
        self.path = path
        self._file: BinaryIO = open(path, "ab")

    def append(self, key: bytes, value: Optional[bytes]) -> None:
        self._file.write(_encode(key, value))
        self._file.flush()
        os.fsync(self._file.fileno())

    def close(self) -> None:
        self._file.close()

    @staticmethod
    def replay(path: Path) -> Iterator[tuple[bytes, Optional[bytes]]]:
        if not path.exists():
            return
        with open(path, "rb") as handle:
            data = handle.read()
        offset = 0
        while offset + _HEADER.size <= len(data):
            payload_len, expected_crc = _HEADER.unpack_from(data, offset)
            record_start = offset + _HEADER.size
            record_end = record_start + payload_len
            if record_end > len(data):
                break  # truncated tail from a crash mid-append; stop cleanly
            payload = data[record_start:record_end]
            if zlib.crc32(payload) != expected_crc:
                break  # corrupted tail; treat exactly like a truncated write
            yield _decode_payload(payload)
            offset = record_end
