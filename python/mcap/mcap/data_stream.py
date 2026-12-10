import struct
import zlib
from typing import IO, Optional, Union

from .exceptions import EndOfFile
from .opcode import Opcode

_U8 = struct.Struct("<B")
_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")
_U64 = struct.Struct("<Q")
_RECORD_PREFIX = struct.Struct("<BQ")


class ReadDataStream:
    def __init__(self, stream: IO[bytes], calculate_crc: bool = False):
        self._count = 0
        self._stream = stream
        self._crc: Optional[int] = None
        if calculate_crc:
            self._crc = 0
        # When set, at most this many more bytes of the current record's content
        # may be read. Parsers must not read a record's declared fields past its
        # framing into the following record.
        self._record_bound: Optional[int] = None
        # When armed, every chunk returned by read() is folded into this CRC32 so
        # record parsers (notably Attachment) can verify their trailing checksum
        # while streaming, without retaining the record's payload.
        self._record_crc: Optional[int] = None

    @property
    def count(self) -> int:
        return self._count

    def tell(self) -> Optional[int]:
        """Absolute position in the underlying source, when it is seekable."""
        tell = getattr(self._stream, "tell", None)
        if tell is None:
            return None
        try:
            return tell()
        except (OSError, ValueError):
            return None

    def set_record_bound(self, length: Optional[int]) -> None:
        """Bound subsequent reads to ``length`` content bytes of one record."""
        self._record_bound = length

    def start_record_crc(self) -> None:
        """Begin accumulating a CRC32 over bytes read from the current record body."""
        self._record_crc = 0

    def stop_record_crc(self) -> int:
        checksum = self._record_crc if self._record_crc is not None else 0
        self._record_crc = None
        return checksum

    def read(self, length: int) -> bytes:
        if length == 0:
            return b""

        if self._record_bound is not None and length > self._record_bound:
            raise EndOfFile(
                f"read of {length} bytes runs past the {self._record_bound} bytes "
                "remaining in the current record"
            )

        # The underlying source is allowed to return fewer bytes than requested
        # (pipes, chunked adapters); accumulate until the length is satisfied or
        # the source ends, matching io.readexactly semantics.
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = self._stream.read(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks) if len(chunks) > 1 else chunks[0] if chunks else b""
        self._count += len(data)
        if self._crc is not None:
            self._crc = zlib.crc32(data, self._crc)
        if self._record_crc is not None:
            self._record_crc = zlib.crc32(data, self._record_crc)
        if len(data) < length:
            raise EndOfFile(
                f"short read: requested {length} bytes, source returned {len(data)}"
            )
        if self._record_bound is not None:
            self._record_bound -= len(data)
        return data

    def checksum(self) -> int:
        if self._crc is not None:
            return self._crc
        else:
            raise RuntimeError("requested checksum where calculate_crc == false")

    def read1(self) -> int:
        return _U8.unpack(self.read(1))[0]

    def read2(self) -> int:
        return _U16.unpack(self.read(2))[0]

    def read4(self) -> int:
        return _U32.unpack(self.read(4))[0]

    def read8(self) -> int:
        return _U64.unpack(self.read(8))[0]

    def read_prefixed_string(self) -> str:
        length = self.read4()
        return str(self.read(length), "utf-8")


class RecordBuilder:
    """Accumulates serialized records in a bytearray: appends are amortized O(1) and
    a record's length is patched in with a slice assignment.
    """

    def __init__(self) -> None:
        self.buffer = bytearray()
        self._record_start_offset = 0

    @property
    def count(self) -> int:
        return len(self.buffer)

    def start_record(self, opcode: Opcode):
        self._record_start_offset = len(self.buffer)
        self.buffer += _RECORD_PREFIX.pack(opcode, 0)  # placeholder size

    def finish_record(self):
        start = self._record_start_offset
        length = len(self.buffer) - start - 9
        self.buffer[start + 1 : start + 9] = _U64.pack(length)

    def end(self) -> bytearray:
        """Hands over the buffer and starts a new one."""
        buf = self.buffer
        self.buffer = bytearray()
        return buf

    def write(self, data: Union[bytes, bytearray, memoryview]):
        self.buffer += data

    def write_prefixed_string(self, value: str):
        bytes = value.encode()
        self.write4(len(bytes))
        self.buffer += bytes

    def write1(self, value: int):
        self.buffer += _U8.pack(value)

    def write2(self, value: int):
        self.buffer += _U16.pack(value)

    def write4(self, value: int):
        self.buffer += _U32.pack(value)

    def write8(self, value: int):
        self.buffer += _U64.pack(value)
