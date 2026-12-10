import struct
import zlib
from typing import IO, Optional, Union

from .exceptions import EndOfFile, NeedMoreData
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
        # Whether the underlying source can report its position. A pipe cannot; probing it on
        # every record would raise an exception per record, so remember the answer.
        self._tell_supported: Optional[bool] = None
        # Bytes received toward the read that hit the end of input, so a caller can name how
        # much of a record's header or body arrived before the source stopped.
        self.partial = b""

    @property
    def count(self) -> int:
        return self._count

    def tell(self) -> Optional[int]:
        """Absolute position in the underlying source, when it can report one.

        Used only to anchor truncation errors to a record's start; a forward-only pipe has no
        meaningful offset, so this returns ``None`` there instead of failing.
        """
        if self._tell_supported is False:
            return None
        tell = getattr(self._stream, "tell", None)
        if tell is None:
            self._tell_supported = False
            return None
        try:
            position = tell()
        except (OSError, ValueError):
            self._tell_supported = False
            return None
        self._tell_supported = True
        return position

    def _source_read(self, length: int) -> bytes:
        """One read of up to ``length`` bytes from the underlying source.

        A non-blocking pipe raises ``BlockingIOError`` (or returns ``None`` for a raw stream)
        when nothing is available yet. That is neither data nor end-of-file, so surface it as
        :class:`~mcap.exceptions.NeedMoreData` and let the caller wait and retry rather than
        misreading it as a finished stream.
        """
        try:
            data = self._stream.read(length)
        except BlockingIOError as exc:
            raise NeedMoreData() from exc
        if data is None:
            raise NeedMoreData()
        return data

    def read(self, length: int) -> bytes:
        if length == 0:
            return b""

        # A previous call that raised NeedMoreData kept the bytes it had read for exactly one
        # pending read. Serve them here and finish that same request, so a retry resumes
        # instead of either losing the bytes or counting them twice.
        saved = self.partial
        if saved:
            self.partial = b""
            if length < len(saved):
                # The caller asked for less than was already buffered; give back the excess so
                # the next read sees it. This cannot happen with the reader's own framing, but
                # keeps the buffer honest for other callers.
                self.partial = saved[length:]
                data = saved[:length]
                self._count += len(data)
                if self._crc is not None:
                    self._crc = zlib.crc32(data, self._crc)
                return data
            # The buffered bytes belong to this larger request; fall through with them.
            buf = saved
        else:
            # Fast path: a buffered file returns the whole request in one call. Inline the
            # bookkeeping here so the per-record cost stays close to a bare stream.read().
            try:
                data = self._stream.read(length)
            except BlockingIOError as exc:
                raise NeedMoreData() from exc
            if data is None:
                raise NeedMoreData()
            if data == b"":
                raise EndOfFile()
            if len(data) == length:
                self._count += length
                if self._crc is not None:
                    self._crc = zlib.crc32(data, self._crc)
                return data
            buf = data

        # A pipe or socket may hand back fewer bytes than asked for simply because the rest has
        # not arrived yet. Keep reading until the full length is available. Only a read returning
        # b"" means the input really ended. Bytes are counted and checksummed only once the whole
        # request is in hand, so a NeedMoreData retry neither double-counts nor loses them.
        parts = [buf]
        received = len(buf)
        while received < length:
            try:
                chunk = self._source_read(length - received)
            except NeedMoreData:
                self.partial = b"".join(parts)
                raise
            if not chunk:
                self.partial = b"".join(parts)
                raise EndOfFile()
            parts.append(chunk)
            received += len(chunk)
        data = b"".join(parts)
        self._count += len(data)
        if self._crc is not None:
            self._crc = zlib.crc32(data, self._crc)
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
