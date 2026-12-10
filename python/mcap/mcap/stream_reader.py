import struct
import zlib
from io import BufferedReader, BytesIO, RawIOBase
from typing import IO, Iterator, List, Optional, Tuple, Union

try:
    import lz4.frame as lz4
except ImportError:
    lz4 = None

try:
    import zstandard
except ImportError:
    zstandard = None

from .data_stream import ReadDataStream
from .exceptions import (
    EndOfFile,
    InvalidMagic,
    NeedMoreData,
    RecordLengthLimitExceeded,
    TruncatedFile,
    TruncatedRecord,
    UnsupportedCompressionError,
)
from .opcode import Opcode
from .records import (
    MESSAGE_FIELDS,
    MESSAGE_FIELDS_SIZE,
    Attachment,
    AttachmentIndex,
    Channel,
    Chunk,
    ChunkIndex,
    DataEnd,
    Footer,
    Header,
    McapRecord,
    Message,
    MessageIndex,
    Metadata,
    MetadataIndex,
    Schema,
    Statistics,
    SummaryOffset,
)

MAGIC_SIZE = 8

# Opcode and record length. Every record starts with this prefix.
_RECORD_PREFIX = struct.Struct("<BQ")
_RECORD_PREFIX_SIZE = _RECORD_PREFIX.size
# Plain ints: Enum.__eq__ is too slow for a per-record comparison.
_OPCODE_CHANNEL = int(Opcode.CHANNEL)
_OPCODE_MESSAGE = int(Opcode.MESSAGE)
_OPCODE_SCHEMA = int(Opcode.SCHEMA)


class CRCValidationError(ValueError):
    def __init__(self, expected: int, actual: int, record: McapRecord):
        self.expected = expected
        self.actual = actual
        self.record = record

    def __str__(self):
        return (
            f"crc validation failed in {type(self.record).__name__}, "
            f"expected: {self.expected}, calculated: {self.actual}"
        )


def breakup_chunk(chunk: Chunk, validate_crc: bool = False) -> List[McapRecord]:
    """Parses the records inside a chunk."""
    return _parse_chunk_records(_get_chunk_data(chunk, validate_crc=validate_crc))


def _parse_chunk_records(data: bytes) -> List[McapRecord]:
    """Parses a chunk's decompressed contents: the hot loop of every reader, so messages
    are unpacked in place."""
    records: List[McapRecord] = []
    append = records.append
    prefix_unpack = _RECORD_PREFIX.unpack_from
    fields_unpack = MESSAGE_FIELDS.unpack_from
    pos = 0
    end = len(data)
    while pos < end:
        if end - pos < _RECORD_PREFIX_SIZE:
            raise EndOfFile()
        opcode, length = prefix_unpack(data, pos)
        pos += _RECORD_PREFIX_SIZE
        record_end = pos + length
        if record_end > end:
            raise EndOfFile()
        if opcode == _OPCODE_MESSAGE:
            channel_id, sequence, log_time, publish_time = fields_unpack(data, pos)
            append(
                Message(
                    channel_id,
                    log_time,
                    data[pos + MESSAGE_FIELDS_SIZE : record_end],
                    publish_time,
                    sequence,
                )
            )
        elif opcode == _OPCODE_CHANNEL:
            append(Channel.read(ReadDataStream(BytesIO(data[pos:record_end]))))
        elif opcode == _OPCODE_SCHEMA:
            append(Schema.read(ReadDataStream(BytesIO(data[pos:record_end]))))
        # Unknown chunk record types are skipped.
        pos = record_end

    return records


def _get_chunk_data(chunk: Chunk, validate_crc: bool = False) -> bytes:
    """Returns the decompressed contents of a chunk, validating the CRC if requested."""
    if chunk.compression == "zstd":
        if zstandard is None:
            raise UnsupportedCompressionError("zstandard")
        data: bytes = zstandard.decompress(chunk.data, chunk.uncompressed_size)
    elif chunk.compression == "lz4":
        if lz4 is None:
            raise UnsupportedCompressionError("lz4")
        data: bytes = lz4.decompress(chunk.data)  # type: ignore
    else:
        data = chunk.data

    if validate_crc and chunk.uncompressed_crc != 0:
        calculated_crc = zlib.crc32(data)
        if calculated_crc != chunk.uncompressed_crc:
            raise CRCValidationError(
                expected=chunk.uncompressed_crc,
                actual=calculated_crc,
                record=chunk,
            )
    return data


def get_chunk_data_stream(
    chunk: Chunk, validate_crc: bool = False
) -> Tuple[ReadDataStream, int]:
    data = _get_chunk_data(chunk, validate_crc=validate_crc)
    return ReadDataStream(BytesIO(data)), len(data)


def read_magic(stream: ReadDataStream) -> bool:
    magic = struct.unpack("<8B", stream.read(MAGIC_SIZE))
    if magic != (137, 77, 67, 65, 80, 48, 13, 10):
        raise InvalidMagic(magic)
    return True


def _offset_back(position: Optional[int], distance: int) -> Optional[int]:
    """``position - distance`` when the source reports a position, else ``None``.

    A pipe has no byte offset, so truncation errors there carry no offset rather than a
    bogus one.
    """
    return None if position is None else position - distance


class StreamReader:
    """
    Reads MCAP data sequentially from an input stream.

    :param input: a file-like object for reading the source data from.
    :param skip_magic: if ``True``, will not expect MCAP magic at start or end of stream.
    :param emit_chunks: if ``True``, will return Chunk records directly and do not parse out the
        records inside.
    :param validate_crcs: if ``True``, will validate chunk and data section CRC values.
    :param record_size_limit: An upper bound to the size of MCAP records that this reader will
        attempt to load in bytes, defaulting to 4 GiB. If this reader encounters a record with a
        greater length, it will throw an :py:class:`~mcap.exceptions.RecordLengthLimitExceeded`
        error.  Setting to ``None`` removes the limit, but can allow corrupted MCAP files to trigger
        a `MemoryError` exception.

    A short read is not the end of the input. If the source hands back fewer bytes than asked
    for, the reader keeps reading until the request is satisfied; only a read that returns no
    bytes at all ends the stream. A non-blocking source that has nothing ready raises
    :class:`~mcap.exceptions.NeedMoreData` and keeps the bytes it has already read, so the caller
    can wait and call :meth:`next_record` again to resume without loss.
    """

    def __init__(
        self,
        input: Union[str, BytesIO, RawIOBase, BufferedReader, IO[bytes]],
        skip_magic: bool = False,
        emit_chunks: bool = False,
        validate_crcs: bool = False,
        record_size_limit: Optional[int] = (4 * 2**30),  # 4 Gib
    ):
        """
        input: The input stream from which to read records.
        """
        if isinstance(input, str):
            self._stream = ReadDataStream(
                open(input, "rb"), calculate_crc=validate_crcs
            )
        elif isinstance(input, RawIOBase):
            self._stream = ReadDataStream(
                BufferedReader(input), calculate_crc=validate_crcs
            )
        else:
            self._stream = ReadDataStream(input, calculate_crc=validate_crcs)
        self._skip_magic: bool = skip_magic
        self._emit_chunks: bool = emit_chunks
        self._validate_crcs: bool = validate_crcs
        self._record_size_limit = record_size_limit
        # Reading state, kept between calls so a NeedMoreData never loses a partly-read record.
        self._done = False
        self._leading_magic_done = skip_magic
        self._pending_footer_magic = False
        # A record whose prefix has been read but whose body is not yet complete. Kept across
        # a NeedMoreData so the retry resumes the same record instead of reparsing its body as
        # a new record.
        self._pending_header: Optional[Tuple[int, int]] = None
        # CRC of the data section up to the pending record, captured before its prefix.
        self._checksum_before_record = 0
        # Chunk contents expanded but not yet delivered by _read_step.
        self._pending_records: List[McapRecord] = []

    @property
    def records(self) -> Iterator[McapRecord]:
        """
        Returns records encountered in the MCAP in order.

        Every complete record is yielded before the input's end is judged, so a truncated
        file still exposes all of the metadata and messages that arrived intact. A cleanly
        finished file ends at the Footer and trailing magic; reaching the end of input any
        other way raises :class:`~mcap.exceptions.TruncatedFile` (stopped at a record
        boundary) or :class:`~mcap.exceptions.TruncatedRecord` (stopped inside a record).
        """
        while True:
            record = self._read_step()
            if record is None:
                return
            yield record

    def next_record(self) -> Optional[McapRecord]:
        """Returns the next record, or ``None`` once the file has ended cleanly.

        Unlike the :attr:`records` iterator, this raises directly from the call rather than
        when a generator is advanced. That matters for a non-blocking source: catch
        :class:`~mcap.exceptions.NeedMoreData`, wait for the source to become readable, and
        call again. The reader keeps what it has already read for the record in progress, so
        the retry resumes instead of losing data. Use either this method or the
        :attr:`records` iterator, not both.
        """
        return self._read_step()

    def _read_step(self) -> Optional[McapRecord]:
        """Reads and returns exactly one record, or ``None`` at a clean end of file.

        A record is returned whole: a chunk is expanded here and its contents delivered one
        per call from a small pending list, so the ``records`` iterator and ``next_record``
        agree on what one step is.
        """
        while True:
            pending = self._pending_records
            if pending:
                return pending.pop()
            if self._done:
                return None
            stream = self._stream
            if not self._leading_magic_done:
                # ReadDataStream counts and checksums only complete reads, so a retry after
                # NeedMoreData restarts the magic from the same position without
                # double-counting.
                try:
                    read_magic(stream)
                except NeedMoreData:
                    raise
                except EndOfFile as exc:
                    raise TruncatedFile(
                        stream.tell(), expected="leading MCAP magic prefix"
                    ) from exc
                self._leading_magic_done = True
            if self._pending_footer_magic:
                try:
                    read_magic(stream)
                except NeedMoreData:
                    raise
                except EndOfFile as exc:
                    raise TruncatedFile(
                        stream.tell(),
                        expected="trailing MCAP magic after the Footer record",
                    ) from exc
                self._pending_footer_magic = False
                self._done = True
                return None

            validate = self._validate_crcs and not self._skip_magic
            header = self._pending_header
            if header is None:
                if validate:
                    checksum_before_read = stream.checksum()
                try:
                    prefix = stream.read(_RECORD_PREFIX_SIZE)
                except NeedMoreData:
                    raise
                except EndOfFile as exc:
                    partial = stream.partial
                    if not partial:
                        # At a record boundary with no Footer and trailing magic: the file
                        # stopped early rather than ending.
                        raise TruncatedFile(
                            stream.tell(),
                            expected="Footer record and trailing MCAP magic",
                        ) from exc
                    raise TruncatedRecord(
                        partial[0],
                        _offset_back(stream.tell(), len(partial)),
                        declared=_RECORD_PREFIX_SIZE,
                        available=len(partial),
                    ) from exc
                opcode, length = _RECORD_PREFIX.unpack(prefix)
                if (
                    self._record_size_limit is not None
                    and length > self._record_size_limit
                ):
                    raise RecordLengthLimitExceeded(
                        opcode, length, self._record_size_limit
                    )
                self._pending_header = (opcode, length)
                self._checksum_before_record = checksum_before_read if validate else 0
            else:
                opcode, length = header
                checksum_before_read = self._checksum_before_record
            try:
                body = stream.read(length)
            except NeedMoreData:
                raise
            except EndOfFile as exc:
                self._pending_header = None
                raise TruncatedRecord(
                    opcode,
                    _offset_back(
                        stream.tell(), _RECORD_PREFIX_SIZE + len(stream.partial)
                    ),
                    declared=length,
                    available=len(stream.partial),
                ) from exc
            self._pending_header = None

            if opcode == _OPCODE_MESSAGE and length >= MESSAGE_FIELDS_SIZE:
                channel_id, sequence, log_time, publish_time = (
                    MESSAGE_FIELDS.unpack_from(body)
                )
                record: Optional[McapRecord] = Message(
                    channel_id,
                    log_time,
                    body[MESSAGE_FIELDS_SIZE:],
                    publish_time,
                    sequence,
                )
            else:
                record = self._read_record(
                    opcode, length, ReadDataStream(BytesIO(body))
                )
                if record is None:
                    # A record type this reader does not understand is skipped.
                    continue
            if (
                validate
                and isinstance(record, DataEnd)
                and record.data_section_crc != 0
                and record.data_section_crc != checksum_before_read
            ):
                raise CRCValidationError(
                    expected=record.data_section_crc,
                    actual=checksum_before_read,
                    record=record,
                )
            if isinstance(record, Footer):
                self._pending_footer_magic = True
            if isinstance(record, Chunk) and not self._emit_chunks:
                chunk_records = breakup_chunk(
                    record, validate_crc=self._validate_crcs
                )
                if not chunk_records:
                    continue
                # Deliver in order; pop() takes from the end, so store reversed.
                self._pending_records = chunk_records[::-1]
                return self._pending_records.pop()
            return record

    def _read_record(
        self, opcode: int, length: int, stream: ReadDataStream
    ) -> Optional[McapRecord]:
        if opcode == Opcode.ATTACHMENT:
            return Attachment.read(stream)
        if opcode == Opcode.ATTACHMENT_INDEX:
            return AttachmentIndex.read(stream)
        if opcode == Opcode.CHANNEL:
            return Channel.read(stream)
        if opcode == Opcode.CHUNK:
            return Chunk.read(stream)
        if opcode == Opcode.CHUNK_INDEX:
            return ChunkIndex.read(stream)
        if opcode == Opcode.DATA_END:
            return DataEnd.read(stream)
        if opcode == Opcode.FOOTER:
            return Footer.read(stream)
        if opcode == Opcode.HEADER:
            return Header.read(stream)
        if opcode == Opcode.MESSAGE_INDEX:
            return MessageIndex.read(stream)
        if opcode == Opcode.METADATA:
            return Metadata.read(stream)
        if opcode == Opcode.METADATA_INDEX:
            return MetadataIndex.read(stream)
        if opcode == Opcode.SCHEMA:
            return Schema.read(stream)
        if opcode == Opcode.STATISTICS:
            return Statistics.read(stream)
        if opcode == Opcode.SUMMARY_OFFSET:
            return SummaryOffset.read(stream)

        # Skip unknown record types
        stream.read(length)
        return None

__all__ = ["StreamReader"]
