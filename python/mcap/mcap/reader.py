"""High-level classes for reading content out of MCAP data sources."""

import hashlib
import io
import struct
import warnings
import zlib
from abc import ABC, abstractmethod
from typing import (
    IO,
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Tuple,
    Union,
)

from ._message_queue import KeyedMessage, LogTimeOrderQueue
from .data_stream import ReadDataStream, RecordBuilder
from .decoder import DecoderFactory
from .exceptions import (
    AttachmentCrcError,
    AttachmentLengthError,
    DecoderNotFoundError,
    EndOfFile,
    McapError,
)
from .opcode import Opcode
from .records import (
    Attachment,
    AttachmentIndex,
    Channel,
    Chunk,
    ChunkIndex,
    Footer,
    Header,
    McapRecord,
    Message,
    Metadata,
    MetadataIndex,
    Schema,
    Statistics,
)
from .stream_reader import (
    _RECORD_PREFIX,
    _RECORD_PREFIX_SIZE,
    MAGIC_SIZE,
    StreamReader,
    _get_chunk_data,
    _parse_chunk_records,
    read_magic,
)
from .summary import Summary


def _resolve_time_range(
    start_time: Optional[int],
    end_time: Optional[int],
    starting_at: Optional[int],
    starting_after: Optional[int],
    ending_at: Optional[int],
    ending_before: Optional[int],
) -> Tuple[Optional[int], Optional[int]]:
    """Resolve the explicit and deprecated time bounds to an inclusive-start /
    exclusive-end pair, warning on deprecated names and rejecting conflicting bounds
    and crossed ranges. A start bound past every possible end bound (for example
    ``starting_after`` at the maximum timestamp) is an empty query, not an error,
    unless an end bound is also given below it.
    """
    if start_time is not None:
        warnings.warn(
            "start_time is deprecated; use starting_at (inclusive) or starting_after"
            " (exclusive) instead",
            DeprecationWarning,
            stacklevel=3,
        )
    if end_time is not None:
        warnings.warn(
            "end_time is deprecated; use ending_before (exclusive) or ending_at"
            " (inclusive) instead",
            DeprecationWarning,
            stacklevel=3,
        )
    if (
        sum(bound is not None for bound in (start_time, starting_at, starting_after))
        > 1
    ):
        raise ValueError(
            "provide at most one of start_time, starting_at, starting_after"
        )
    if sum(bound is not None for bound in (end_time, ending_at, ending_before)) > 1:
        raise ValueError("provide at most one of end_time, ending_at, ending_before")
    start = starting_at if starting_at is not None else start_time
    if starting_after is not None:
        start = starting_after + 1
    end = ending_before if ending_before is not None else end_time
    if ending_at is not None:
        end = ending_at + 1
    if start is not None and end is not None and start > end:
        raise ValueError("end time cannot come before start time")
    return start, end


def _get_record_size(record: McapRecord):
    """utility for counting the number of bytes a given record occupies in an MCAP."""
    rb = RecordBuilder()
    record.write(rb)
    return rb.count


FOOTER_SIZE = _get_record_size(Footer(0, 0, 0))


def _read_summary_from_stream_reader(stream_reader: StreamReader) -> Optional[Summary]:
    """read summary records from an MCAP stream reader, collecting them into a Summary."""
    summary = Summary()
    for record in stream_reader.records:
        if isinstance(record, Statistics):
            summary.statistics = record
        elif isinstance(record, Schema):
            summary.schemas[record.id] = record
        elif isinstance(record, Channel):
            summary.channels[record.id] = record
        elif isinstance(record, AttachmentIndex):
            summary.attachment_indexes.append(record)
        elif isinstance(record, ChunkIndex):
            summary.chunk_indexes.append(record)
        elif isinstance(record, MetadataIndex):
            summary.metadata_indexes.append(record)
        elif isinstance(record, Footer):
            # There is no summary!
            if record.summary_start == 0:
                return None
            else:
                return summary
    return summary


def _chunks_matching_topics(
    summary: Summary,
    topics: Optional[Iterable[str]],
    starting_at: Optional[float],
    ending_before: Optional[float],
) -> List[ChunkIndex]:
    """returns candidate ChunkIndex records that may include messages of the given topics.

    :param summary: the summary of this MCAP.
    :param topics: topics to match. If None, all chunk indices in the summary are returned.
    :param starting_at: if not None, messages from before this unix timestamp are not included.
    :param ending_before: if not None, messages at or after this unix timestamp are not included.
    """
    out: List[ChunkIndex] = []
    for chunk_index in summary.chunk_indexes:
        if starting_at is not None and chunk_index.message_end_time < starting_at:
            continue
        if (
            ending_before is not None
            and chunk_index.message_start_time >= ending_before
        ):
            continue
        if topics is None:
            out.append(chunk_index)
            continue
        if len(chunk_index.message_index_offsets) == 0:
            # Without message indexes, topic membership is unknown until the chunk is scanned.
            out.append(chunk_index)
            continue
        for channel_id in chunk_index.message_index_offsets.keys():
            if summary.channels[channel_id].topic in topics:
                out.append(chunk_index)
                break
    return out


class DecodedMessageTuple(NamedTuple):
    """Yielded from every iteration of :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`."""

    schema: Optional[Schema]
    channel: Channel
    message: Message
    decoded_message: Any


class AttachmentOutcome(NamedTuple):
    """The result of reading one physical Attachment record.

    There is exactly one outcome per attachment location, in stable file order.
    Healthy records carry their own :class:`~mcap.records.Attachment` (with its
    offset, trusted length and digest available); a damaged record carries the
    single error attributed to its own ``offset`` instead of aborting the whole
    enumeration. A caller building an attachment view should key records by
    ``offset`` (or the matching :class:`~mcap.records.AttachmentIndex`), never by
    name alone, because distinct device-time records may share a name.
    """

    offset: int
    attachment: Optional[Attachment]
    error: Optional[BaseException]
    index: Optional[AttachmentIndex] = None


class _AttachmentHeader(NamedTuple):
    """Parsed attachment header and physical data range, without the payload."""

    log_time: int
    create_time: int
    name: str
    media_type: str
    data_length: int
    data_offset: int
    crc_offset: int
    record_end: int


class McapReader(ABC):
    """Reads data out of an MCAP file, using the summary section where available to efficiently
    read only the parts of the file that are needed.

    :param decoder_factories: An iterable of :py:class:`~mcap.decoder.DecoderFactory`
        instances which can provide decoding functionality to
        :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`.
    """

    def __init__(
        self,
        decoder_factories: Iterable[DecoderFactory] = (),
    ):
        self._decoder_factories = decoder_factories
        self._decoders: dict[int, Callable[[bytes], Any]] = {}

    @abstractmethod
    def iter_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        """iterates through the messages in an MCAP.

        :param topics: if not None, only messages from these topics will be returned.
        :param start_time: deprecated alias for ``starting_at``; use ``starting_at`` or
            ``starting_after`` instead.
        :param end_time: deprecated alias for ``ending_before``; use ``ending_before`` or
            ``ending_at`` instead.
        :param log_time_order: if True, messages will be yielded in ascending log time order. If
            False, messages will be yielded in the order they appear in the MCAP file.
        :param reverse: if both ``log_time_order`` and ``reverse`` are True, messages will be
            yielded in descending log time order.
        :param starting_at: an integer nanosecond timestamp. if provided, messages logged before
            this timestamp are not included (inclusive lower bound).
        :param starting_after: an integer nanosecond timestamp. if provided, messages logged at or
            before this timestamp are not included (exclusive lower bound).
        :param ending_at: an integer nanosecond timestamp. if provided, messages logged after this
            timestamp are not included (inclusive upper bound).
        :param ending_before: an integer nanosecond timestamp. if provided, messages logged at or
            after this timestamp are not included (exclusive upper bound).

        At most one lower bound (``start_time``, ``starting_at``, ``starting_after``) and one upper
        bound (``end_time``, ``ending_at``, ``ending_before``) may be provided. The bounds
        resolve to a half-open range ``[start, end)``. ``start > end`` raises ``ValueError``;
        ``start == end`` is a valid empty range.
        """
        raise NotImplementedError()

    def iter_decoded_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[DecodedMessageTuple]:
        """iterates through messages in an MCAP, decoding their contents.

        Accepts the same arguments as :py:meth:`iter_messages`.
        """
        # Resolve the bounds here rather than in iter_messages so that a deprecation
        # warning is attributed to the caller of this generator, not to the loop below.
        starting_at, ending_before = _resolve_time_range(
            start_time, end_time, starting_at, starting_after, ending_at, ending_before
        )
        message_iterator = self.iter_messages(
            topics,
            log_time_order=log_time_order,
            reverse=reverse,
            starting_at=starting_at,
            ending_before=ending_before,
        )

        def decoded_message(
            schema: Optional[Schema], channel: Channel, message: Message
        ) -> Any:
            decoder = self._decoders.get(message.channel_id)
            if decoder is not None:
                return decoder(message.data)
            for factory in self._decoder_factories:
                decoder = factory.decoder_for(channel.message_encoding, schema)
                if decoder is not None:
                    self._decoders[message.channel_id] = decoder
                    return decoder(message.data)

            raise DecoderNotFoundError(
                f"no decoder factory supplied for message encoding {channel.message_encoding}, "
                f"schema {schema}"
            )

        for schema, channel, message in message_iterator:
            yield DecodedMessageTuple(
                schema, channel, message, decoded_message(schema, channel, message)
            )

    @abstractmethod
    def get_header(self) -> Header:
        """Reads the Header records from the beginning of the MCAP file."""
        raise NotImplementedError()

    @abstractmethod
    def get_summary(self) -> Optional[Summary]:
        """Reads the (optional) summary section from the MCAP file."""
        raise NotImplementedError()

    @abstractmethod
    def iter_attachments(self) -> Iterator[Attachment]:
        """Iterates through attachment records in the MCAP."""
        raise NotImplementedError()

    @abstractmethod
    def iter_metadata(self) -> Iterator[Metadata]:
        """Iterates through metadata records in the MCAP."""
        raise NotImplementedError()


def make_reader(
    stream: IO[bytes],
    validate_crcs: bool = False,
    decoder_factories: Iterable[DecoderFactory] = (),
) -> McapReader:
    """constructs the appropriate McapReader implementation for this data source."""
    if stream.seekable():
        return SeekingReader(
            stream, validate_crcs=validate_crcs, decoder_factories=decoder_factories
        )
    return NonSeekingReader(
        stream, validate_crcs=validate_crcs, decoder_factories=decoder_factories
    )


class SeekingReader(McapReader):
    """an McapReader for reading out of seekable data sources.

    :param stream: a file-like object for reading the source data from.
    :param validate_crcs: if ``True``, will validate Chunk CRCs for any chunks read. This class
        does not validate the data section CRC in the DataEnd record because it is designed not to
        read the entire data section when reading messages. To read messages while validating the
        data section CRC, use :py:class:`NonSeekingReader`.
    :param decoder_factories: An iterable of :py:class:`~mcap.decoder.DecoderFactory`
        instances which can provide decoding functionality to
        :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`.
    :param record_size_limit: An upper bound to the size of MCAP records that this reader will
        attempt to load in bytes, defaulting to 4 GiB. If this reader encounters a record with a
        greater length, it will throw an :py:class:`~mcap.exceptions.RecordLengthLimitExceeded`
        error.  Setting to ``None`` removes the limit, but can allow corrupted MCAP files to trigger
        a `MemoryError` exception.
    """

    def __init__(
        self,
        stream: IO[bytes],
        validate_crcs: bool = False,
        decoder_factories: Iterable[DecoderFactory] = (),
        record_size_limit: Optional[int] = 4 * 2**30,
    ):
        super().__init__(decoder_factories=decoder_factories)
        read_magic(ReadDataStream(stream, calculate_crc=False))
        self._stream = stream
        self._validate_crcs = validate_crcs
        self._summary: Optional[Summary] = None
        self._record_size_limit = record_size_limit

    def iter_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        """iterates through the messages in an MCAP.

        See :py:meth:`McapReader.iter_messages` for a description of the arguments.
        """
        starting_at, ending_before = _resolve_time_range(
            start_time, end_time, starting_at, starting_after, ending_at, ending_before
        )
        if isinstance(topics, str):
            topics = [topics]
        if topics is not None:
            topics = set(topics)
        summary = self._get_summary_lenient()
        if summary is None or len(summary.chunk_indexes) == 0:
            # No chunk indices available, so there is no index to search for messages.
            # use a non-seeking reader to read linearly through the stream.
            self._stream.seek(0, io.SEEK_SET)
            yield from NonSeekingReader(
                self._stream,
                validate_crcs=self._validate_crcs,
                record_size_limit=self._record_size_limit,
            ).iter_messages(
                topics,
                log_time_order=log_time_order,
                reverse=reverse,
                starting_at=starting_at,
                ending_before=ending_before,
            )
            return

        chunk_indexes = _chunks_matching_topics(
            summary, topics, starting_at, ending_before
        )
        if not log_time_order:
            if reverse:
                raise ValueError("reverse is only valid with log_time_order=True")
            # `held` keeps the previous chunk alive, see _read_chunk_messages.
            for chunk_index in chunk_indexes:
                items, held = self._read_chunk_messages(
                    chunk_index, summary, topics, starting_at, ending_before, False
                )
                for keyed in items:
                    yield keyed[3]
            return

        # Each chunk's messages go into the queue as one run sorted by (log time, chunk
        # offset, record index), and the queue merges the runs of chunks that overlap
        # in time. The messages at the head of the queue that sort before everything
        # else in it come back out as one list, which is a whole run at a time for a
        # file whose chunks do not overlap.
        queue = LogTimeOrderQueue(reverse)
        for chunk_index in chunk_indexes:
            queue.push(chunk_index)
        # `held` keeps the previous chunk alive, see _read_chunk_messages.
        while queue:
            run = queue.take_leading_run()
            if run is not None:
                for keyed in run:
                    yield keyed[3]
                continue
            item = queue.pop()
            if isinstance(item, ChunkIndex):
                items, held = self._read_chunk_messages(
                    item, summary, topics, starting_at, ending_before, reverse
                )
                queue.push_chunk_messages(items)
            else:
                yield item

    def _read_chunk_messages(
        self,
        chunk_index: ChunkIndex,
        summary: Summary,
        topics: Optional[Iterable[str]],
        starting_at: Optional[int],
        ending_before: Optional[int],
        reverse: bool,
    ) -> Tuple[List[KeyedMessage], bytes]:
        """Reads one chunk and returns its matching messages in file order, each under a
        sort key of (log time, chunk offset, record index), negated when reversed, so that
        a plain tuple sort orders them the way ``iter_messages`` promises.

        The chunk's buffer is returned too so the caller can keep it alive until the
        next chunk is read. Freeing it before the next buffer is allocated let glibc's
        allocator return the memory to the system, and every chunk read then faulted
        its buffer back in page by page, which doubled the time of a chunked read."""
        self._stream.seek(chunk_index.chunk_start_offset + 1 + 8, io.SEEK_SET)
        chunk = Chunk.read(ReadDataStream(self._stream))
        data = _get_chunk_data(chunk, validate_crc=self._validate_crcs)
        records = _parse_chunk_records(data)
        channels = summary.channels
        schemas = summary.schemas
        # Per channel: the (schema, channel) pair, or False when the topic is filtered out.
        resolved: Dict[int, Any] = {}
        chunk_offset = chunk_index.chunk_start_offset
        if reverse:
            chunk_offset = -chunk_offset
        out: List[KeyedMessage] = []
        append = out.append
        for index, record in enumerate(records):
            if not isinstance(record, Message):
                continue
            log_time = record.log_time
            if starting_at is not None and log_time < starting_at:
                continue
            if ending_before is not None and log_time >= ending_before:
                continue
            channel_id = record.channel_id
            pair = resolved.get(channel_id)
            if pair is None:
                channel = channels[channel_id]
                if topics is not None and channel.topic not in topics:
                    resolved[channel_id] = False
                    continue
                if channel.schema_id == 0:
                    schema = None
                else:
                    schema = schemas[channel.schema_id]
                pair = resolved[channel_id] = (schema, channel)
            elif pair is False:
                continue
            if reverse:
                append((-log_time, chunk_offset, -index, (pair[0], pair[1], record)))
            else:
                append((log_time, chunk_offset, index, (pair[0], pair[1], record)))
        return out, data

    def get_header(self) -> Header:
        """Reads the Header record from the beginning of the MCAP file."""
        self._stream.seek(0)
        header = next(
            StreamReader(
                self._stream,
                skip_magic=False,
                record_size_limit=self._record_size_limit,
            ).records
        )
        if not isinstance(header, Header):
            raise McapError(
                f"expected header at beginning of MCAP file, found {type(header)}"
            )
        return header

    def get_summary(self) -> Optional[Summary]:
        """Reads the (optional) summary section from the MCAP file."""
        if self._summary is not None:
            return self._summary
        self._stream.seek(-(FOOTER_SIZE + MAGIC_SIZE), io.SEEK_END)
        footer = next(
            StreamReader(
                self._stream,
                skip_magic=True,
                record_size_limit=self._record_size_limit,
            ).records
        )
        if not isinstance(footer, Footer):
            raise McapError(
                f"expected footer at end of MCAP file, found {type(footer)}"
            )
        if footer.summary_start == 0:
            return None
        self._stream.seek(footer.summary_start, io.SEEK_SET)
        self._summary = _read_summary_from_stream_reader(
            StreamReader(
                self._stream, skip_magic=True, record_size_limit=self._record_size_limit
            )
        )
        return self._summary

    def _get_summary_lenient(self) -> Optional[Summary]:
        """Returns the summary, or ``None`` when the footer/summary is damaged enough
        that the index cannot be trusted. High-level queries use this so a broken
        tail degrades to a bounded data-section scan instead of hiding every record;
        callers that need strict index semantics can call :meth:`get_summary`."""
        try:
            return self.get_summary()
        except (EndOfFile, McapError, struct.error):
            return None

    def _attachment_indexes_for_reading(self) -> Optional[List[AttachmentIndex]]:
        """The summary's attachment indexes when they cover every attachment, or
        ``None`` when the data section must be scanned instead."""
        summary = self._get_summary_lenient()
        if summary is None:
            return None
        if summary.statistics is not None:
            if summary.statistics.attachment_count > len(summary.attachment_indexes):
                return None
        elif len(summary.attachment_indexes) == 0:
            return None
        return summary.attachment_indexes

    def _scan_data_section(self, opcode: Opcode) -> Iterator[Tuple[int, McapRecord]]:
        """Yields ``(offset, record)`` for records with the given opcode in the data
        section, in file order.

        Reads each record's opcode and length and seeks over the ones it does not want, so
        chunks are skipped without being read. Only suitable for records that are never inside
        a chunk, such as attachments and metadata. Stops at the DataEnd or Footer record, and
        raises EndOfFile if the stream ends before that. The offset is the physical start of
        the record (its opcode byte), which is the record's stable identity.
        """
        self._stream.seek(0, io.SEEK_SET)
        read_magic(ReadDataStream(self._stream))
        offset = MAGIC_SIZE
        while True:
            # Seek on every pass: the caller may move the stream between yields.
            self._stream.seek(offset, io.SEEK_SET)
            prefix = self._stream.read(_RECORD_PREFIX_SIZE)
            if len(prefix) < _RECORD_PREFIX_SIZE:
                raise EndOfFile()
            found, length = _RECORD_PREFIX.unpack(prefix)
            if found == Opcode.DATA_END or found == Opcode.FOOTER:
                return
            if found == opcode:
                self._stream.seek(offset, io.SEEK_SET)
                record = next(
                    StreamReader(
                        self._stream,
                        skip_magic=True,
                        record_size_limit=self._record_size_limit,
                    ).records
                )
                yield offset, record
            offset += _RECORD_PREFIX_SIZE + length

    def _read_record_at(self, offset: int) -> McapRecord:
        """Parses the single record at a physical offset, attributing any attachment
        checksum failure to that offset."""
        self._stream.seek(offset, io.SEEK_SET)
        try:
            record = next(
                StreamReader(
                    self._stream,
                    skip_magic=True,
                    record_size_limit=self._record_size_limit,
                ).records
            )
        except AttachmentCrcError as exc:
            if exc.offset is None:
                exc.offset = offset
            raise
        return record

    def _read_attachment_at(
        self, offset: int, record_length: Optional[int] = None
    ) -> Attachment:
        # Validate the header's trusted data length against the record framing and
        # the source before the full parser streams the payload, so a truncated
        # attachment fails with its own length/offset even when another same-named
        # record is healthy.
        self._attachment_header_at(offset, record_length)
        record = self._read_record_at(offset)
        if not isinstance(record, Attachment):
            raise McapError(
                f"expected attachment record at offset {offset}, "
                f"got {type(record).__name__}"
            )
        record.offset = offset
        if record_length is not None:
            record.record_length = record_length
        return record

    def iter_attachments(self) -> Iterator[Attachment]:
        """Iterates through attachment records in the MCAP.

        Each yielded :class:`~mcap.records.Attachment` is bound to its own physical
        record via ``offset`` (and, on the indexed path, ``record_length`` and
        ``data_length``), so two attachments that share a name stay distinct. A
        truncated or checksum-invalid attachment raises an error attributed to its
        offset when iteration reaches it; earlier healthy attachments have already
        been yielded. Use :meth:`iter_attachment_outcomes` to collect one stable
        result per attachment without aborting the iteration.
        """
        attachment_indexes = self._attachment_indexes_for_reading()
        if attachment_indexes is None:
            # no usable index: walk the data section, skipping every record we do not want.
            for offset, record in self._scan_data_section(Opcode.ATTACHMENT):
                if isinstance(record, Attachment):
                    record.offset = offset
                    yield record
            return
        for attachment_index in attachment_indexes:
            attachment = self._read_attachment_at(
                attachment_index.offset, attachment_index.length
            )
            attachment.data_length = attachment_index.data_size
            yield attachment

    def iter_attachment_outcomes(self) -> Iterator[AttachmentOutcome]:
        """Reads every attachment as its own physical record and yields one
        :class:`AttachmentOutcome` per attachment location in stable file order.

        Healthy records come back with their own :class:`~mcap.records.Attachment`
        (name, device times, trusted length, bytes and digest all belong to that
        record). A damaged record yields an outcome whose ``error`` is the single
        failure attributed to its stable ``offset``; the iterator never raises for
        an individual attachment, so the same-named healthy record can still be
        taken and the bad record leaves exactly one position-stable error. The
        physical location walk itself may stop early if the file ends mid-record;
        every attachment whose prefix was located already has an outcome.
        """
        indexes = self._attachment_indexes_for_reading()
        locations: List[Tuple[int, Optional[int], Optional[AttachmentIndex]]] = []
        if indexes is not None:
            locations = [(index.offset, index.length, index) for index in indexes]
        else:
            try:
                locations = [
                    (offset, content_length + _RECORD_PREFIX_SIZE, None)
                    for offset, content_length in self._scan_attachment_locations()
                ]
            except EndOfFile:
                # The prefix walk hit a truncated tail after locating the records.
                pass
        for offset, record_length, index in locations:
            try:
                attachment = self._read_attachment_at(offset, record_length)
                if index is not None:
                    attachment.data_length = index.data_size
                yield AttachmentOutcome(offset, attachment, None, index)
            except Exception as exc:  # one attributed error per physical record
                yield AttachmentOutcome(offset, None, exc, index)

    def _scan_attachment_locations(self) -> Iterator[Tuple[int, int]]:
        """Yields ``(offset, declared_record_length)`` for every Attachment prefix
        in the data section without parsing or reading attachment payloads."""
        self._stream.seek(0, io.SEEK_SET)
        read_magic(ReadDataStream(self._stream))
        offset = MAGIC_SIZE
        while True:
            self._stream.seek(offset, io.SEEK_SET)
            prefix = self._stream.read(_RECORD_PREFIX_SIZE)
            if len(prefix) < _RECORD_PREFIX_SIZE:
                return
            found, length = _RECORD_PREFIX.unpack(prefix)
            if found == Opcode.DATA_END or found == Opcode.FOOTER:
                return
            if found == Opcode.ATTACHMENT:
                yield offset, length
            offset += _RECORD_PREFIX_SIZE + length

    def select_attachment_index(
        self, name: str, offset: Optional[int] = None
    ) -> AttachmentIndex:
        """Selects the attachment index for ``name``, using ``offset`` to disambiguate
        when several attachment records share the name. This mirrors the MCAP CLI's
        name/offset selection: a name alone is not a physical identity."""
        summary = self.get_summary()
        indexes = summary.attachment_indexes if summary is not None else []
        matches = [index for index in indexes if index.name == name]
        if not matches:
            raise McapError(f"no attachment named {name!r} in the summary")
        if offset is not None:
            for index in matches:
                if index.offset == offset:
                    return index
            raise McapError(
                f"no attachment named {name!r} at offset {offset}; "
                f"same-named records are at offsets "
                f"{[index.offset for index in matches]}"
            )
        if len(matches) == 1:
            return matches[0]
        raise McapError(
            f"multiple attachments named {name!r} at offsets "
            f"{[index.offset for index in matches]}; specify the record offset "
            "(from iter_attachment_outcomes or the attachment index) to select one"
        )

    def get_attachment(
        self, name: Optional[str] = None, *, offset: Optional[int] = None
    ) -> Attachment:
        """Fetches one attachment record by its physical ``offset`` and/or its
        ``name`` (with ``offset`` disambiguating duplicate names).

        The returned record always carries the bytes, trusted length and digest of
        the record at the selected offset; a truncated or corrupt record raises the
        attributed error for that offset instead of returning another same-named
        attachment's data.
        """
        if offset is None and name is None:
            raise ValueError("provide an attachment name and/or offset")
        record_length: Optional[int] = None
        if offset is None:
            assert name is not None
            index = self.select_attachment_index(name)
            offset = index.offset
            record_length = index.length
        elif name is not None:
            index = self.select_attachment_index(name, offset)
            record_length = index.length
        return self._read_attachment_at(offset, record_length)

    def _attachment_header_at(
        self, offset: int, index_length: Optional[int] = None
    ) -> "_AttachmentHeader":
        """Parses just the variable-length header of the Attachment record at
        ``offset`` and validates its declared data length against the record framing
        and the bytes actually present in the source. Reads only the header, never
        the (possibly 32 MiB) data payload."""
        prefix = self._read_exact_at(offset, _RECORD_PREFIX_SIZE)
        opcode, record_length = _RECORD_PREFIX.unpack(prefix)
        if opcode != int(Opcode.ATTACHMENT):
            raise McapError(
                f"expected Attachment record at offset {offset}, got opcode {opcode}"
            )
        if (
            index_length is not None
            and _RECORD_PREFIX_SIZE + record_length != index_length
        ):
            raise McapError(
                f"attachment index at offset {offset} declares length {index_length} "
                f"but record prefix declares {_RECORD_PREFIX_SIZE + record_length}"
            )
        record_end = offset + _RECORD_PREFIX_SIZE + record_length

        def read_field(position: int, size: int) -> bytes:
            if position + size > record_end:
                raise AttachmentLengthError(offset, size, max(0, record_end - position))
            return self._read_exact_at(position, size)

        position = offset + _RECORD_PREFIX_SIZE
        log_time = struct.unpack("<Q", read_field(position, 8))[0]
        position += 8
        create_time = struct.unpack("<Q", read_field(position, 8))[0]
        position += 8
        name_length = struct.unpack("<I", read_field(position, 4))[0]
        position += 4
        name = read_field(position, name_length).decode("utf-8")
        position += name_length
        media_type_length = struct.unpack("<I", read_field(position, 4))[0]
        position += 4
        media_type = read_field(position, media_type_length).decode("utf-8")
        position += media_type_length
        data_length = struct.unpack("<Q", read_field(position, 8))[0]
        position += 8
        data_offset = position
        header_body_length = data_offset - (offset + _RECORD_PREFIX_SIZE)
        # The record ends with a 4-byte CRC after the data.
        available_in_record = record_length - header_body_length - 4
        if data_length > available_in_record:
            raise AttachmentLengthError(
                offset, data_length, max(0, available_in_record), name
            )
        source_size = self._source_size()
        if source_size is not None:
            available_in_source = source_size - data_offset
            if data_length > available_in_source:
                raise AttachmentLengthError(
                    offset, data_length, max(0, available_in_source), name
                )
        return _AttachmentHeader(
            log_time=log_time,
            create_time=create_time,
            name=name,
            media_type=media_type,
            data_length=data_length,
            data_offset=data_offset,
            crc_offset=data_offset + data_length,
            record_end=record_end,
        )

    def _read_exact_at(self, offset: int, size: int) -> bytes:
        self._stream.seek(offset, io.SEEK_SET)
        chunks = []
        remaining = size
        while remaining > 0:
            chunk = self._stream.read(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks) if len(chunks) > 1 else chunks[0] if chunks else b""
        if len(data) != size:
            raise AttachmentLengthError(offset, size, len(data))
        return data

    def _source_size(self) -> Optional[int]:
        try:
            position = self._stream.tell()
            self._stream.seek(0, io.SEEK_END)
            size = self._stream.tell()
            self._stream.seek(position, io.SEEK_SET)
            return size
        except (OSError, ValueError, AttributeError):
            return None

    def _resolve_attachment_target(
        self, target: Union[AttachmentIndex, Attachment, int]
    ) -> Tuple[int, Optional[int], Optional[AttachmentIndex]]:
        if isinstance(target, int):
            return target, None, None
        if isinstance(target, AttachmentIndex):
            return target.offset, target.length, target
        if isinstance(target, Attachment):
            if target.offset is None:
                raise ValueError(
                    "an Attachment without a physical offset cannot be streamed; "
                    "pass its AttachmentIndex or offset instead"
                )
            return target.offset, target.record_length, None
        raise TypeError(f"unsupported attachment target: {type(target).__name__}")

    def iter_attachment_data(
        self,
        target: Union[AttachmentIndex, Attachment, int],
        chunk_size: int = 64 * 1024,
    ) -> Iterator[bytes]:
        """Yields one attachment's data in fixed-size chunks from its own physical
        record, bounded by the record's trusted ``data_length``.

        Unlike :meth:`iter_attachments`, this never holds the whole attachment in
        memory: a 32 MiB attachment is streamed in ``chunk_size`` blocks, so the
        reader's extra RSS stays proportional to the block size. The header and
        declared length are checked against the record framing and source before
        the first chunk; a truncated body raises :class:`AttachmentLengthError`
        attributed to the record offset.
        """
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        offset, record_length, _index = self._resolve_attachment_target(target)
        header = self._attachment_header_at(offset, record_length)
        remaining = header.data_length
        position = header.data_offset
        while remaining > 0:
            size = min(chunk_size, remaining)
            try:
                chunk = self._read_exact_at(position, size)
            except AttachmentLengthError as exc:
                received = header.data_length - remaining + exc.available
                raise AttachmentLengthError(
                    offset, header.data_length, max(0, received), header.name
                ) from exc
            yield chunk
            position += len(chunk)
            remaining -= len(chunk)

    def attachment_digest(
        self,
        target: Union[AttachmentIndex, Attachment, int],
        algorithm: str = "sha256",
        chunk_size: int = 64 * 1024,
    ) -> str:
        """Computes a digest over one attachment's own streamed data. The digest is
        therefore bound to the selected physical record and can never be taken from
        a different same-named attachment."""
        digest = hashlib.new(algorithm)
        for chunk in self.iter_attachment_data(target, chunk_size=chunk_size):
            digest.update(chunk)
        return digest.hexdigest()

    def attachment_crc(
        self,
        target: Union[AttachmentIndex, Attachment, int],
        chunk_size: int = 64 * 1024,
    ) -> Tuple[int, int]:
        """Returns ``(saved_crc, calculated_crc)`` for the attachment at ``target``.

        The CRC32 is streamed over the record body (header fields plus data) and the
        trailing checksum is read from the record's own CRC field, mirroring the
        Go and Rust attachment readers. A saved CRC of zero means the record does
        not provide a checksum.
        """
        offset, record_length, _index = self._resolve_attachment_target(target)
        header = self._attachment_header_at(offset, record_length)
        crc = 0
        body_start = offset + _RECORD_PREFIX_SIZE
        body_end = header.crc_offset
        position = body_start
        while position < body_end:
            size = min(chunk_size, body_end - position)
            chunk = self._read_exact_at(position, size)
            crc = zlib.crc32(chunk, crc)
            position += len(chunk)
        saved = struct.unpack("<I", self._read_exact_at(header.crc_offset, 4))[0]
        return saved, crc & 0xFFFFFFFF

    def verify_attachment_crc(
        self,
        target: Union[AttachmentIndex, Attachment, int],
        chunk_size: int = 64 * 1024,
    ) -> bool:
        """Validates the attachment's trailing CRC32 when it is nonzero. Returns
        ``True`` when the record has no CRC (zero) or the checksum matches; raises
        :class:`AttachmentCrcError` otherwise."""
        offset, _record_length, _index = self._resolve_attachment_target(target)
        saved, calculated = self.attachment_crc(target, chunk_size=chunk_size)
        if saved != 0 and saved != calculated:
            raise AttachmentCrcError(expected=saved, actual=calculated, offset=offset)
        return True

    def iter_metadata(self) -> Iterator[Metadata]:
        """Iterates through metadata records in the MCAP."""
        summary = self._get_summary_lenient()
        if summary is None or (
            summary.statistics.metadata_count > len(summary.metadata_indexes)
            if summary.statistics is not None
            else len(summary.metadata_indexes) == 0
        ):
            # no usable index: walk the data section, skipping every record we do not want.
            for _offset, record in self._scan_data_section(Opcode.METADATA):
                if isinstance(record, Metadata):
                    yield record
            return
        for metadata_index in summary.metadata_indexes:
            self._stream.seek(metadata_index.offset)
            record = next(
                StreamReader(
                    self._stream,
                    skip_magic=True,
                    record_size_limit=self._record_size_limit,
                ).records
            )
            if isinstance(record, Metadata):
                yield record
            else:
                raise McapError(f"expected metadata record, got {type(record)}")


class NonSeekingReader(McapReader):
    """an McapReader for reading out of non-seekable data sources, such as a pipe or socket.

    :param stream: a file-like object for reading the source data from.
    :param validate_crcs: if ``True``, will validate chunk and data section CRC values.
    :param decoder_factories: An iterable of :py:class:`~mcap.decoder.DecoderFactory`
        instances which can provide decoding functionality to
        :py:meth:`~mcap.reader.McapReader.iter_decoded_messages`.
    :param record_size_limit: An upper bound to the size of MCAP records that this reader will
        attempt to load in bytes, defaulting to 4 GiB. If this reader encounters a record with a
        greater length, it will throw an :py:class:`~mcap.exceptions.RecordLengthLimitExceeded`
        error.  Setting to ``None`` removes the limit, but can allow corrupted MCAP files to trigger
        a `MemoryError` exception.
    """

    def __init__(
        self,
        stream: IO[bytes],
        validate_crcs: bool = False,
        decoder_factories: Iterable[DecoderFactory] = (),
        record_size_limit: Optional[int] = 4 * 2**30,
    ):
        super().__init__(decoder_factories=decoder_factories)
        self._stream_reader = StreamReader(
            stream,
            validate_crcs=validate_crcs,
            record_size_limit=record_size_limit,
        )
        self._schemas: Dict[int, Schema] = {}
        self._channels: Dict[int, Channel] = {}
        self._spent: bool = False

    def _check_spent(self):
        if self._spent:
            raise RuntimeError(
                "cannot use more than one query against a non-seeking data source"
            )
        self._spent = True

    def get_header(self) -> Header:
        """Reads the Header record from the beginning of the MCAP file."""
        self._check_spent()
        header = next(self._stream_reader.records)
        if not isinstance(header, Header):
            raise McapError(
                f"expected header at beginning of MCAP file, found {type(header)}"
            )
        return header

    def iter_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        """Iterates through the messages in an MCAP.

        See :py:meth:`McapReader.iter_messages` for a description of the arguments.

        .. warning::
            setting log_time_order to True on a non-seekable stream will cause the entire content
            of the MCAP to be loaded into memory.
        """
        starting_at, ending_before = _resolve_time_range(
            start_time, end_time, starting_at, starting_after, ending_at, ending_before
        )
        if isinstance(topics, str):
            topics = [topics]
        if topics is not None:
            topics = set(topics)
        if not log_time_order:
            if reverse:
                raise ValueError("reverse is only valid with log_time_order=True")
            yield from self._iter_messages_internal(topics, starting_at, ending_before)
        else:
            messages = list(
                self._iter_messages_internal(topics, starting_at, ending_before)
            )
            messages.sort(key=lambda tup: tup[2].log_time)
            if reverse:
                # Reverse the stable sort so tied messages mirror the forward order.
                messages.reverse()
            yield from messages

    def _iter_messages_internal(
        self,
        topics: Optional[Iterable[str]] = None,
        starting_at: Optional[int] = None,
        ending_before: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        self._check_spent()
        channels = self._channels
        schemas = self._schemas
        for record in self._stream_reader.records:
            if isinstance(record, Message):
                channel = channels.get(record.channel_id)
                if channel is None:
                    raise McapError(
                        f"no channel record found with id {record.channel_id}"
                    )
                if topics is not None and channel.topic not in topics:
                    continue
                if starting_at is not None and record.log_time < starting_at:
                    continue
                if ending_before is not None and record.log_time >= ending_before:
                    continue
                if channel.schema_id == 0:
                    schema = None
                else:
                    schema = schemas[channel.schema_id]
                yield (schema, channel, record)
            elif isinstance(record, Schema):
                schemas[record.id] = record
            elif isinstance(record, Channel):
                if record.schema_id != 0 and record.schema_id not in schemas:
                    raise McapError(
                        f"no schema record found with id {record.schema_id}"
                    )
                channels[record.id] = record

    def get_summary(self) -> Optional[Summary]:
        """Returns a Summary object containing records from the (optional) summary section."""
        self._check_spent()
        return _read_summary_from_stream_reader(self._stream_reader)

    def iter_attachments(self) -> Iterator[Attachment]:
        """Iterates through attachment records in the MCAP."""
        self._check_spent()
        for record in self._stream_reader.records:
            if isinstance(record, Attachment):
                yield record

    def iter_metadata(self) -> Iterator[Metadata]:
        """Iterates through metadata records in the MCAP."""
        self._check_spent()
        for record in self._stream_reader.records:
            if isinstance(record, Metadata):
                yield record
