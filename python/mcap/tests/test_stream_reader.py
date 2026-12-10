from io import BytesIO
from typing import List

import pytest

from mcap.exceptions import EndOfFile, NeedMoreData, TruncatedFile, TruncatedRecord
from mcap.opcode import Opcode
from mcap.records import Chunk, Message
from mcap.stream_reader import StreamReader, breakup_chunk
from mcap.writer import CompressionType, IndexType, Writer


def test_breakup_chunk_raises_on_truncated_last_record():
    output = BytesIO()
    writer = Writer(output, compression=CompressionType.NONE)
    writer.start()
    channel_id = writer.register_channel(
        topic="/t", message_encoding="raw", schema_id=0
    )
    writer.add_message(channel_id, log_time=1, data=b"first", publish_time=1)
    writer.add_message(channel_id, log_time=2, data=b"second", publish_time=2)
    writer.finish()
    output.seek(0)
    records = StreamReader(output, emit_chunks=True).records
    chunk = next(r for r in records if isinstance(r, Chunk))
    messages = [r for r in breakup_chunk(chunk) if isinstance(r, Message)]
    assert [m.data for m in messages] == [b"first", b"second"]

    # Cut the chunk a few bytes into the last message's payload.
    chunk.data = chunk.data[:-3]
    chunk.uncompressed_size = len(chunk.data)
    with pytest.raises(EndOfFile):
        breakup_chunk(chunk)


def _build_stream(chunked: bool = False) -> bytes:
    """A small MCAP with a leading metadata record, followed by messages."""
    output = BytesIO()
    writer = Writer(
        output,
        compression=CompressionType.NONE,
        use_chunking=chunked,
        index_types=IndexType.ALL,
    )
    writer.start(profile="device", library="test")
    writer.add_metadata("device", {"serial": "abc", "model": "x"})
    channel_id = writer.register_channel(topic="/t", message_encoding="raw", schema_id=0)
    for i in range(6):
        writer.add_message(channel_id, log_time=i, data=b"MSG%02d" % i, publish_time=i)
    writer.finish()
    return output.getvalue()


class _Segmented:
    """A non-seekable source that returns at most ``segment`` bytes per read and then reports
    the end of input, mimicking a pipe written in fixed-size chunks."""

    def __init__(self, data: bytes, segment: int):
        self._data = data
        self._pos = 0
        self._segment = segment

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self._segment
        size = min(size, self._segment, len(self._data) - self._pos)
        if size <= 0:
            return b""
        chunk = self._data[self._pos : self._pos + size]
        self._pos += size
        return chunk

    def seekable(self) -> bool:
        return False


def _types(records) -> List[str]:
    return [type(record).__name__ for record in records]


@pytest.mark.parametrize("chunked", [False, True])
@pytest.mark.parametrize("segment", [1, 3, 7, 8, 9, 13, 64, 1000])
def test_segmented_reads_match_a_single_buffer(chunked: bool, segment: int):
    """How the bytes are split must not change which records are read.

    A short read means "the rest has not arrived yet", not "the stream ended", so every
    segment size must yield exactly the same records as one whole buffer.
    """
    data = _build_stream(chunked=chunked)
    expected = _types(list(StreamReader(BytesIO(data)).records))
    actual = _types(list(StreamReader(_Segmented(data, segment)).records))
    assert actual == expected


def test_truncated_in_record_raises_truncated_record_after_confirmed_metadata():
    data = _build_stream()
    # Cut a few bytes into the last message's payload.
    cut = data.rfind(b"MSG05") + 2
    records = []
    with pytest.raises(TruncatedRecord) as excinfo:
        for record in StreamReader(BytesIO(data[:cut])).records:
            records.append(record)
    # The complete metadata record and the earlier messages are still delivered.
    names = _types(records)
    assert "Metadata" in names
    assert names[-1] == "Message"
    assert excinfo.value.opcode == int(Opcode.MESSAGE)
    assert excinfo.value.offset is not None
    assert excinfo.value.declared is not None
    assert excinfo.value.available is not None
    assert excinfo.value.available < excinfo.value.declared


def test_truncated_at_record_boundary_raises_truncated_file():
    data = _build_stream()
    # Cut exactly at the start of the DataEnd record, so the data ends on a record boundary
    # but the Footer and trailing magic never arrive.
    offset = 8
    while offset < len(data):
        opcode = data[offset]
        length = int.from_bytes(data[offset + 1 : offset + 9], "little")
        if opcode == int(Opcode.DATA_END):
            break
        offset += 9 + length
    with pytest.raises(TruncatedFile):
        list(StreamReader(BytesIO(data[:offset])).records)


def test_truncated_inside_footer_magic_raises_truncated_file():
    data = _build_stream()
    with pytest.raises(TruncatedFile):
        list(StreamReader(BytesIO(data[:-4])).records)


def test_short_read_does_not_end_the_stream_but_eof_does():
    """A source that returns fewer bytes than asked but keeps going is not a truncation."""
    data = _build_stream()
    reader = StreamReader(_Segmented(data, 5))
    assert _types(list(reader.records)) == _types(list(StreamReader(BytesIO(data)).records))


class _NonBlockingPipe:
    """A non-seekable source that raises BlockingIOError once the offered bytes run out,
    then serves more after :meth:`offer` is called."""

    def __init__(self) -> None:
        self._chunks: List[bytes] = []
        self._buffer = b""

    def offer(self, data: bytes) -> None:
        self._chunks.append(data)

    def read(self, size: int = -1) -> bytes:
        if not self._buffer:
            if not self._chunks:
                raise BlockingIOError()
            self._buffer = self._chunks.pop(0)
        if size is None or size < 0:
            size = len(self._buffer)
        out, self._buffer = self._buffer[:size], self._buffer[size:]
        return out

    def seekable(self) -> bool:
        return False


def test_next_record_reports_need_more_data_and_resumes():
    data = _build_stream()
    source = _NonBlockingPipe()
    points = [0, 8, 40, 70, 120, len(data)]
    for start, end in zip(points, points[1:]):
        source.offer(data[start:end])
    reader = StreamReader(source)

    seen: List[str] = []
    offered = 0
    while True:
        try:
            record = reader.next_record()
        except NeedMoreData:
            # Bytes of the record in progress are kept, so offering the next slice and calling
            # again resumes without duplication or loss.
            source.offer(data[points[offered + 1] : points[offered + 2]])
            offered += 1
            continue
        if record is None:
            break
        seen.append(type(record).__name__)
    assert seen == _types(list(StreamReader(BytesIO(data)).records))
