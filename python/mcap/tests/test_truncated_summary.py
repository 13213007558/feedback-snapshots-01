"""Tests for reading files whose summary section was lost or partially written.

A crash during the final flush can leave:
- a fully intact data section followed by a partial summary and no footer/magic, or
- a summary whose chunk-index list stops partway through (the footer still present).

In both cases a sequential (forward) read and a time-window (random) read must return the same
messages, and the reader must not advertise whole-file random access when its indexes only cover
a prefix. A file that legitimately has no summary still reads sequentially.
"""

import struct
from io import BytesIO
from typing import List, Tuple

import pytest

from mcap.exceptions import EndOfFile
from mcap.opcode import Opcode
from mcap.reader import NonSeekingReader, SeekingReader
from mcap.stream_reader import MAGIC_SIZE
from mcap.writer import CompressionType, IndexType, Writer

FOOTER_RECORD_SIZE = 9 + 20
MESSAGE_TIMES = list(range(60))
_RECORD_PREFIX = struct.Struct("<BQ")


def _write_multi_chunk() -> bytes:
    out = BytesIO()
    writer = Writer(
        out,
        index_types=IndexType.ALL,
        use_statistics=True,
        use_chunking=True,
        compression=CompressionType.NONE,
        chunk_size=2000,
    )
    writer.start()
    schema = writer.register_schema("s", "jsonschema", b"{}")
    channel = writer.register_channel("/a", "json", schema)
    for i in MESSAGE_TIMES:
        log_time = i * 10
        writer.add_message(channel, log_time, b"x" * 100, log_time, i)
    writer.finish()
    return out.getvalue()


def _footer_and_summary(data: bytes) -> Tuple[int, int, int]:
    footer_pos = len(data) - MAGIC_SIZE - FOOTER_RECORD_SIZE
    summary_start, summary_offset_start, _crc = struct.unpack(
        "<QQI", data[footer_pos + 9 : footer_pos + 9 + 20]
    )
    return footer_pos, summary_start, summary_offset_start


def _summary_record_bounds(
    data: bytes, summary_start: int, summary_offset_start: int
) -> List[Tuple[int, int, int]]:
    bounds = []
    offset = summary_start
    while offset < summary_offset_start:
        opcode, length = _RECORD_PREFIX.unpack(data[offset : offset + 9])
        end = offset + 9 + length
        bounds.append((opcode, offset, end))
        offset = end
    return bounds


def _cut_at_data_end(data: bytes) -> bytes:
    """Everything up to and including the DataEnd record: a complete data section, no summary."""
    _, summary_start, _ = _footer_and_summary(data)
    return bytes(data[:summary_start])


def _cut_inside_summary_no_footer(data: bytes) -> bytes:
    """A prefix of complete chunk indexes, then nothing (no summary offsets or footer)."""
    _, summary_start, summary_offset_start = _footer_and_summary(data)
    bounds = _summary_record_bounds(data, summary_start, summary_offset_start)
    chunk_indexes = [b for b in bounds if b[0] == int(Opcode.CHUNK_INDEX)]
    keep = chunk_indexes[len(chunk_indexes) // 2 - 1]
    return bytes(data[: keep[2]])


def _cut_mid_summary_record(data: bytes) -> bytes:
    """A cut in the middle of a chunk-index record, with the original footer re-attached.

    The footer still points at the summary start, so the reader enters the summary reader and
    recovers the complete records before the cut, flagging the summary as truncated.
    """
    footer_pos, summary_start, summary_offset_start = _footer_and_summary(data)
    bounds = _summary_record_bounds(data, summary_start, summary_offset_start)
    chunk_indexes = [b for b in bounds if b[0] == int(Opcode.CHUNK_INDEX)]
    target = chunk_indexes[len(chunk_indexes) // 2]
    cut = (target[1] + target[2]) // 2
    footer_blob = data[footer_pos:]
    return bytes(data[:cut]) + footer_blob


def _log_times(reader: SeekingReader, **kwargs) -> List[int]:
    return [m.log_time for _, _, m in reader.iter_messages(**kwargs)]


def test_unindexed_file_still_reads_sequentially():
    # A legal file whose summary carries no chunk indexes must remain readable end to end.
    out = BytesIO()
    writer = Writer(
        out,
        index_types=IndexType.NONE,
        use_statistics=False,
        use_chunking=True,
        compression=CompressionType.NONE,
    )
    writer.start()
    schema = writer.register_schema("s", "jsonschema", b"{}")
    channel = writer.register_channel("/a", "json", schema)
    for i in range(5):
        writer.add_message(channel, i, b"m", i, i)
    writer.finish()
    data = out.getvalue()

    summary = SeekingReader(BytesIO(data)).get_summary()
    assert summary is not None and summary.chunk_indexes == []
    assert _log_times(SeekingReader(BytesIO(data))) == [0, 1, 2, 3, 4]


@pytest.mark.parametrize(
    "cut",
    [
        _cut_at_data_end,
        _cut_inside_summary_no_footer,
        _cut_mid_summary_record,
    ],
)
def test_sequential_and_windowed_reads_agree(cut):
    full = _write_multi_chunk()
    truncated = cut(full)

    full_times = _log_times(SeekingReader(BytesIO(full)))
    reader = SeekingReader(BytesIO(truncated))
    sequential = _log_times(reader)

    # The data section survived, so the forward scan reaches every message.
    assert sequential == full_times

    # A narrow time window through the same reader returns exactly the in-range messages,
    # matching a filter over the sequential read rather than the partial index.
    window_reader = SeekingReader(BytesIO(truncated))
    window = _log_times(window_reader, starting_at=200, ending_before=400)
    assert window == [t for t in sequential if 200 <= t < 400]
    assert window == [t for t in full_times if 200 <= t < 400]


def test_missing_footer_reports_no_summary_but_reads():
    truncated = _cut_at_data_end(_write_multi_chunk())
    reader = SeekingReader(BytesIO(truncated))
    # No footer means there is no discoverable summary, not a hard failure.
    assert reader.get_summary() is None
    assert len(_log_times(reader)) == len(MESSAGE_TIMES)


def test_partial_summary_is_flagged_and_scoped():
    truncated = _cut_mid_summary_record(_write_multi_chunk())
    reader = SeekingReader(BytesIO(truncated))
    summary = reader.get_summary()
    assert summary is not None
    assert summary.truncated is True
    assert summary.indexes_complete is False
    # Only a prefix of the chunk indexes survived, so the confirmed range ends before the end.
    readable_range = summary.readable_message_time_range
    full = _write_multi_chunk()
    full_summary = SeekingReader(BytesIO(full)).get_summary()
    assert readable_range is not None
    assert readable_range[0] == full_summary.readable_message_time_range[0]
    assert readable_range[1] < full_summary.readable_message_time_range[1]
    # Despite the partial, untrusted index, a full read still reaches every message via scanning.
    assert len(_log_times(SeekingReader(BytesIO(truncated)))) == len(MESSAGE_TIMES)


def test_complete_summary_is_not_flagged_truncated():
    full = _write_multi_chunk()
    summary = SeekingReader(BytesIO(full)).get_summary()
    assert summary is not None
    assert summary.truncated is False
    assert summary.indexes_complete is True


def test_unchunked_summary_is_complete_without_chunk_indexes():
    out = BytesIO()
    writer = Writer(out, use_chunking=False)
    writer.start()
    channel = writer.register_channel("/t", "raw", 0)
    writer.add_message(channel, 1, b"abc", 1)
    writer.finish()
    data = out.getvalue()
    summary = SeekingReader(BytesIO(data)).get_summary()
    assert summary is not None
    assert summary.chunk_indexes == []
    assert summary.truncated is False
    assert summary.indexes_complete is True
    assert len(_log_times(SeekingReader(BytesIO(data)))) == 1


def test_non_seeking_reader_still_requires_a_footer():
    # A forward-only stream cannot recover from a missing tail: there is no way to know the
    # stream simply paused versus ended, so it keeps raising rather than silently stopping.
    truncated = _cut_at_data_end(_write_multi_chunk())
    with pytest.raises(EndOfFile):
        list(NonSeekingReader(BytesIO(truncated)).iter_messages())


def test_truncation_inside_data_section_keeps_complete_records():
    # Cutting the data section itself loses the cut record and everything after it, but the
    # complete records before the cut still come back (both read paths agree).
    full = _write_multi_chunk()
    _, summary_start, _ = _footer_and_summary(full)
    cut = summary_start // 2
    truncated = bytes(full[:cut])
    times = _log_times(SeekingReader(BytesIO(truncated)))
    window = _log_times(
        SeekingReader(BytesIO(truncated)), starting_at=0, ending_before=10_000
    )
    assert 0 < len(times) < len(MESSAGE_TIMES)
    assert window == times
