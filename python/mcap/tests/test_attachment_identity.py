"""Regression tests for duplicate-named attachments at different device times.

The scenario: one MCAP contains two attachments with the same name but different
device timestamps. The earlier record is complete; the later record's body was
only partially received. A viewer that keys attachments by name can pair the
broken record with the healthy record's length/digest. These tests pin the
contract that every attachment is addressed by its own physical record:

* each record keeps its own offset, trusted length, bytes and digest;
* the same-named healthy attachment is still fetched exactly;
* the damaged attachment produces exactly one error at a stable offset,
  independent of reopen and of the source's read block size;
* message query results are unchanged by the attachment damage;
* streaming a 32 MiB attachment keeps the extra RSS well below 12 MiB.
"""

import hashlib
import json
import struct
import subprocess
import sys
import zlib
from io import BytesIO
from pathlib import Path
from typing import List, Optional, Tuple

import pytest

from mcap.data_stream import RecordBuilder
from mcap.exceptions import AttachmentLengthError, EndOfFile, McapError
from mcap.reader import AttachmentOutcome, SeekingReader
from mcap.records import (
    Attachment,
    AttachmentIndex,
    Channel,
    Chunk,
    ChunkIndex,
    DataEnd,
    Footer,
    Header,
    Message,
    Statistics,
)
from mcap.writer import MCAP0_MAGIC, CompressionType, IndexType, Writer

NAME = "device-config.bin"
EARLY_TIME = 1_700_000_000_000_000_000
LATE_TIME = EARLY_TIME + 3_600_000_000_000_000

HEALTHY_DATA = bytes((index * 31 + 7) & 0xFF for index in range(64 * 1024))
FULL_LATE_DATA = bytes((index * 17 + 3) & 0xFF for index in range(128 * 1024))
HALF_LATE_DATA = FULL_LATE_DATA[: len(FULL_LATE_DATA) // 2]

MIB = 1024 * 1024
RSS_BUDGET_MIB = 12


def _record_bytes(record) -> bytes:
    builder = RecordBuilder()
    record.write(builder)
    return bytes(builder.end())


def _payload_for(index: int, log_time: int) -> bytes:
    return f'{{"index":{index},"log_time":{log_time}}}'.encode()


def build_scenario(
    corruption: str = "none",
) -> Tuple[bytes, List[Tuple[int, int, bytes]], AttachmentIndex, AttachmentIndex]:
    """Builds the two same-named attachments plus indexed chunk messages.

    ``corruption`` is ``"none"``, ``"inner_trunc"`` (the later record is framed for
    its half body while its header still claims the full trusted length, and the
    summary/index stays valid), or ``"prefix_cut"`` (the whole file is cut inside
    the later attachment's data, destroying the tail summary).
    """
    output = bytearray(MCAP0_MAGIC)
    output += _record_bytes(Header("", "attachment-identity-test"))

    channel = Channel(
        id=1,
        topic="/device/status",
        message_encoding="json",
        metadata={},
        schema_id=0,
    )
    expected_messages: List[Tuple[int, int, bytes]] = []
    message_records = [_record_bytes(channel)]
    message_times = [
        EARLY_TIME - 10**9,
        EARLY_TIME,
        EARLY_TIME + 10**9,
        LATE_TIME - 10**9,
        LATE_TIME,
        LATE_TIME + 10**9,
    ]
    for sequence, log_time in enumerate(message_times):
        payload = _payload_for(sequence, log_time)
        message_records.append(
            _record_bytes(
                Message(
                    channel_id=1,
                    log_time=log_time,
                    data=payload,
                    publish_time=log_time,
                    sequence=sequence,
                )
            )
        )
        expected_messages.append((log_time, sequence, payload))

    chunk_body = b"".join(message_records)
    chunk_start = len(output)
    chunk = Chunk(
        compression="",
        data=chunk_body,
        message_start_time=message_times[0],
        message_end_time=message_times[-1],
        uncompressed_crc=zlib.crc32(chunk_body),
        uncompressed_size=len(chunk_body),
    )
    chunk_bytes = _record_bytes(chunk)
    output += chunk_bytes
    chunk_index = ChunkIndex(
        chunk_length=len(chunk_bytes),
        chunk_start_offset=chunk_start,
        compression="",
        compressed_size=len(chunk_body),
        message_start_time=message_times[0],
        message_end_time=message_times[-1],
        message_index_length=0,
        message_index_offsets={},
        uncompressed_size=len(chunk_body),
    )

    early_offset = len(output)
    early_record = Attachment(
        create_time=EARLY_TIME - 10**6,
        log_time=EARLY_TIME,
        name=NAME,
        media_type="application/octet-stream",
        data=HEALTHY_DATA,
    )
    early_bytes = _record_bytes(early_record)
    output += early_bytes
    early_index = AttachmentIndex(
        offset=early_offset,
        length=len(early_bytes),
        log_time=EARLY_TIME,
        create_time=EARLY_TIME - 10**6,
        data_size=len(HEALTHY_DATA),
        name=NAME,
        media_type="application/octet-stream",
    )

    late_offset = len(output)
    late_media_type = "application/octet-stream"
    if corruption == "none":
        late_bytes = _record_bytes(
            Attachment(
                create_time=LATE_TIME - 10**6,
                log_time=LATE_TIME,
                name=NAME,
                media_type=late_media_type,
                data=FULL_LATE_DATA,
            )
        )
        output += late_bytes
        late_length = len(late_bytes)
        late_data_size = len(FULL_LATE_DATA)
    elif corruption == "inner_trunc":
        # Frame the record around the half body actually received, but keep the
        # trusted full data length in the header (the index was committed with
        # the device's full size).
        truncated = Attachment(
            create_time=LATE_TIME - 10**6,
            log_time=LATE_TIME,
            name=NAME,
            media_type=late_media_type,
            data=HALF_LATE_DATA,
        )
        late_bytes = bytearray(_record_bytes(truncated))
        name_bytes = NAME.encode("utf-8")
        media_bytes = late_media_type.encode("utf-8")
        data_length_position = 9 + 16 + 4 + len(name_bytes) + 4 + len(media_bytes)
        struct.pack_into("<Q", late_bytes, data_length_position, len(FULL_LATE_DATA))
        late_bytes = bytes(late_bytes)
        output += late_bytes
        late_length = len(late_bytes)
        late_data_size = len(FULL_LATE_DATA)
    elif corruption == "prefix_cut":
        late_bytes = _record_bytes(
            Attachment(
                create_time=LATE_TIME - 10**6,
                log_time=LATE_TIME,
                name=NAME,
                media_type=late_media_type,
                data=FULL_LATE_DATA,
            )
        )
        output += late_bytes
        late_length = len(late_bytes)
        late_data_size = len(FULL_LATE_DATA)
    else:
        raise ValueError(f"unknown corruption mode {corruption!r}")

    late_index = AttachmentIndex(
        offset=late_offset,
        length=late_length,
        log_time=LATE_TIME,
        create_time=LATE_TIME - 10**6,
        data_size=late_data_size,
        name=NAME,
        media_type=late_media_type,
    )

    output += _record_bytes(DataEnd(0))

    summary_start = len(output)
    summary_builder = RecordBuilder()
    channel.write(summary_builder)
    Statistics(
        attachment_count=2,
        channel_count=1,
        channel_message_counts={1: len(expected_messages)},
        chunk_count=1,
        message_count=len(expected_messages),
        message_start_time=message_times[0],
        message_end_time=message_times[-1],
        metadata_count=0,
        schema_count=0,
    ).write(summary_builder)
    chunk_index.write(summary_builder)
    early_index.write(summary_builder)
    late_index.write(summary_builder)
    output += bytes(summary_builder.end())
    output += _record_bytes(
        Footer(
            summary_start=summary_start,
            summary_offset_start=0,
            summary_crc=0,
        )
    )
    output += MCAP0_MAGIC

    if corruption == "prefix_cut":
        name_bytes = NAME.encode("utf-8")
        media_bytes = late_media_type.encode("utf-8")
        data_start = (
            late_offset + 9 + 16 + 4 + len(name_bytes) + 4 + len(media_bytes) + 8
        )
        cut = data_start + len(FULL_LATE_DATA) // 2
        output = output[:cut]

    return bytes(output), expected_messages, early_index, late_index


class ChunkedBytesIO(BytesIO):
    """BytesIO that hands out at most ``block_size`` bytes per read while keeping
    seek/tell, simulating a source that delivers data in small blocks."""

    def __init__(self, data: bytes, block_size: int):
        super().__init__(data)
        self._block_size = block_size

    def read(self, size: Optional[int] = -1) -> bytes:
        if size is None or size < 0:
            return super().read()
        return super().read(min(size, self._block_size))


def _message_tuples(data: bytes, **kwargs) -> List[Tuple[int, int, bytes]]:
    reader = SeekingReader(BytesIO(data))
    return [
        (message.log_time, message.sequence, message.data)
        for _schema, _channel, message in reader.iter_messages(**kwargs)
    ]


def test_healthy_duplicate_named_attachments_are_distinct_records():
    data, _expected, early_index, late_index = build_scenario("none")
    reader = SeekingReader(BytesIO(data))

    summary = reader.get_summary()
    assert summary is not None
    assert [index.offset for index in summary.attachment_indexes] == [
        early_index.offset,
        late_index.offset,
    ]
    assert summary.attachment_indexes[0].log_time == EARLY_TIME
    assert summary.attachment_indexes[1].log_time == LATE_TIME

    outcomes = list(SeekingReader(BytesIO(data)).iter_attachment_outcomes())
    assert len(outcomes) == 2
    early_outcome, late_outcome = outcomes
    assert isinstance(early_outcome, AttachmentOutcome)
    assert early_outcome.offset == early_index.offset
    assert late_outcome.offset == late_index.offset
    assert early_outcome.error is None and late_outcome.error is None

    early = early_outcome.attachment
    late = late_outcome.attachment
    assert isinstance(early, Attachment) and isinstance(late, Attachment)
    assert early.name == late.name == NAME
    assert early.log_time == EARLY_TIME and late.log_time == LATE_TIME
    assert early.offset == early_index.offset
    assert late.offset == late_index.offset
    assert early.record_length == early_index.length
    assert late.record_length == late_index.length
    assert early.data_length == len(HEALTHY_DATA)
    assert late.data_length == len(FULL_LATE_DATA)
    assert early.data == HEALTHY_DATA
    assert late.data == FULL_LATE_DATA
    assert early.digest() == hashlib.sha256(HEALTHY_DATA).hexdigest()
    assert late.digest() == hashlib.sha256(FULL_LATE_DATA).hexdigest()

    # Streaming digests and CRCs are computed from each record's own byte range.
    streaming = SeekingReader(BytesIO(data))
    assert (
        streaming.attachment_digest(early_index)
        == hashlib.sha256(HEALTHY_DATA).hexdigest()
    )
    assert (
        streaming.attachment_digest(late_index)
        == hashlib.sha256(FULL_LATE_DATA).hexdigest()
    )
    assert streaming.verify_attachment_crc(early_index) is True
    assert streaming.verify_attachment_crc(late_index) is True
    saved_early, calculated_early = streaming.attachment_crc(early_index)
    assert saved_early == calculated_early != 0

    # A name alone is not a unique identity; name + offset fetches the right one.
    selector = SeekingReader(BytesIO(data))
    with pytest.raises(McapError, match="multiple attachments named"):
        selector.get_attachment(NAME)
    fetched_early = selector.get_attachment(NAME, offset=early_index.offset)
    fetched_late = selector.get_attachment(NAME, offset=late_index.offset)
    assert fetched_early.data == HEALTHY_DATA and fetched_early.log_time == EARLY_TIME
    assert fetched_late.data == FULL_LATE_DATA and fetched_late.log_time == LATE_TIME
    assert SeekingReader(BytesIO(data)).get_attachment(
        offset=early_index.offset
    ).data == (HEALTHY_DATA)

    # The plain iterator also stamps physical identity and keeps file order.
    iterated = list(SeekingReader(BytesIO(data)).iter_attachments())
    assert [attachment.offset for attachment in iterated] == [
        early_index.offset,
        late_index.offset,
    ]
    assert [attachment.data for attachment in iterated] == [
        HEALTHY_DATA,
        FULL_LATE_DATA,
    ]


@pytest.mark.parametrize("corruption", ["inner_trunc", "prefix_cut"])
def test_truncated_later_attachment_leaves_one_stable_positioned_error(corruption):
    data, _expected, early_index, late_index = build_scenario(corruption)

    def outcomes_for(stream_data: bytes) -> List[AttachmentOutcome]:
        return list(SeekingReader(BytesIO(stream_data)).iter_attachment_outcomes())

    outcomes = outcomes_for(data)
    assert len(outcomes) == 2
    early_outcome, late_outcome = outcomes

    # The earlier same-named healthy record is still accurately retrieved.
    assert early_outcome.attachment is not None
    assert early_outcome.error is None
    assert early_outcome.offset == early_index.offset
    assert early_outcome.attachment.data == HEALTHY_DATA
    assert early_outcome.attachment.digest() == hashlib.sha256(HEALTHY_DATA).hexdigest()

    # The later bad record has exactly one error, anchored at its own offset.
    assert late_outcome.attachment is None
    assert isinstance(late_outcome.error, (EndOfFile, McapError))
    assert getattr(late_outcome.error, "offset", None) == late_index.offset
    assert late_outcome.offset == late_index.offset
    assert isinstance(late_outcome.error, AttachmentLengthError) or isinstance(
        late_outcome.error, EndOfFile
    )
    first_error_type = type(late_outcome.error).__name__

    # Reopening yields the same stable error type and position.
    reopened = outcomes_for(data)
    reopened_late_error = reopened[1].error
    assert type(reopened_late_error).__name__ == first_error_type
    assert getattr(reopened_late_error, "offset", None) == late_index.offset
    assert reopened[0].attachment is not None
    assert reopened[0].attachment.digest() == hashlib.sha256(HEALTHY_DATA).hexdigest()

    # Small read blocks must not move or duplicate the error.
    block_size = 4096 if corruption == "prefix_cut" else 1
    chunked_outcomes = list(
        SeekingReader(ChunkedBytesIO(data, block_size)).iter_attachment_outcomes()
    )
    assert [outcome.offset for outcome in chunked_outcomes] == [
        early_index.offset,
        late_index.offset,
    ]
    chunked_error = chunked_outcomes[1].error
    assert type(chunked_error).__name__ == first_error_type
    assert getattr(chunked_error, "offset", None) == late_index.offset
    assert chunked_outcomes[0].attachment is not None
    assert chunked_outcomes[0].attachment.data == HEALTHY_DATA

    # The ordinary iterator yields the healthy record first and then raises the
    # attributed error for the bad record only.
    reader = SeekingReader(BytesIO(data))
    seen: List[Attachment] = []
    with pytest.raises((EndOfFile, McapError)) as exc_info:
        for attachment in reader.iter_attachments():
            seen.append(attachment)
    assert [attachment.offset for attachment in seen] == [early_index.offset]
    assert seen[0].data == HEALTHY_DATA
    assert getattr(exc_info.value, "offset", None) == late_index.offset

    # Streaming the bad record's own range fails at its length; streaming the
    # healthy same-named record still succeeds on a fresh reader.
    streaming_reader = SeekingReader(BytesIO(data))
    with pytest.raises((AttachmentLengthError, EndOfFile, McapError)):
        streaming_reader.attachment_digest(late_index)
    healthy_reader = SeekingReader(BytesIO(data))
    assert healthy_reader.attachment_digest(early_index) == (
        hashlib.sha256(HEALTHY_DATA).hexdigest()
    )


def test_message_query_results_do_not_drift_when_attachment_is_corrupt():
    good, expected, _early, _late = build_scenario("none")
    bad, _expected_bad, _early_bad, _late_bad = build_scenario("inner_trunc")

    assert _message_tuples(good) == expected
    assert _message_tuples(bad) == expected
    assert _message_tuples(bad, log_time_order=False) == expected

    window = {"starting_at": EARLY_TIME + 10**9, "ending_before": LATE_TIME + 10**9}
    assert _message_tuples(good, **window) == [
        item for item in expected if EARLY_TIME + 10**9 <= item[0] < LATE_TIME + 10**9
    ]
    assert _message_tuples(bad, **window) == _message_tuples(good, **window)


_RSS_CHILD = """
import json, resource, sys
sys.path.insert(0, sys.argv[3])
from mcap.reader import SeekingReader

path, mode = sys.argv[1], sys.argv[2]
with open(path, "rb") as stream:
    reader = SeekingReader(stream)
    summary = reader.get_summary()
    big_index = next(i for i in summary.attachment_indexes if i.data_size == 32 * 1024 * 1024)
    digest = ""
    if mode == "stream":
        digest = reader.attachment_digest(big_index, algorithm="sha256", chunk_size=64 * 1024)
rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
if sys.platform == "darwin":
    rss_bytes = rss
else:
    rss_bytes = rss * 1024
print(json.dumps({"rss_bytes": rss_bytes, "digest": digest}))
"""


@pytest.mark.skipif(
    sys.platform == "win32", reason="RSS probe uses the resource module"
)
def test_streaming_32mib_attachment_keeps_extra_rss_under_12mib(tmp_path: Path):
    big_size = 32 * MIB
    block = bytes((index * 31 + 7) & 0xFF for index in range(1024 * 1024))
    big_data = (block * (big_size // len(block) + 1))[:big_size]
    expected_digest = hashlib.sha256(big_data).hexdigest()

    mcap_path = tmp_path / "duplicate-32mib.mcap"
    with open(mcap_path, "wb") as output:
        writer = Writer(
            output,
            index_types=IndexType.ALL,
            use_chunking=True,
            compression=CompressionType.NONE,
        )
        writer.start()
        channel_id = writer.register_channel("/device/cal", "raw", 0)
        for sequence in range(4):
            writer.add_message(
                channel_id,
                EARLY_TIME + sequence,
                b"status" * 16,
                EARLY_TIME + sequence,
                sequence,
            )
        # Earlier healthy record carries the 32 MiB body; the later same-named
        # record is small and belongs to a later device time.
        writer.add_attachment(
            EARLY_TIME - 10**6,
            EARLY_TIME,
            NAME,
            "application/octet-stream",
            big_data,
        )
        writer.add_attachment(
            LATE_TIME - 10**6,
            LATE_TIME,
            NAME,
            "application/octet-stream",
            b"later-small-record",
        )
        writer.finish()

    package_root = str(Path(__file__).resolve().parents[1])

    def run_child(mode: str) -> dict:
        completed = subprocess.run(
            [sys.executable, "-c", _RSS_CHILD, str(mcap_path), mode, package_root],
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
        )
        return json.loads(completed.stdout.strip().splitlines()[-1])

    baseline = run_child("index_only")
    streamed = run_child("stream")
    assert streamed["digest"] == expected_digest
    extra_rss = streamed["rss_bytes"] - baseline["rss_bytes"]
    assert extra_rss < RSS_BUDGET_MIB * MIB, (
        f"streaming a 32 MiB attachment added {extra_rss / MIB:.2f} MiB peak RSS, "
        f"budget is {RSS_BUDGET_MIB} MiB "
        f"(baseline={baseline['rss_bytes'] / MIB:.2f} MiB, "
        f"stream={streamed['rss_bytes'] / MIB:.2f} MiB)"
    )
