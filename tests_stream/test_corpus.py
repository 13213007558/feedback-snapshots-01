"""The small, shared-prefix corpus and its required dispositions.

Three shapes over the same prefix:
  1. a healthy legacy V1 record,
  2. a healthy current V2 record,
  3. a V2 record whose end-of-record confirmation (CRC) never fully arrives.

Shape 3 is the dangerous one: its buffered bytes are a perfectly valid V1
record to the legacy parser.  The reader must keep waiting while the transport
is open and must reject it as incomplete once the transport ends - it must
never deliver shape 3 through the compatibility branch.
"""

import pytest

from streamframer import (
    BlockableStream,
    EventType,
    Reason,
    RecordReader,
    Status,
    build_v1,
    build_v2,
)


def _drain_blocking(reader, stream, chunks):
    """Feed chunks one at a time, collecting every non-waiting disposition."""

    results = []
    for chunk in chunks:
        stream.feed(chunk)
        disposition = reader.poll()
        if disposition.status is not Status.WAIT:
            results.append(disposition)
    return results


@pytest.fixture
def corpus():
    v1 = build_v1(kind=9, payload=b"legacy-msg")
    v2 = build_v2(sequence=4242, kind=7, payload=b"current-msg")
    return {
        "v1": v1,
        "v2": v2,
        "v2_missing_crc": v2[:-2],
    }


def test_healthy_v1_delivers(corpus):
    stream = BlockableStream(block=3)
    reader = RecordReader(stream)
    stream.feed(corpus["v1"])
    result = reader.poll()
    assert result.ok
    assert result.version == 1
    assert result.value["payload"] == b"legacy-msg"
    assert result.value["kind"] == 9
    assert result.record_offset == 0


def test_healthy_v2_delivers_with_confirmation(corpus):
    stream = BlockableStream(block=3)
    reader = RecordReader(stream)
    stream.feed(corpus["v2"])
    result = reader.poll()
    assert result.ok
    assert result.version == 2
    assert result.value["seq"] == 4242
    assert result.value["payload"] == b"current-msg"


def test_truncated_v2_waits_then_rejects_never_legacy(corpus):
    stream = BlockableStream(block=1)
    reader = RecordReader(stream)

    seen = set()
    for byte in corpus["v2_missing_crc"]:
        stream.feed(bytes((byte,)))
        disposition = reader.poll()
        seen.add(disposition.status)
        assert disposition.status is Status.WAIT
        # No record may be delivered while the frame is incomplete.
        assert not reader.journal.of(EventType.DELIVER)

    # Transport ends while the confirmation is short.
    stream.close_eof()
    result = reader.poll()
    assert result.rejected
    assert result.reason is Reason.INCOMPLETE_AT_EOF
    assert result.record_offset == 0

    # Nothing was ever delivered, in particular not via the V1 branch.
    assert reader.journal.events
    assert not reader.journal.of(EventType.DELIVER)


def test_remaining_bytes_resume_same_record(corpus):
    """Once the rest of a waited-on record arrives it is delivered, not lost."""

    stream = BlockableStream(block=1)
    reader = RecordReader(stream)
    for byte in corpus["v2_missing_crc"]:
        stream.feed(bytes((byte,)))
        assert reader.poll().waiting

    stream.feed(corpus["v2"][-2:])
    result = reader.poll()
    assert result.ok
    assert result.version == 2
    assert result.value["seq"] == 4242
    assert result.value["payload"] == b"current-msg"


def test_legacy_parser_actually_accepts_truncation(corpus):
    """Documents the ambiguity: without framing this *is* a valid V1 body."""

    from streamframer import HEADER_SIZE, v1_body

    truncated = corpus["v2_missing_crc"]
    body = truncated[HEADER_SIZE:]
    parsed = v1_body.parse(body, body_length=len(body))
    assert parsed.payload  # The legacy branch would return garbage success.
