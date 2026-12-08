"""End-to-end socket-style delivery with blocking reads and fragmentation."""

import pytest

from streamframer import (
    BlockableStream,
    EventType,
    RecordReader,
    build_v1,
    build_v2,
)


def test_mixed_generations_delivered_in_order_under_fragmentation():
    frames = [
        build_v1(1, b"one"),
        build_v2(10, 2, b"two"),
        build_v1(3, b"three"),
        build_v2(11, 4, b"four"),
    ]
    wire = b"".join(frames)
    stream = BlockableStream(block=1)
    reader = RecordReader(stream)

    delivered = []
    waits = 0
    for index in range(0, len(wire), 1):
        stream.feed(wire[index:index + 1])
        result = reader.poll()
        if result.waiting:
            waits += 1
        elif result.ok:
            delivered.append((result.version, result.value["payload"]))
        else:
            pytest.fail(f"unexpected rejection: {result.reason}")

    assert waits > 0  # short reads genuinely happened
    assert delivered == [
        (1, b"one"),
        (2, b"two"),
        (1, b"three"),
        (2, b"four"),
    ]


def test_blocking_read_before_any_data_returns_wait_not_error():
    stream = BlockableStream(block=1)
    reader = RecordReader(stream)
    result = reader.poll()
    assert result.waiting
    assert result.reason is None
    assert reader.buffered == 0


def test_wait_then_cross_generation_resume():
    v1 = build_v1(5, b"a")
    v2 = build_v2(99, 6, b"b")
    stream = BlockableStream(block=2)
    reader = RecordReader(stream)

    # Half of the V1 frame arrives; reader waits and must not switch formats.
    stream.feed(v1[:3])
    assert reader.poll().waiting
    stream.feed(v1[3:])
    first = reader.poll()
    assert first.ok and first.version == 1

    # Then the V2 frame dribbles in a few bytes at a time.
    for i in range(0, len(v2), 2):
        stream.feed(v2[i:i + 2])
        result = reader.poll()
        if result.ok:
            break
        assert result.waiting
    assert result.ok
    assert result.version == 2
    assert result.value["seq"] == 99


def test_eof_while_blocking_then_more_data_still_delivers():
    # A spurious "nothing ready" must be distinguishable from real EOF: after
    # blocking, feeding the rest of the record still completes it.
    v2 = build_v2(7, 1, b"z")
    stream = BlockableStream(block=1)
    reader = RecordReader(stream)
    for byte in v2[:-1]:
        stream.feed(bytes((byte,)))
        assert reader.poll().waiting
    stream.feed(v2[-1:])
    result = reader.poll()
    assert result.ok
    assert result.value["payload"] == b"z"


def test_journal_tells_a_coherent_story():
    v2 = build_v2(3, 1, b"j")
    stream = BlockableStream(block=2)
    reader = RecordReader(stream)
    stream.feed(v2)
    result = reader.poll()
    assert result.ok

    kinds = [event.kind for event in reader.journal.events]
    assert EventType.READ in kinds
    assert EventType.DELIVER in kinds
    # V2 addressing (the Pointer re-read) is observable.
    assert EventType.TELL in kinds and EventType.SEEK in kinds
    # Reads and the final delivery are ordered and consistently offset.
    delivered = reader.journal.of(EventType.DELIVER)[-1]
    assert delivered.record_offset == 0
    assert delivered.version == 2
