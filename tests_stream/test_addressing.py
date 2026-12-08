"""Every read, addressing move and delivery is journaled with real offsets."""

from streamframer import (
    BlockableStream,
    EventType,
    Journal,
    PartialStream,
    RecordReader,
    build_v1,
    build_v2,
)


def test_journal_records_reads_waits_and_delivery():
    v2 = build_v2(7, 1, b"xy")
    stream = BlockableStream(block=2)
    reader = RecordReader(stream)

    for i in range(0, len(v2), 2):
        stream.feed(v2[i:i + 2])
        result = reader.poll()
        if result.ok:
            break

    kinds = [event.kind for event in reader.journal.events]
    assert EventType.READ in kinds
    assert EventType.WAIT in kinds
    assert kinds[-1] is EventType.DELIVER

    reads = reader.journal.of(EventType.READ)
    # Read offsets are monotonic and cover exactly the bytes pulled.
    cumulative = 0
    for event in reads:
        assert event.offset == cumulative
        cumulative += event.nbytes
    assert cumulative == len(v2)

    delivered = reader.journal.of(EventType.DELIVER)[-1]
    assert delivered.record_offset == 0
    assert delivered.version == 2
    assert delivered.nbytes == len(v2)


def test_back_to_back_record_offsets_are_absolute():
    first = build_v1(1, b"a")
    second = build_v2(2, 1, b"bb")
    third = build_v1(3, b"ccc")
    frames = first + second + third
    reader = RecordReader(PartialStream(frames, block=1))

    results = []
    for _ in range(3):
        result = reader.poll()
        assert result.ok
        results.append((result.record_offset, result.version))

    assert results == [
        (0, 1),
        (len(first), 2),
        (len(first) + len(second), 1),
    ]


def test_parser_addressing_is_journaled_with_record_offsets():
    # Construct positions itself inside the record stream while parsing; every
    # tell must be journaled at the record's absolute transport offset.
    v2 = build_v2(3, 4, b"payload")
    stream = BlockableStream(block=len(v2))
    reader = RecordReader(stream)
    stream.feed(v2)
    result = reader.poll()
    assert result.ok

    tells = reader.journal.of(EventType.TELL)
    assert tells  # parser positioned itself inside the record stream
    body_start = result.record_offset
    for event in tells:
        assert event.offset >= body_start


def test_explicit_seek_is_captured_by_addressing_stream():
    from io import SEEK_SET
    from streamframer import AddressingStream

    journal = Journal()
    sub = AddressingStream(b"abcdef", journal, base_offset=100)
    sub.seek(3, SEEK_SET)
    sub.tell()
    seeks = journal.of(EventType.SEEK)
    tells = journal.of(EventType.TELL)
    assert seeks and seeks[0].offset == 103
    assert tells and tells[0].offset == 103
