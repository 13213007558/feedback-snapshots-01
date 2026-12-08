"""Rejected records are attributed to a precise offset and reason.

A malformed frame must not poison the stream: the reader uses the declared
length to advance exactly past it, so the following healthy record still
parses.  Unknown prefixes resync a single byte at a time.
"""


from streamframer import (
    EventType,
    PartialStream,
    Reason,
    RecordReader,
    Status,
    VERSION_V1,
    VERSION_V2,
    build_v1,
    build_v2,
)


def poll_all(reader, max_polls=1000):
    out = []
    for _ in range(max_polls):
        d = reader.poll()
        if d.status is Status.WAIT:
            break
        out.append(d)
    return out


def test_bad_crc_is_rejected_and_reported_at_record_offset():
    good = build_v2(1, 3, b"abc")
    corrupted = good[:-1] + bytes((good[-1] ^ 0xFF,))
    reader = RecordReader(PartialStream(corrupted, block=2))
    result = reader.poll()
    assert result.rejected
    assert result.reason is Reason.CRC_MISMATCH
    assert result.record_offset == 0
    assert result.version == VERSION_V2


def test_rejected_frame_resyncs_to_following_record():
    first = build_v2(1, 3, b"abc")
    first_bad = first[:-1] + bytes((first[-1] ^ 0xFF,))
    second = build_v1(5, b"ok")
    stream = PartialStream(first_bad + second, block=4)
    reader = RecordReader(stream)

    rejected = reader.poll()
    assert rejected.rejected
    assert rejected.reason is Reason.CRC_MISMATCH

    delivered = reader.poll()
    assert delivered.ok
    assert delivered.version == VERSION_V1
    assert delivered.record_offset == len(first_bad)
    assert delivered.value["payload"] == b"ok"


def test_unknown_version_rejected_but_stream_continues():
    bad = b"\xA5\x5A\x07\x00\x02\x11\x22"  # version 7, length 2, 2 body bytes
    assert len(bad) == 5 + 2
    good = build_v1(1, b"z")
    reader = RecordReader(PartialStream(bad + good, block=3))

    rejected = reader.poll()
    assert rejected.rejected
    assert rejected.reason is Reason.UNKNOWN_VERSION
    assert rejected.record_offset == 0

    delivered = reader.poll()
    assert delivered.ok
    assert delivered.record_offset == len(bad)

def test_length_below_minimum_rejected():
    # V2 body must hold seq+kind+crc (7 bytes); declare length 1 instead.
    bad = b"\xA5\x5A\x02\x00\x01\x09"
    good = build_v2(9, 1, b"x")
    reader = RecordReader(PartialStream(bad + good, block=2))
    rejected = reader.poll()
    assert rejected.rejected
    assert rejected.reason is Reason.LENGTH_TOO_SMALL
    assert rejected.record_offset == 0
    assert reader.poll().ok


def test_oversized_payload_rejected():
    huge = 5000
    body = bytes(huge)
    bad = (b"\xA5\x5A\x01" + huge.to_bytes(2, "big") + body)
    reader = RecordReader(PartialStream(bad, block=1024))
    rejected = reader.poll()
    assert rejected.rejected
    assert rejected.reason is Reason.PAYLOAD_TOO_LARGE


def test_oversized_header_does_not_buffer_declared_length():
    # The declared length itself is untrusted: the reader must reject the
    # header without pulling the giant body and then resync to a real record.
    huge = 4000
    good = build_v2(3, 1, b"recovered")
    # Only the 5-byte header plus the next good frame are on the wire; the
    # 4000 advertised body bytes never exist.
    stream = PartialStream(
        b"\xA5\x5A\x01" + huge.to_bytes(2, "big") + good, block=64)
    reader = RecordReader(stream, max_payload=1024)

    rejected = reader.poll()
    assert rejected.rejected
    assert rejected.reason is Reason.PAYLOAD_TOO_LARGE
    # Only the single bogus header byte was skipped, not the advertised body.
    assert reader.stream_offset == 1

    # The remaining four oversized-header bytes resync one at a time as bad
    # magic; the reader never blocks waiting for the 4000 advertised bytes.
    for expected_offset in range(1, 5):
        resync = reader.poll()
        assert resync.rejected
        assert resync.reason is Reason.BAD_MAGIC
        assert resync.record_offset == expected_offset

    delivered = reader.poll()
    assert delivered.ok
    assert delivered.value["payload"] == b"recovered"
    assert delivered.record_offset == 5


def test_garbage_prefix_resyncs_one_byte_then_recovers():
    good = build_v1(2, b"q")
    stream = PartialStream(b"\x00\x11" + good, block=2)
    reader = RecordReader(stream)

    first = reader.poll()
    assert first.rejected
    assert first.reason is Reason.BAD_MAGIC
    assert first.record_offset == 0

    second = reader.poll()
    assert second.rejected
    assert second.reason is Reason.BAD_MAGIC
    assert second.record_offset == 1

    delivered = reader.poll()
    assert delivered.ok
    assert delivered.record_offset == 2


def test_reject_events_carry_offset_and_version():
    good = build_v2(1, 3, b"abc")
    bad = good[:-1] + bytes((good[-1] ^ 0xFF,))
    reader = RecordReader(PartialStream(bad, block=2))
    reader.poll()
    rejects = reader.journal.of(EventType.REJECT)
    assert len(rejects) == 1
    event = rejects[0]
    assert event.record_offset == 0
    assert event.version == VERSION_V2
    assert "crc" in event.detail
