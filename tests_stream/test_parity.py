"""The fast inline decoders must agree with the Construct definitions.

The reader decodes fixed headers and healthy V1 bodies directly for speed,
while ``protocol.header`` and ``protocol.v1_body`` remain the authoritative
spec.  Fuzzing random records guarantees the hot-path shortcut and the
declarative parser can never disagree on a well-formed frame.
"""

import os
import random


from streamframer import (
    HEADER_SIZE,
    MAGIC,
    PartialStream,
    RecordReader,
    VERSION_V1,
    VERSION_V2,
    build_v1,
    build_v2,
    header,
    v1_body,
    v2_body,
)


def test_inline_header_matches_construct_header():
    rng = random.Random(0xBEEF)
    for _ in range(200):
        version = rng.choice((VERSION_V1, VERSION_V2))
        payload = os.urandom(rng.randint(0, 64))
        frame = (build_v1(1, payload) if version == VERSION_V1
                 else build_v2(1, 1, payload))
        parsed = header.parse(frame[:HEADER_SIZE])
        assert parsed.magic == MAGIC
        assert parsed.version == frame[2]
        assert parsed.length == (frame[3] << 8) | frame[4]


def test_inline_v1_decode_matches_construct_v1_body():
    rng = random.Random(1234)
    for _ in range(200):
        kind = rng.randrange(256)
        payload = os.urandom(rng.randint(0, 64))
        frame = build_v1(kind, payload)
        body_length = len(frame) - HEADER_SIZE

        authoritative = v1_body.parse(frame[HEADER_SIZE:],
                                      body_length=body_length)

        reader = RecordReader(PartialStream(frame, block=len(frame)))
        result = reader.poll()
        assert result.ok
        assert result.value["kind"] == authoritative.kind
        assert result.value["payload"] == bytes(authoritative.payload)
        assert result.value["payload"] == payload


def test_v2_construct_path_round_trips_through_reader():
    rng = random.Random(99)
    for _ in range(100):
        seq = rng.randrange(1 << 32)
        kind = rng.randrange(256)
        payload = os.urandom(rng.randint(0, 48))
        frame = build_v2(seq, kind, payload)

        authoritative = v2_body.parse(frame[HEADER_SIZE:],
                                      body_length=len(frame) - HEADER_SIZE)

        reader = RecordReader(PartialStream(frame, block=3))
        result = reader.poll()
        assert result.ok
        assert result.version == VERSION_V2
        assert result.value["seq"] == authoritative.seq == seq
        assert result.value["kind"] == authoritative.kind == kind
        assert result.value["payload"] == bytes(authoritative.payload) \
            == payload
        assert result.value["crc"] == authoritative.crc


def test_zero_length_payload_is_a_valid_v1_record():
    frame = build_v1(8, b"")
    reader = RecordReader(PartialStream(frame, block=2))
    result = reader.poll()
    assert result.ok
    assert result.value["kind"] == 8
    assert result.value["payload"] == b""
