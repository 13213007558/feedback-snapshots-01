"""Offline replay of mixed compressed and uncompressed Header archives.

The scenario behind these tests: a recorded batch concatenates THeader
frames that mix zlib-transformed and plain payloads. One frame has a
length-consistent outer envelope while its compressed stream is missing
its tail. Such a record must fail while its frame is parsed -- it must
never produce a call result -- and the failure must not shift the
request ids or business fields of the healthy records that follow.

The replayer below drives one ``THeaderProtocol`` over a segmented
in-memory transport so the same archive can be decoded under different
blocking read granularities.
"""

from __future__ import annotations

import struct

import pytest

from thriftpy2.thrift import TMessageType, TPayload, TType
from thriftpy2.transport import TMemoryBuffer, TTransportException
from thriftpy2.transport.base import TTransportBase
from thriftpy2.transport.header import (
    HEADER_MAGIC,
    THeaderSubprotocolID,
    THeaderTransformID,
    THeaderTransport,
)
from thriftpy2.protocol.header import THeaderProtocol


class ArchiveCall(TPayload):
    thrift_spec = {
        1: (TType.STRING, "kind", None),
        2: (TType.I64, "request_no", None),
        3: (TType.STRING, "detail", None),
        4: (TType.STRING, "blob", None),
    }
    default_spec = [("kind", None), ("request_no", 0),
                    ("detail", None), ("blob", None)]


HEALTHY = [
    # (seqid, kind, request_no, detail, compressed)
    (201, "health", 201, "alpha", False),
    (202, "health", 202, "beta", True),
    # slot 203 is the truncated compressed record, injected by the tests
    (204, "health", 204, "delta", False),
    (205, "health", 205, "epsilon", True),
    (206, "health", 206, "zeta", False),
    (207, "health", 207, "eta", True),
]

BAD_SEQ = 203
BAD_DETAIL = "gamma-missing-tail"


def encode_frame(seqid, kind, request_no, detail, compressed,
                 protocol=THeaderSubprotocolID.BINARY, blob=None):
    transport = THeaderTransport(TMemoryBuffer(), default_protocol=protocol)
    proto = THeaderProtocol(transport, default_protocol=protocol)
    if compressed:
        proto.add_transform(THeaderTransformID.ZLIB)
    call = ArchiveCall(kind=kind, request_no=request_no,
                       detail=detail, blob=blob)
    proto.write_message_begin("replay", TMessageType.CALL, seqid)
    proto.write_struct(call)
    proto.write_message_end()
    transport.flush()
    return transport._trans.getvalue()


def truncate_compressed_tail(frame, cut):
    """Cut ``cut`` bytes from the zlib payload and rebuild the outer length.

    The resulting frame keeps a fully consistent outer envelope (the
    length prefix covers every byte present) while the compressed stream
    no longer reaches its end.
    """
    frame_size, = struct.unpack_from("!i", frame, 0)
    body = frame[4:4 + frame_size]
    assert body[:2] == struct.pack("!H", HEADER_MAGIC)
    header_words, = struct.unpack_from("!H", body, 8)
    payload_start = 10 + header_words * 4
    header_section = body[10:payload_start]
    compressed = body[payload_start:]
    assert compressed[0] & 0x0F == 8  # zlib CM = deflate
    truncated = compressed[:len(compressed) - cut]
    new_body = body[:10] + header_section + truncated
    return struct.pack("!i", len(new_body)) + new_body


def build_mixed_batch(cut=6, protocol=THeaderSubprotocolID.BINARY,
                      bad_protocol=None):
    bad_protocol = protocol if bad_protocol is None else bad_protocol
    parts = []
    for seqid, kind, request_no, detail, compressed in HEALTHY:
        parts.append(encode_frame(seqid, kind, request_no, detail,
                                  compressed, protocol=protocol))
        if seqid == 202:
            bad_good = encode_frame(BAD_SEQ, "broken", BAD_SEQ,
                                    BAD_DETAIL, True, protocol=bad_protocol)
            parts.append(truncate_compressed_tail(bad_good, cut))
    return b"".join(parts)


class SegmentedReader(TTransportBase):
    """In-memory transport returning at most ``chunk`` bytes per read.

    This models a blocking socket/pipe whose reads deliver short segments;
    ``read`` on the base class reassembles exact request sizes via
    ``readall``.
    """

    def __init__(self, data, chunk):
        self._data = bytes(data)
        self._pos = 0
        self.chunk = chunk

    def is_open(self):
        return True

    def open(self):
        pass

    def close(self):
        pass

    def _read(self, sz):
        if self._pos >= len(self._data):
            return b""
        count = min(sz, self.chunk, len(self._data) - self._pos)
        part = self._data[self._pos:self._pos + count]
        self._pos += count
        return part

    def write(self, buf):
        raise TTransportException(
            TTransportException.NOT_OPEN, "replay reader is read-only")

    def flush(self):
        pass

    @property
    def at_end(self):
        return self._pos >= len(self._data)


def replay_archive(blob, chunk=1 << 20,
                   protocol=THeaderSubprotocolID.BINARY):
    reader = SegmentedReader(blob, chunk)
    proto = THeaderProtocol(THeaderTransport(reader),
                            default_protocol=protocol)
    calls = []
    failures = []
    slot = 0
    while not reader.at_end:
        try:
            _name, _mtype, seqid = proto.read_message_begin()
        except TTransportException as exc:
            failures.append({"slot": slot, "stage": "frame", "seq": None,
                             "type": exc.type, "message": exc.message})
            slot += 1
            continue
        call = ArchiveCall()
        try:
            proto.read_struct(call)
            proto.read_message_end()
        except TTransportException as exc:
            failures.append({"slot": slot, "stage": "body", "seq": seqid,
                             "type": exc.type, "message": exc.message})
            slot += 1
            continue
        calls.append({"slot": slot, "seq": seqid, "call": call})
        slot += 1
    return calls, failures


EXPECTED_HEALTHY_SEQS = [item[0] for item in HEALTHY]
EXPECTED_FIELDS = {seq: (kind, no, detail)
                   for seq, kind, no, detail, _compressed in HEALTHY}


@pytest.mark.parametrize("protocol", [THeaderSubprotocolID.BINARY,
                                      THeaderSubprotocolID.COMPACT])
@pytest.mark.parametrize("chunk", [1, 2, 7, 31, 256, 1 << 20],
                         ids=["byte", "two", "seven", "31", "256", "whole"])
@pytest.mark.parametrize("cut", [1, 4, 6, 12, 30])
def test_truncated_compressed_record_isolated(protocol, chunk, cut):
    batch = build_mixed_batch(cut=cut, protocol=protocol)
    calls, failures = replay_archive(batch, chunk=chunk, protocol=protocol)

    # the bad record never produces a call result
    assert [entry["seq"] for entry in calls] == EXPECTED_HEALTHY_SEQS
    assert [entry["slot"] for entry in calls] == [0, 1, 3, 4, 5, 6]

    # exactly the bad slot failed, at frame/transform completion time
    assert len(failures) == 1
    failure = failures[0]
    assert failure["slot"] == 2
    assert failure["stage"] == "frame"
    assert failure["type"] == TTransportException.END_OF_FILE
    assert "zlib" in failure["message"]

    # healthy compressed and uncompressed records keep identical business
    # fields and their original request numbers, with no seqid skew
    for entry in calls:
        seq = entry["seq"]
        kind, request_no, detail = EXPECTED_FIELDS[seq]
        call = entry["call"]
        assert call.kind == kind
        assert call.request_no == request_no == seq
        assert call.detail == detail
        assert call.blob is None

    # the successor of the bad record is report slot 2 and keeps seq 204
    assert calls[2]["seq"] == 204
    assert calls[2]["call"].detail == "delta"


def test_bad_record_alone_produces_no_result():
    bad_good = encode_frame(BAD_SEQ, "broken", BAD_SEQ, BAD_DETAIL, True)
    bad = truncate_compressed_tail(bad_good, 6)
    proto = THeaderProtocol(TMemoryBuffer(bad))
    with pytest.raises(TTransportException) as exc_info:
        proto.read_message_begin()
    assert exc_info.value.type == TTransportException.END_OF_FILE


def test_corrupt_compressed_payload_is_clean_transport_error():
    good = encode_frame(203, "broken", 203, BAD_DETAIL, True)
    body = good[4:]
    header_words, = struct.unpack_from("!H", body, 8)
    payload_start = 10 + header_words * 4
    corrupted = bytearray(good)
    # flip a byte inside the compressed payload (after the 4-byte length)
    offset = 4 + payload_start + 3
    corrupted[offset] ^= 0xFF
    batch = (encode_frame(201, "health", 201, "alpha", False)
             + bytes(corrupted)
             + encode_frame(204, "health", 204, "delta", True))

    calls, failures = replay_archive(batch, chunk=3)
    assert [entry["seq"] for entry in calls] == [201, 204]
    assert len(failures) == 1
    assert failures[0]["slot"] == 1
    assert failures[0]["stage"] == "frame"
    assert isinstance(failures[0]["type"], int)


@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("chunk", [1, 64, 4096])
def test_legal_long_frame_segmented_arrival(compressed, chunk):
    blob = bytes((index * 37 + 11) & 0xFF for index in range(200_000))
    frame = encode_frame(301, "long", 301, "long-frame", compressed,
                         blob=blob)
    calls, failures = replay_archive(frame, chunk=chunk)
    assert failures == []
    assert len(calls) == 1
    call = calls[0]["call"]
    assert calls[0]["seq"] == 301
    assert call.kind == "long"
    assert call.request_no == 301
    assert call.detail == "long-frame"
    assert call.blob == blob


def test_repeated_bad_batches_do_not_leak_state():
    unit = build_mixed_batch(cut=8)
    batch = unit * 25
    calls, failures = replay_archive(batch, chunk=13)
    assert len(calls) == 6 * 25
    assert len(failures) == 25
    assert all(failure["slot"] % 7 == 2 for failure in failures)
    seqs = [entry["seq"] for entry in calls]
    assert seqs[:6] == EXPECTED_HEALTHY_SEQS
    assert seqs[6:12] == EXPECTED_HEALTHY_SEQS
    assert seqs[-6:] == EXPECTED_HEALTHY_SEQS


def test_compact_successor_after_binary_bad_frame():
    # the bad compressed frame speaks compact while healthy neighbours are
    # binary (transform independent of sub protocol)
    batch = (
        encode_frame(401, "health", 401, "bin-before", False,
                     protocol=THeaderSubprotocolID.BINARY)
        + build_mixed_batch(cut=6,
                            protocol=THeaderSubprotocolID.BINARY,
                            bad_protocol=THeaderSubprotocolID.COMPACT)
        + encode_frame(402, "health", 402, "bin-after", False,
                       protocol=THeaderSubprotocolID.BINARY)
    )
    calls, failures = replay_archive(batch, chunk=5)
    seqs = [entry["seq"] for entry in calls]
    assert 203 not in seqs
    assert seqs[0] == 401
    assert seqs[-1] == 402
    assert 204 in seqs and 205 in seqs
    # combined slots: 401, 201, 202, <bad compact 203>, ...
    assert len(failures) == 1 and failures[0]["slot"] == 3


@pytest.mark.parametrize("chunk", [1, 3, 64])
def test_multiple_short_archives_are_independent_inputs(chunk):
    # several separate short recordings, each mixing a bad compressed
    # record with healthy compressed and uncompressed neighbours; every
    # archive is replayed with a fresh protocol and must report the same
    # per-record outcome regardless of read granularity
    for archive_index in range(5):
        base = 600 + archive_index * 100
        good_before = encode_frame(base + 1, "health", base + 1,
                                   "before", False)
        bad_good = encode_frame(base + 2, "broken", base + 2,
                                "missing-tail", True)
        bad = truncate_compressed_tail(bad_good, 6)
        good_after_comp = encode_frame(base + 3, "health", base + 3,
                                       "after-comp", True)
        good_after_raw = encode_frame(base + 4, "health", base + 4,
                                      "after-raw", False)
        blob = good_before + bad + good_after_comp + good_after_raw

        calls, failures = replay_archive(blob, chunk=chunk)
        assert [entry["seq"] for entry in calls] == [
            base + 1, base + 3, base + 4]
        assert [entry["call"].detail for entry in calls] == [
            "before", "after-comp", "after-raw"]
        assert len(failures) == 1
        assert failures[0]["slot"] == 1
        assert failures[0]["stage"] == "frame"
        assert failures[0]["type"] == TTransportException.END_OF_FILE
