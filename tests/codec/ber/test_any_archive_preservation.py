#
# This file is part of pyasn1 software.
#
# Copyright (c) 2005-2019, Ilya Etingof <etingof@gmail.com>
# License: https://pyasn1.readthedocs.io/en/latest/license.html
#
"""Terminal acceptance for the B003 open-type archive diagnosis.

The scenario is an ASN.1 archive whose records carry an unexplained open
type (``univ.Any``). A confirmed complete unknown payload has to come back as
the exact input TLV interval, so its digest can be compared with the bytes
the archive stored. A feed that is merely short ("more chunks may arrive")
must stay resumable, while a finalized substrate whose declared span is
missing is a distinct truncation failure: it gets one trustworthy diagnostic,
consumes no dense object sequence number and produces no transfer digest,
and the healthy records around it keep their order and numbering.

The helpers below are the compact reference terminal scanner used by the
tests; they drive only the public BER streaming/one-shot APIs. Run the whole
check with either::

    .venv/bin/python -m pytest -q tests/codec/ber/test_any_archive_preservation.py
    .venv/bin/python -Werror -m unittest tests.codec.ber.test_any_archive_preservation -v
"""

import hashlib
import io
import random
import sys
import time
import tracemalloc
import unittest

from tests.base import BaseTestCase

from pyasn1 import error
from pyasn1.codec.ber import decoder as ber_decoder
from pyasn1.codec.ber import encoder as ber_encoder
from pyasn1.codec.cer import decoder as cer_decoder
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.type import namedtype
from pyasn1.type import univ


RSS_LIMIT = 8 * 1024 * 1024
LARGE_ARCHIVE_RECORDS = 8192
LARGE_PAYLOAD_BODY = 4100
SPLIT_SEEDS = 32


class ArchiveRecord(univ.Sequence):
    """Outer archive envelope: dense business number plus raw open type."""

    componentType = namedtype.NamedTypes(
        namedtype.NamedType('seq', univ.Integer()),
        namedtype.NamedType('payload', univ.Any()),
    )


def encode_length(length):
    if length < 0x80:
        return bytes((length,))
    octets = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes((0x80 | len(octets),)) + octets


def tlv(tag, body):
    tag_octets = bytes((tag,)) if isinstance(tag, int) else tag
    return tag_octets + encode_length(len(body)) + body


def long_form_context_tag(tag_id):
    """Encode a context-specific tag whose id needs the high-tag form."""
    groups = [tag_id & 0x7F]
    tag_id >>= 7
    while tag_id:
        groups.append((tag_id & 0x7F) | 0x80)
        tag_id >>= 7
    return b'\xbf' + bytes(reversed(groups))


def build_record(seq, inner_tlv):
    """Build one definite-length envelope; return record and inner interval."""
    number_tlv = ber_encoder.encode(univ.Integer(seq))
    content = number_tlv + inner_tlv
    header = bytes((0x30,)) + encode_length(len(content))
    record = header + content
    payload_start = len(header) + len(number_tlv)
    return record, payload_start, payload_start + len(inner_tlv)


def parse_tlv_header(buffer, offset):
    """Return ``(header_length, value_length, end_offset)`` for one TLV."""
    start = offset
    first_tag = buffer[offset]
    offset += 1
    tag_octet_count = 1
    if (first_tag & 0x1F) == 0x1F:
        while True:
            tag_octet = buffer[offset]
            offset += 1
            tag_octet_count += 1
            if not (tag_octet & 0x80):
                break
    first_length = buffer[offset]
    offset += 1
    if first_length < 0x80:
        value_length = first_length
    elif first_length == 0x80:
        value_length = -1
    else:
        length_octet_count = first_length & 0x7F
        value_length = int.from_bytes(
            buffer[offset:offset + length_octet_count], 'big')
        offset += length_octet_count
    header_length = offset - start
    end = None if value_length < 0 else offset + value_length
    return header_length, value_length, end


def outer_frames(corpus):
    """Walk the concatenated definite-length outer envelopes."""
    frames = []
    offset = 0
    while offset < len(corpus):
        _, _, end = parse_tlv_header(corpus, offset)
        available_end = len(corpus) if end is None else min(end, len(corpus))
        frames.append((offset, available_end))
        if end is None or end <= offset:
            break
        offset = end if end <= len(corpus) else len(corpus)
    return frames


def digest_of(data):
    return hashlib.sha256(data).hexdigest()


def scan_frames(corpus, asn1_spec=None):
    """Scan pre-framed envelopes one record at a time.

    Returns ``(entries, failures)``. ``entries`` carry the dense transfer
    sequence (one per delivered healthy payload, never reusing a number for
    a failure), the exact corpus interval and its SHA-256 digest.
    """
    if asn1_spec is None:
        asn1_spec = ArchiveRecord()
    entries = []
    failures = []
    sequence = 0
    for frame_start, frame_end in outer_frames(corpus):
        frame = corpus[frame_start:frame_end]
        try:
            obj, _tail = ber_decoder.decode(frame, asn1Spec=asn1_spec)
        except error.SubstrateTruncatedError as exc:
            failures.append({
                'status': 'truncated',
                'frame_start': frame_start,
                'offset': frame_start + (exc.offset or 0),
                'declared_length': exc.declared_length,
                'available': exc.available,
                'message': str(exc),
            })
            continue
        except error.PyAsn1Error as exc:
            failures.append({
                'status': 'error',
                'frame_start': frame_start,
                'message': str(exc),
            })
            continue
        raw = bytes(obj['payload'])
        relative = frame.find(raw)
        assert relative >= 0, 'decoded Any raw interval missing from frame'
        start = frame_start + relative
        end = start + len(raw)
        sequence += 1
        entries.append({
            'sequence': sequence,
            'record_seq': int(obj['seq']),
            'start': start,
            'end': end,
            'length': len(raw),
            'digest': digest_of(corpus[start:end]),
            'raw': raw,
        })
    return entries, failures


class ResumableFeed(io.BytesIO):
    """Growable byte buffer whose empty reads behave as would-block.

    The decoder's resumable protocol asks for bytes and treats a ``None``
    read as "not ready yet, ask again". New random chunks are appended at
    the end while the decoder's read position is preserved, matching the
    chunk-feed idiom pinned by ``RestartableDecoderTestCase``.
    """

    def read(self, size=-1):
        chunk = io.BytesIO.read(self, size)
        if not chunk and size not in (-1, 0, None):
            return None
        return chunk

    def feed(self, data):
        position = self.tell()
        self.seek(0, io.SEEK_END)
        self.write(data)
        self.seek(position)


def random_chunks(corpus, rng, max_chunk):
    chunks = []
    offset = 0
    while offset < len(corpus):
        step = rng.randint(1, max_chunk)
        chunks.append(corpus[offset:offset + step])
        offset += step
    return chunks


def scan_chunked(corpus, chunks, asn1_spec=None):
    """Drive the streaming decoder over random chunks with resumption.

    Returns ``(records, terminal)`` where ``records`` are decoded envelopes
    in delivery order and ``terminal`` is ``None`` for a complete scan or a
    ``{'status': 'truncated', 'diagnostic': ...}`` verdict once every chunk
    has been supplied and the decoder is still parked on a short span.
    """
    if asn1_spec is None:
        asn1_spec = ArchiveRecord()
    stream = ResumableFeed()
    chunk_index = 0
    records = []
    terminal = None

    def start_iterator():
        return iter(ber_decoder.StreamingDecoder(stream, asn1Spec=asn1_spec))

    iterator = start_iterator()
    while True:
        try:
            item = next(iterator)
        except StopIteration:
            # The streaming pass ends its top-level item and its end-of-stream
            # probe sees the currently buffered boundary. More chunks may still
            # belong to later records: feed one and start a fresh pass at the
            # preserved boundary.
            if chunk_index < len(chunks):
                stream.feed(chunks[chunk_index])
                chunk_index += 1
                iterator = start_iterator()
                continue
            break
        except error.PyAsn1Error as exc:
            terminal = {'status': 'error', 'message': repr(exc)}
            break
        if isinstance(item, error.SubstrateUnderrunError):
            if chunk_index < len(chunks):
                stream.feed(chunks[chunk_index])
                chunk_index += 1
                continue
            terminal = {
                'status': 'truncated',
                'diagnostic': ber_decoder.truncation_diagnostic(stream),
            }
            break
        records.append(item)
    return records, terminal


def deterministic_body(seed, size):
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(size))


def build_healthy_archive():
    """Eight varied unknown open types, including an empty one."""
    rng = random.Random(20261210)
    builders = [
        lambda body: tlv(0x81, body),
        lambda body: tlv(0x42, body),
        lambda body: tlv(0x80 | rng.randint(0, 30), body),
        lambda body: tlv(0xA0 | rng.randint(0, 30), body),
        lambda body: tlv(long_form_context_tag(
            rng.choice((32, 127, 128, 1000))), body),
    ]
    parts = []
    oracle = {}
    offset = 0
    for record_seq in range(1, 9):
        size = (0, 1, 3, 20, 100, 500, 17, 256)[record_seq - 1]
        body = deterministic_body(9000 + record_seq, size)
        inner = builders[(record_seq - 1) % len(builders)](body)
        record, payload_relative_start, payload_relative_end = build_record(
            record_seq, inner)
        oracle[record_seq] = {
            'inner': inner,
            'start': offset + payload_relative_start,
            'end': offset + payload_relative_end,
            'digest': digest_of(inner),
        }
        parts.append(record)
        offset += len(record)
    return b''.join(parts), oracle


def build_overdeclared_bad_record(record_seq=99, declared=0xFFFFFFFF,
                                  present=b'truncated-open-tail'):
    """Outer envelope is complete; the inner Any length lies about its tail."""
    length_octets = declared.to_bytes(4, 'big')
    inner = bytes((0x81, 0x84)) + length_octets + present
    return build_record(record_seq, inner)


class CompleteUnknownPayloadTestCase(BaseTestCase):
    def test_complete_unknown_payload_is_returned_byte_for_byte(self):
        corpus, oracle = build_healthy_archive()
        entries, failures = scan_frames(corpus)
        assert not failures, failures
        assert [entry['record_seq'] for entry in entries] == list(range(1, 9))
        assert [entry['sequence'] for entry in entries] == list(range(1, 9))
        for entry in entries:
            expected = oracle[entry['record_seq']]
            assert entry['start'] == expected['start']
            assert entry['end'] == expected['end']
            assert entry['digest'] == expected['digest']
            assert entry['raw'] == corpus[entry['start']:entry['end']]
            assert entry['raw'] == expected['inner']

    def test_any_decoder_preserves_full_tlv_including_header(self):
        samples = [
            b'\x81\x03abc',
            b'\x42\x05hello',
            tlv(long_form_context_tag(32), b'\x2a'),
            b'\x81\x00',
            tlv(0x81, b'x' * 300),
        ]
        for sample in samples:
            value, tail = ber_decoder.decode(sample, asn1Spec=univ.Any())
            assert bytes(value) == sample
            assert tail == b''


class TruncationStateTestCase(BaseTestCase):
    def test_one_shot_truncation_is_distinct_and_locates_boundary(self):
        record, _start, _end = build_overdeclared_bad_record()
        try:
            ber_decoder.decode(record, asn1Spec=ArchiveRecord())
        except error.SubstrateTruncatedError as exc:
            assert isinstance(exc, error.SubstrateUnderrunError)
            assert isinstance(exc, error.PyAsn1Error)
            assert exc.offset == 5
            assert exc.declared_length == 0xFFFFFFFF + 6
            assert exc.available == len(record) - 5
            assert 'offset 5' in str(exc)
        else:
            assert False, 'over-declared open payload tolerated'

    def test_truncation_type_is_consistent_across_codecs(self):
        record, _, _ = build_overdeclared_bad_record()
        for codec in (ber_decoder, cer_decoder, der_decoder):
            try:
                codec.decode(record, asn1Spec=ArchiveRecord())
            except error.SubstrateTruncatedError:
                continue
            except error.SubstrateUnderrunError:
                assert False, '%s did not classify finite truncation' % codec.__name__
            else:
                assert False, '%s tolerated truncated payload' % codec.__name__

    def test_resumable_underrun_means_pending_not_truncated(self):
        corpus, oracle = build_healthy_archive()
        cut = len(corpus) // 2
        stream = ResumableFeed()
        stream.feed(corpus[:cut])
        iterator = iter(ber_decoder.StreamingDecoder(
            stream, asn1Spec=ArchiveRecord()))

        delivered = []
        sentinel = None
        for _ in range(64):
            item = next(iterator)
            if isinstance(item, error.SubstrateUnderrunError):
                sentinel = item
                break
            delivered.append(item)
        assert sentinel is not None
        assert type(sentinel) is error.SubstrateUnderrunError
        assert not isinstance(sentinel, error.SubstrateTruncatedError)

        stream.feed(corpus[cut:])
        for item in iterator:
            assert not isinstance(item, error.SubstrateUnderrunError)
            delivered.append(item)
        assert len(delivered) == len(oracle)
        for obj in delivered:
            expected = oracle[int(obj['seq'])]
            assert bytes(obj['payload']) == expected['inner']

    def test_finished_random_splits_give_one_stable_truncation_diagnostic(self):
        healthy_corpus, oracle = build_healthy_archive()
        bad_record, _, _ = build_overdeclared_bad_record()
        corpus = healthy_corpus + bad_record
        base_entries, _ = scan_frames(healthy_corpus)
        base_signature = [
            (entry['record_seq'], entry['digest'], entry['length'])
            for entry in base_entries
        ]
        diagnostics = set()
        for seed in range(SPLIT_SEEDS):
            rng = random.Random(5000 + seed)
            chunks = random_chunks(
                corpus, rng, rng.choice((1, 2, 5, 13, 64, 512, 4096)))
            records, terminal = scan_chunked(corpus, chunks)
            assert terminal is not None
            assert terminal['status'] == 'truncated'
            diagnostic = terminal['diagnostic']
            diagnostics.add((
                diagnostic['offset'],
                diagnostic['declared_length'],
                diagnostic['available'],
            ))
            signature = [
                (int(record['seq']),
                 digest_of(bytes(record['payload'])),
                 len(bytes(record['payload'])))
                for record in records
            ]
            assert signature == base_signature, seed
        assert diagnostics == {(
            len(healthy_corpus) + 5,
            0xFFFFFFFF + 6,
            len(bad_record) - 5,
        )}


class ManifestNumberingTestCase(BaseTestCase):
    def test_failure_skips_number_and_digest_but_neighbors_deliver(self):
        before_inner = tlv(0x81, b'neighbor-before')
        before_record, before_psr, _ = build_record(10, before_inner)
        after_inner = tlv(0x42, b'neighbor-after')
        after_record, after_psr, _ = build_record(11, after_inner)
        bad_record, _, _ = build_overdeclared_bad_record()
        healthy_corpus, oracle = build_healthy_archive()
        prefix_length = len(before_record) + len(bad_record)
        corpus = before_record + bad_record + after_record + healthy_corpus

        entries, failures = scan_frames(corpus)

        assert len(failures) == 1
        assert failures[0]['status'] == 'truncated'
        assert failures[0]['frame_start'] == len(before_record)
        assert failures[0]['offset'] == len(before_record) + 5
        assert failures[0]['declared_length'] == 0xFFFFFFFF + 6
        assert all(entry['record_seq'] != 99 for entry in entries)
        assert [entry['sequence'] for entry in entries] == list(
            range(1, len(entries) + 1))

        by_record = {entry['record_seq']: entry for entry in entries}
        before = by_record[10]
        assert before['start'] == before_psr
        assert before['end'] == before_psr + len(before_inner)
        assert before['raw'] == before_inner
        assert before['digest'] == digest_of(before_inner)
        assert before['sequence'] == 1

        after = by_record[11]
        after_global_start = prefix_length + after_psr
        assert after['start'] == after_global_start
        assert after['raw'] == after_inner
        assert after['digest'] == digest_of(after_inner)
        assert after['sequence'] == 2

        for record_seq, expected in oracle.items():
            entry = by_record[record_seq]
            shift = len(before_record) + len(bad_record) + len(after_record)
            assert entry['start'] == expected['start'] + shift
            assert entry['end'] == expected['end'] + shift
            assert entry['digest'] == expected['digest']

    def test_physical_tail_cut_is_truncation_without_digest(self):
        corpus, oracle = build_healthy_archive()
        cut_inner = tlv(0x81, b'will-be-cut')
        cut_record, _, _ = build_record(42, cut_inner)
        entries, failures = scan_frames(corpus + cut_record[:-7])
        assert len(failures) == 1
        assert failures[0]['status'] == 'truncated'
        assert [entry['record_seq'] for entry in entries] == list(range(1, 9))
        assert len(entries) == len(oracle)
        assert all(entry['digest'] for entry in entries)


class MemoryAndThroughputTestCase(BaseTestCase):
    def test_huge_declared_size_does_not_grow_allocation(self):
        record, _, _ = build_overdeclared_bad_record(
            declared=0xFFFFFFFF, present=b'x' * 16)

        def decode_once():
            try:
                ber_decoder.decode(record, asn1Spec=ArchiveRecord())
            except error.SubstrateTruncatedError:
                return
            raise AssertionError('huge declared length tolerated')

        decode_once()
        tracemalloc.start(25)
        try:
            for _ in range(200):
                decode_once()
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert peak < RSS_LIMIT, 'traced peak %d exceeds 8 MiB' % peak

    def test_32mib_healthy_archive_delivers_small_payloads_promptly(self):
        parts = []
        for index in range(LARGE_ARCHIVE_RECORDS):
            body = ('payload-%05d-' % index).encode() + bytes(
                (index & 0xFF,)) * LARGE_PAYLOAD_BODY
            record, _, _ = build_record(100000 + index, tlv(0x81, body))
            parts.append(record)
        corpus = b''.join(parts)
        del parts
        assert len(corpus) >= 32 * 1024 * 1024

        # The BaseTestCase debug logger makes every Any payload emit a
        # hexdump; the timeliness claim concerns the production decode path.
        original_log = ber_decoder.LOG
        ber_decoder.LOG = None
        started = time.perf_counter()
        try:
            entries, failures = scan_frames(corpus)
        finally:
            elapsed = time.perf_counter() - started
            ber_decoder.LOG = original_log

        assert not failures, failures[:1]
        assert len(entries) == LARGE_ARCHIVE_RECORDS
        assert [entry['sequence'] for entry in entries[:4]] == [1, 2, 3, 4]
        for index in (0, LARGE_ARCHIVE_RECORDS // 2, LARGE_ARCHIVE_RECORDS - 1):
            entry = entries[index]
            assert entry['raw'] == corpus[entry['start']:entry['end']]
            assert entry['digest'] == digest_of(
                corpus[entry['start']:entry['end']])
        assert elapsed < 10.0, '32 MiB scan took %.2fs' % elapsed


suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])


if __name__ == '__main__':
    unittest.TextTestRunner(verbosity=2).run(suite)
