"""
Regression coverage for feedback FB-20261209-SS-B13.

The contract is that one HPACK header block is the unit of state change:

* a complete, valid block always resolves its indices against the history
  built by the blocks that came before it in the same session;
* a block that errors part-way through ends that session's decoding (it keeps
  raising on the same bytes and yields no headers), and none of the dynamic
  entries it created, evicted or resized are visible afterwards;
* sessions replaying interleaved blocks do not see each other's visible
  fields or dynamic entries;
* a long run of rejected samples keeps resident state flat and healthy small
  blocks keep their throughput.
"""

from __future__ import annotations

import gc
import time
import tracemalloc

import pytest

from hpack import Decoder, Encoder, HPACKDecodingError, InvalidTableSizeError, OversizedHeaderListError
from hpack.table import HeaderTable, table_entry_size

# A trailing literal whose declared name length runs past the end of the block.
# It is appended to otherwise valid blocks to force a late failure.
TRUNCATED_TAIL = b"\x00\x02x"


def _fresh_encoder_session(*blocks: list[tuple[str, str]]) -> list[bytes]:
    """Encode consecutive blocks with one Encoder so later blocks use its history."""
    encoder = Encoder()
    return [encoder.encode(block) for block in blocks]


def _entries(decoder: Decoder) -> list[tuple[bytes, bytes]]:
    return list(decoder.header_table.dynamic_entries)


class TestInterleavedSessions:
    def test_literal_index_reflects_the_decoders_own_history(self) -> None:
        """
        A plain indexed reference (index 62, the first dynamic slot) must
        resolve to whatever this decoder actually inserted. If a block from a
        different session is decoded into the same decoder, index 62 points at
        that other session's field, which is exactly the reported symptom.
        """
        a_encoder = Encoder()
        a_first = a_encoder.encode([("x-session-a", "alpha")])
        a_repeat = a_encoder.encode([("x-session-a", "alpha")])

        b_encoder = Encoder()
        b_first = b_encoder.encode([("x-session-b", "beta")])
        b_repeat = b_encoder.encode([("x-session-b", "beta")])

        # Each session's repeat is the bare indexed reference for slot 62;
        # the field is already in that session's history.
        assert a_repeat == b_repeat == b"\xbe"

        a_decoder = Decoder()
        b_decoder = Decoder()
        assert a_decoder.decode(a_first) == [("x-session-a", "alpha")]
        assert b_decoder.decode(b_first) == [("x-session-b", "beta")]
        assert a_decoder.decode(a_repeat) == [("x-session-a", "alpha")]
        assert b_decoder.decode(b_repeat) == [("x-session-b", "beta")]

    def test_interleaved_replay_keeps_each_session_correct(self) -> None:
        """
        Replay two sessions' blocks in an interleaved order, each into its own
        decoder, and confirm every block resolves against its own history.
        """
        session_a = _fresh_encoder_session(
            [("x-a", "one")],
            [("x-a", "one")],
            [("x-a", "one")],
        )
        session_b = _fresh_encoder_session(
            [("x-b", "two")],
            [("x-b", "two")],
            [("x-b", "two")],
        )

        decoder_a = Decoder()
        decoder_b = Decoder()
        for block_a, block_b in zip(session_a, session_b):
            assert decoder_a.decode(block_a) == [("x-a", "one")]
            assert decoder_b.decode(block_b) == [("x-b", "two")]

    def test_interleaved_blocks_on_one_decoder_still_track_call_order(self) -> None:
        """
        When callers deliberately share one decoder, the documented behaviour
        is that indices refer to the decoder's combined history. Interleaving
        in call order must at least stay consistent with that history.
        """
        first = Encoder().encode([("x-one", "1")])
        second = Encoder().encode([("x-two", "2")])

        decoder = Decoder()
        assert decoder.decode(first) == [("x-one", "1")]
        assert decoder.decode(second) == [("x-two", "2")]
        assert _entries(decoder) == [(b"x-two", b"2"), (b"x-one", b"1")]


class TestFailedBlockEndsItsSession:
    def test_failed_block_yields_no_headers_and_keeps_raising(self) -> None:
        block = Encoder().encode([("x-good", "value")]) + TRUNCATED_TAIL
        decoder = Decoder()

        with pytest.raises(HPACKDecodingError):
            decoder.decode(block)

        # A session that saw this block fail must keep failing on it rather
        # than silently succeeding with a partially parsed result.
        for _ in range(3):
            with pytest.raises(HPACKDecodingError):
                decoder.decode(block)

    def test_failed_block_does_not_change_later_visible_fields(self) -> None:
        """
        The reported symptom: after a bad block, a later legal block that
        indexes the session's history came back with the poisoned block's name.
        """
        encoder = Encoder()
        prior = encoder.encode([("x-real", "one")])
        after = encoder.encode([("x-real", "one")])
        assert after == b"\xbe"

        # The bad block adds a real entry first, then truncates. The insertion
        # would shift the dynamic indices by one if it survived.
        bad = Encoder().encode([("x-evil", "two")]) + TRUNCATED_TAIL

        decoder = Decoder()
        assert decoder.decode(prior) == [("x-real", "one")]
        with pytest.raises(HPACKDecodingError):
            decoder.decode(bad)

        assert _entries(decoder) == [(b"x-real", b"one")]
        assert decoder.decode(after) == [("x-real", "one")]

    def test_failed_block_rolls_back_many_insertions(self) -> None:
        """
        Mid-block insertions from a block that fails near its end are all
        discarded, not just the last one.
        """
        decoder = Decoder()
        keep = Encoder().encode([("x-keep", "kept")])
        assert decoder.decode(keep) == [("x-keep", "kept")]
        before = _entries(decoder)

        # Enough entries to force evictions of the seeded entry as well as
        # insertions of new ones.
        filler = Encoder()
        filler.header_table_size = 128
        bulk = b"".join(
            filler.encode([("f%d" % i, "v" * 8)]) for i in range(20)
        )
        with pytest.raises(HPACKDecodingError):
            decoder.decode(bulk + TRUNCATED_TAIL)

        assert _entries(decoder) == before

    def test_failed_block_rolls_back_evictions_and_size_changes(self) -> None:
        """
        A block that shrinks the table (evicting entries), grows it again and
        inserts a field must restore the original entries, size and max size.

        Whether the connection may continue after a failure is the caller's
        decision, but the decoder must not report a table state it never
        validly reached.
        """
        decoder = Decoder()
        seed = Encoder()
        seed.header_table_size = 0
        seed.header_table_size = HeaderTable.DEFAULT_SIZE
        seed_block = seed.encode([("x-keep", "k" * 100)])
        assert decoder.decode(seed_block) == [("x-keep", "k" * 100)]

        before_entries = _entries(decoder)
        before_size = decoder.header_table_size

        encoder = Encoder()
        encoder.header_table_size = 0
        shrink = encoder.encode([])
        encoder.header_table_size = HeaderTable.DEFAULT_SIZE
        body = encoder.encode([("x-new", "n" * 10)])

        with pytest.raises(HPACKDecodingError):
            decoder.decode(shrink + body + TRUNCATED_TAIL)

        assert _entries(decoder) == before_entries
        assert decoder.header_table_size == before_size

    def test_oversized_block_does_not_leave_insertions(self) -> None:
        decoder = Decoder(max_header_list_size=80)
        encoder = Encoder()
        block = encoder.encode([("aaaa", "b" * 60)]) + encoder.encode([("cccc", "d" * 60)])

        with pytest.raises(OversizedHeaderListError):
            decoder.decode(block)

        assert _entries(decoder) == []

    def test_illegal_table_size_does_not_change_table(self) -> None:
        decoder = Decoder()
        decoder.max_allowed_table_size = 127

        with pytest.raises(InvalidTableSizeError):
            decoder.decode(b"\x3f\xe1\x1f\x82\x87\x84")

        assert _entries(decoder) == []
        assert decoder.header_table_size == HeaderTable.DEFAULT_SIZE

    def test_utf8_failure_does_not_change_later_blocks(self) -> None:
        """
        A block that decodes at the HPACK level but fails UTF-8 conversion is
        also an invalid block: its table changes must not survive.
        """
        encoder = Encoder()
        raw_name = b"\xff-name"
        block = encoder.encode([(raw_name, b"value")])
        assert Decoder().decode(block, raw=True) == [(raw_name, b"value")]

        decoder = Decoder()
        with pytest.raises(HPACKDecodingError, match="Unable to decode headers as UTF-8"):
            decoder.decode(block)

        assert _entries(decoder) == []

    def test_failed_block_does_not_leak_into_other_decoder(self) -> None:
        """
        A session that fails must not affect a completely different session
        that happens to share a process.
        """
        healthy_encoder = Encoder()
        healthy_first = healthy_encoder.encode([("x-healthy", "yes")])
        healthy_second = healthy_encoder.encode([("x-healthy", "yes")])

        poisoned_encoder = Encoder()
        poisoned_first = poisoned_encoder.encode([("x-poison", "no")])

        healthy = Decoder()
        poisoned = Decoder()
        assert healthy.decode(healthy_first) == [("x-healthy", "yes")]
        assert poisoned.decode(poisoned_first) == [("x-poison", "no")]

        with pytest.raises(HPACKDecodingError):
            poisoned.decode(Encoder().encode([("x-bad", "bad")]) + TRUNCATED_TAIL)

        assert healthy.decode(healthy_second) == [("x-healthy", "yes")]
        assert _entries(healthy) == [(b"x-healthy", b"yes")]


class TestResidentStateAfterRejects:
    def test_1000_rejected_samples_leave_flat_resident_state(self) -> None:
        """
        The same decoder rejecting the same corrupt sample a thousand times
        must not accumulate table state. The bound is generous (8 MiB) so the
        test is about unbounded growth, not allocator noise.
        """
        decoder = Decoder()
        encoder = Encoder()
        seed = encoder.encode([("x-seed", "value")] * 1)
        decoder.decode(seed)

        bad = encoder.encode([("x-leak", "leak-value")]) + TRUNCATED_TAIL

        gc.collect()
        tracemalloc.start()
        try:
            baseline = tracemalloc.get_traced_memory()[0]
            for _ in range(1000):
                with pytest.raises(HPACKDecodingError):
                    decoder.decode(bad)
            gc.collect()
            current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        # Both resident growth and the failure-path peak stay bounded.
        assert current - baseline < 8 * 1024 * 1024
        assert peak < 8 * 1024 * 1024
        # Only the warm-up entry may remain; rejected insertions never do.
        assert _entries(decoder) == [(b"x-seed", b"value")]

    def test_many_distinct_rejects_do_not_grow_the_table(self) -> None:
        """
        Rejected samples with distinct field names must not survive as
        entries either, so the table size stays constant across the run.
        """
        decoder = Decoder()
        table_bound = HeaderTable.DEFAULT_SIZE + table_entry_size(b"x-seed", b"value")
        for i in range(1000):
            bad = Encoder().encode([("x-unique-%d" % i, "payload-%d" % i)]) + TRUNCATED_TAIL
            with pytest.raises(HPACKDecodingError):
                decoder.decode(bad)
        assert _entries(decoder) == []
        assert decoder.header_table._current_size <= table_bound


class TestHealthyThroughput:
    def test_healthy_small_block_throughput(self) -> None:
        """
        The block-level bookkeeping must stay under roughly a tenth of the
        decode cost.

        ``decode`` is compared with the same decoder work minus the journal
        (calling the internal block loop directly). The loop still builds
        tuples, validates indices and converts UTF-8, so this measures the
        transactions overhead rather than a different algorithm. Best-of-five
        timing keeps scheduler noise out of the comparison.
        """
        encoder = Encoder()
        block = encoder.encode([(":status", "200"), ("x-small", "ok")])
        iterations = 20000

        def best_of(fn) -> float:
            samples = []
            for _ in range(5):
                started = time.perf_counter()
                fn()
                samples.append(time.perf_counter() - started)
            return min(samples)

        def transactional() -> None:
            decoder = Decoder()
            for _ in range(iterations):
                decoder.decode(block)

        def without_journal() -> None:
            decoder = Decoder()
            for _ in range(iterations):
                decoder._decode_block(block, False)

        # Warm both paths before timing.
        transactional()
        without_journal()

        transactional_elapsed = best_of(transactional)
        reference_elapsed = best_of(without_journal)

        # 90% of the reference throughput means the real path may take up to
        # reference / 0.90. Staying under that preserves the requirement.
        assert transactional_elapsed <= reference_elapsed / 0.90
