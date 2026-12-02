"""
Fast regression for the two independent HPACK decode quotas.

The proxy wants one decode to be bounded on *both*:

* computational work (``Decoder(max_decode_work=...)``): wire-octet parsing
  plus Huffman state-machine steps;
* delivered header-field size (``Decoder(max_header_list_size=...)``): the
  accumulated RFC 7541 section 4.1 entry size.

Two tiny, realistic request header sets are produced with the stock
:class:`hpack.Encoder` (Huffman enabled, one shared encoder so the second block
reuses the dynamic table of the first). One decode is given a deliberately low
work budget. The regression pins the consumed bytes, the decoded header
fields (and the partial fields visible at rejection), which quota actually
fired, and the result of decoding the following consecutive block on the
rejected context and on a fresh context.
"""
from __future__ import annotations

import pytest

from hpack import (
    Decoder,
    DecoderContextClosedError,
    DecodeWorkLimitExceededError,
    Encoder,
    HeaderDecodeLimitError,
    HPACKDecodingError,
    OversizedHeaderListError,
)
from hpack.struct import HeaderTuple

FIRST_REQUEST_HEADERS: list[tuple[str, str]] = [
    (":method", "GET"),
    (":path", "/"),
    (":scheme", "https"),
    (":authority", "api.example.test"),
    ("x-proxy-work", "decode-budget"),
]

NEXT_REQUEST_HEADERS: list[tuple[str, str]] = [
    (":method", "POST"),
    (":path", "/v1/orders"),
    (":scheme", "https"),
    (":authority", "api.example.test"),
    ("x-request-id", "req-42"),
]

# Pinned wire output of the normal encoder. The second block contains the
# indexed dynamic-table reference 0xC0 (index 64) for the :authority entry
# that the first block added, so the pair is a genuine consecutive-block
# sequence rather than two unrelated samples.
FIRST_BLOCK_HEX = (
    "828487418b1d665cbe474d7415749509408af2b5761fcfa5bc1ecebf8990a43c855a3b6498a9"
)
NEXT_BLOCK_HEX = (
    "83448863b8583d9216c47f87c04089f2b585ed6950958d2785b0bd96685f"
)

FIRST_EXPECTED: list[tuple[str, str]] = [
    (":method", "GET"),
    (":path", "/"),
    (":scheme", "https"),
    (":authority", "api.example.test"),
    ("x-proxy-work", "decode-budget"),
]

NEXT_EXPECTED: list[tuple[str, str]] = [
    (":method", "POST"),
    (":path", "/v1/orders"),
    (":scheme", "https"),
    (":authority", "api.example.test"),
    ("x-request-id", "req-42"),
]

# Full consumption ledger for the unrestricted decode of the first block:
# 38 wire octets; 98 work units = 38 wire units + 2 * 30 Huffman octets;
# header-list entry size 239. The second block totals 30 bytes / 74 work
# units / 242 entry-size units.
FIRST_BLOCK_BYTES = 38
FIRST_WORK_UNITS = 98
FIRST_HEADER_LIST_SIZE = 239
NEXT_BLOCK_BYTES = 30
NEXT_WORK_UNITS = 74
NEXT_HEADER_LIST_SIZE = 242

# Deliberately low work budget. The three static indexed pseudo-headers cost
# 3 units; the budget is exhausted (used == 9) while Huffman-decoding the
# :authority value of the fourth field, after 3 settled block bytes.
LOW_WORK_LIMIT = 7
LOW_WORK_REJECTED_USED = 9
LOW_WORK_CONSUMED_BYTES = 3
LOW_WORK_PARTIAL_HEADERS = [
    HeaderTuple(b":method", b"GET"),
    HeaderTuple(b":path", b"/"),
    HeaderTuple(b":scheme", b"https"),
]

# Deliberately low header-list budget. The first field alone costs
# 42 entry-size units (32 overhead + 7 for ":method" + 3 for "GET").
LOW_SIZE_LIMIT = 41
LOW_SIZE_REJECTED_USED = 42
LOW_SIZE_CONSUMED_BYTES = 1


def build_consecutive_blocks() -> tuple[bytes, bytes]:
    """Encode the two tiny request sets with one normal encoder."""
    encoder = Encoder()
    first_block = encoder.encode(FIRST_REQUEST_HEADERS)
    next_block = encoder.encode(NEXT_REQUEST_HEADERS)
    assert first_block.hex() == FIRST_BLOCK_HEX
    assert next_block.hex() == NEXT_BLOCK_HEX
    return first_block, next_block


class TestDecodeQuotaRegression:
    def test_normal_encoder_blocks_decode_with_full_consumption_ledger(self) -> None:
        first_block, next_block = build_consecutive_blocks()
        decoder = Decoder()

        assert decoder.decode(first_block) == FIRST_EXPECTED
        # DecodeUsage is a NamedTuple: (bytes_consumed, work_units,
        # header_count, header_list_size).
        assert decoder.last_usage == (
            FIRST_BLOCK_BYTES, FIRST_WORK_UNITS, 5, FIRST_HEADER_LIST_SIZE,
        )

        assert decoder.decode(next_block) == NEXT_EXPECTED
        assert decoder.last_usage == (
            NEXT_BLOCK_BYTES, NEXT_WORK_UNITS, 5, NEXT_HEADER_LIST_SIZE,
        )

        # Byte 12 of the second block is 0xC0: indexed representation 64,
        # resolving to the dynamic :authority entry added by the first block.
        assert next_block[12] == 0xC0
        assert decoder.context_usable is True

    def test_low_work_quota_reports_work_and_next_block_is_rejected(self) -> None:
        first_block, next_block = build_consecutive_blocks()
        decoder = Decoder(max_decode_work=LOW_WORK_LIMIT)

        with pytest.raises(DecodeWorkLimitExceededError) as exc_info:
            decoder.decode(first_block)

        error = exc_info.value
        assert isinstance(error, HeaderDecodeLimitError)
        assert type(error) is DecodeWorkLimitExceededError
        assert error.quota == "decode_work"
        assert error.limit == LOW_WORK_LIMIT
        assert error.used == LOW_WORK_REJECTED_USED
        assert error.bytes_consumed == LOW_WORK_CONSUMED_BYTES
        assert error.partial_headers == LOW_WORK_PARTIAL_HEADERS

        # The decoder records the terminal state and the partial ledger.
        assert decoder.last_quota_error is error
        assert decoder.context_usable is False
        assert decoder.last_usage is not None
        assert decoder.last_usage.bytes_consumed == LOW_WORK_CONSUMED_BYTES
        assert decoder.last_usage.work_units == LOW_WORK_REJECTED_USED
        assert decoder.last_usage.header_count == len(LOW_WORK_PARTIAL_HEADERS)

        # The result of the next consecutive block on the rejected context is
        # explicit: the context is closed, not silently continued.
        with pytest.raises(DecoderContextClosedError):
            decoder.decode(next_block)
        assert decoder.context_usable is False

        # The samples are valid normal encoder output: a fresh HPACK context
        # decodes the same consecutive sequence and delivers both header sets.
        fresh_decoder = Decoder()
        assert fresh_decoder.decode(first_block) == FIRST_EXPECTED
        assert fresh_decoder.decode(next_block) == NEXT_EXPECTED
        assert fresh_decoder.context_usable is True

    def test_low_header_size_quota_reports_size_and_closes_context(self) -> None:
        first_block, next_block = build_consecutive_blocks()
        decoder = Decoder(max_header_list_size=LOW_SIZE_LIMIT)

        with pytest.raises(OversizedHeaderListError) as exc_info:
            decoder.decode(first_block)

        error = exc_info.value
        assert isinstance(error, HeaderDecodeLimitError)
        assert error.quota == "header_list_size"
        assert error.limit == LOW_SIZE_LIMIT
        assert error.used == LOW_SIZE_REJECTED_USED
        assert error.bytes_consumed == LOW_SIZE_CONSUMED_BYTES
        assert error.partial_headers == [HeaderTuple(b":method", b"GET")]
        assert not isinstance(error, DecodeWorkLimitExceededError)
        assert decoder.context_usable is False

        with pytest.raises(DecoderContextClosedError):
            decoder.decode(next_block)

    def test_both_quotas_set_reports_the_quota_that_actually_fired(self) -> None:
        first_block, _ = build_consecutive_blocks()

        # Tight work budget with a generous size budget: work rejection wins
        # while Huffman decoding, and the error names the work quota.
        work_tight = Decoder(
            max_header_list_size=65_536,
            max_decode_work=LOW_WORK_LIMIT,
        )
        with pytest.raises(DecodeWorkLimitExceededError) as exc_info:
            work_tight.decode(first_block)
        assert exc_info.value.quota == "decode_work"
        assert work_tight.context_usable is False

        # Generous work budget with a tight size budget: the delivered-size
        # quota fires on the first field.
        size_tight = Decoder(
            max_header_list_size=LOW_SIZE_LIMIT,
            max_decode_work=10_000,
        )
        with pytest.raises(OversizedHeaderListError) as exc_info:
            size_tight.decode(first_block)
        assert exc_info.value.quota == "header_list_size"
        assert size_tight.context_usable is False

    def test_reusing_rejected_context_raises_hpack_decoding_error(self) -> None:
        first_block, next_block = build_consecutive_blocks()
        decoder = Decoder(max_decode_work=0)

        with pytest.raises(DecodeWorkLimitExceededError):
            decoder.decode(first_block)
        assert decoder.context_usable is False

        with pytest.raises(HPACKDecodingError):
            decoder.decode(next_block)

    @pytest.mark.parametrize("bad_work_limit", [-1, -100, 1.5, "7"])
    def test_invalid_work_quota_is_rejected_at_construction(self, bad_work_limit: object) -> None:
        with pytest.raises(ValueError, match="max_decode_work"):
            Decoder(max_decode_work=bad_work_limit)  # type: ignore[arg-type]

    def test_changing_work_quota_after_rejection_does_not_revive_context(self) -> None:
        first_block, next_block = build_consecutive_blocks()
        decoder = Decoder(max_decode_work=LOW_WORK_LIMIT)

        with pytest.raises(DecodeWorkLimitExceededError):
            decoder.decode(first_block)

        # Tuning the budget between calls cannot reopen a context that the
        # quota rejection invalidated.
        decoder.max_decode_work = 10_000
        with pytest.raises(DecoderContextClosedError):
            decoder.decode(next_block)
