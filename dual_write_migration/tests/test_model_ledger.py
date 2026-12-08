"""Unit tests for the immutable model and the ack correlation ledger."""

from datetime import datetime, timedelta, timezone

import pytest

from dualwrite.ledger import SegmentLedger, SegmentState
from dualwrite.model import Ack, Segment, SegmentRecord, Target, new_segment_id


def _record(seq: int) -> SegmentRecord:
    return SegmentRecord(
        business_seq=seq,
        captured_at=datetime(2026, 1, 1, tzinfo=timezone.utc)
        + timedelta(microseconds=seq),
        payload=b"Zbody\xa5",
        sensor="s1",
    )


def _segment(start: int, n: int = 3) -> Segment:
    return Segment(
        segment_id=new_segment_id(),
        start_seq=start,
        records=tuple(_record(start + i) for i in range(n)),
    )


def test_segment_retry_keeps_identity():
    seg = _segment(0)
    retried = seg.next_attempt()
    assert retried.segment_id == seg.segment_id
    assert retried.attempt == seg.attempt + 1
    assert retried.records == seg.records
    assert retried.start_seq == seg.start_seq


def test_segment_requires_gapless_sequences():
    records = (_record(0), _record(2))
    with pytest.raises(ValueError):
        Segment(segment_id=new_segment_id(), start_seq=0, records=records)


def test_record_requires_timezone_aware_timestamp():
    with pytest.raises(ValueError):
        SegmentRecord(
            business_seq=0,
            captured_at=datetime(2026, 1, 1),
            payload=b"x",
            sensor="s1",
        )


def test_ledger_accepts_receipt_only_for_known_segment():
    ledger = SegmentLedger(max_inflight=8)
    seg = _segment(0)
    ledger.register(seg)
    ledger.mark_in_flight(seg.segment_id, Target.STAGING)

    stranger = Ack(
        segment_id=new_segment_id(),
        target=Target.STAGING,
        attempt=1,
        rowcount=3,
    )
    # The historical bug would silently book this against an in-flight slot.
    assert ledger.record_ack(stranger) is False
    assert ledger.state_of(seg.segment_id) is SegmentState.IN_FLIGHT


def test_ledger_rejects_stale_attempt_receipt():
    ledger = SegmentLedger(max_inflight=8)
    seg = _segment(0)
    ledger.register(seg)
    ledger.mark_in_flight(seg.segment_id, Target.STAGING)
    retried = ledger.schedule_retry(seg.segment_id)  # attempt is now 2
    ledger.mark_in_flight(seg.segment_id, Target.STAGING)
    assert retried.attempt == 2

    stale = Ack(
        segment_id=seg.segment_id,
        target=Target.STAGING,
        attempt=1,
        rowcount=3,
    )
    assert ledger.record_ack(stale) is False

    current = Ack(
        segment_id=seg.segment_id,
        target=Target.STAGING,
        attempt=2,
        rowcount=3,
    )
    assert ledger.record_ack(current) is True
    assert ledger.state_of(seg.segment_id) is SegmentState.ACCEPTED


def test_ledger_rejects_duplicate_registration():
    ledger = SegmentLedger(max_inflight=8)
    seg = _segment(0)
    ledger.register(seg)
    with pytest.raises(KeyError):
        ledger.register(seg)


def test_ledger_capacity_backpressure():
    ledger = SegmentLedger(max_inflight=1)
    ledger.register(_segment(0))
    with pytest.raises(OverflowError):
        ledger.register(_segment(3))


def test_ledger_failure_then_retry_then_ack_lifecycle():
    ledger = SegmentLedger(max_inflight=8)
    seg = _segment(0)
    ledger.register(seg)
    ledger.mark_in_flight(seg.segment_id, Target.STAGING)
    assert ledger.record_failure(
        seg.segment_id, Target.STAGING, 1, "boom"
    )
    assert ledger.state_of(seg.segment_id) is SegmentState.FAILED

    retried = ledger.schedule_retry(seg.segment_id)
    ledger.mark_in_flight(seg.segment_id, Target.STAGING)
    ack = Ack(
        segment_id=seg.segment_id,
        target=Target.STAGING,
        attempt=retried.attempt,
        rowcount=seg.size,
    )
    assert ledger.record_ack(ack)
    assert ledger.state_of(seg.segment_id) is SegmentState.ACCEPTED
    assert ledger.ack_for(seg.segment_id, Target.STAGING).attempt == 2
