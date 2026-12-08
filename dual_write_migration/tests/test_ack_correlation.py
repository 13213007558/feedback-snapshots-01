"""Regression test for the acknowledgement misattribution incident.

Historical defect: a segment rejected by the staging end was retried, and the
*next* segment's receipt was booked against the retry slot, so the retry
appeared acknowledged while the genuine owner was never confirmed.

The fix keys every receipt to the immutable ``segment_id`` and lets the ledger
refuse unknown or stale receipts. This test drives both the old slot policy
and the fixed policy through the identical interleaving.
"""

from dualwrite.endpoints import EndpointConfig, build_memory_endpoints
from dualwrite.ledger import SegmentLedger, SegmentState
from dualwrite.model import Target
from dualwrite.router import CorrelationPolicy, DualWriteRouter, RouterConfig
from dualwrite.traffic import TrafficGenerator


def _router(policy: CorrelationPolicy):
    legacy_cfg = EndpointConfig("legacy", "acq_legacy")
    staging_cfg = EndpointConfig("staging", "acq_staging")
    legacy_ep, staging_ep = build_memory_endpoints(legacy_cfg, staging_cfg)
    ledger = SegmentLedger(max_inflight=64)
    router = DualWriteRouter(
        legacy_ep,
        staging_ep,
        ledger,
        RouterConfig(staging_failover_threshold=10),
        policy=policy,
    )
    return router, staging_ep.backend, ledger


def test_slot_policy_misattributes_neighbour_receipt():
    router, staging_be, ledger = _router(CorrelationPolicy.SLOT)
    gen = TrafficGenerator(batch_size=2)

    # Slot 0 holds segment A, which staging rejects.
    seg_a = gen.segment()
    staging_be.fail_seqs = set(range(seg_a.start_seq, seg_a.end_seq + 1))
    router.route(seg_a, slot=0)
    assert ledger.state_of(seg_a.segment_id) is SegmentState.FAILED

    # Slot 0 is reused for the next segment B while A awaits retry.
    seg_b = gen.segment()
    staging_be.fail_seqs.clear()
    router.route(seg_b, slot=0)

    # The bug: B's receipt is booked against the slot's current occupant in a
    # way that leaves A without its own staging acknowledgement.
    assert not ledger.has_ack(seg_a.segment_id, Target.STAGING)
    # A still must not look acknowledged merely because a neighbour succeeded.
    assert ledger.state_of(seg_a.segment_id) is not SegmentState.ACCEPTED


def test_segment_id_policy_correctly_correlates_retry():
    router, staging_be, ledger = _router(CorrelationPolicy.SEGMENT_ID)
    gen = TrafficGenerator(batch_size=2)

    seg_a = gen.segment()
    a_seqs = set(range(seg_a.start_seq, seg_a.end_seq + 1))
    staging_be.fail_seqs = a_seqs
    result_a = router.route(seg_a)
    assert not result_a.staging.ok
    assert result_a.legacy.ok

    seg_b = gen.segment()
    staging_be.fail_seqs.clear()
    result_b = router.route(seg_b)
    assert result_b.staging.ok

    # B's receipt belongs to B; A is still unacknowledged on staging.
    assert ledger.has_ack(seg_b.segment_id, Target.STAGING)
    assert not ledger.has_ack(seg_a.segment_id, Target.STAGING)

    # Re-sending A under its stable id finally books A's own receipt, and no
    # other segment's state is touched.
    retry = router.retry_missing_on_staging(seg_a.segment_id)
    assert retry.staging.ok
    assert ledger.has_ack(seg_a.segment_id, Target.STAGING)
    assert ledger.ack_for(seg_a.segment_id, Target.STAGING).attempt == 2
    assert ledger.state_of(seg_a.segment_id) is SegmentState.ACCEPTED
    assert ledger.ack_for(seg_b.segment_id, Target.STAGING).attempt == 1


def test_unknown_segment_receipt_is_refused_under_fixed_policy():
    router, _staging_be, ledger = _router(CorrelationPolicy.SEGMENT_ID)
    from dualwrite.model import Ack, new_segment_id

    accepted = ledger.record_ack(
        Ack(
            segment_id=new_segment_id(),
            target=Target.STAGING,
            attempt=1,
            rowcount=1,
        )
    )
    assert accepted is False
