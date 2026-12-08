"""Concurrency checks mirroring several independent writer containers.

Each worker uses a disjoint sequence band (as the container replicas do) and
shares the router/ledger. The ledger must remain internally consistent and no
receipt may be lost or misattributed under parallel routing.
"""

from concurrent.futures import ThreadPoolExecutor

from dualwrite.endpoints import EndpointConfig, build_memory_endpoints
from dualwrite.ledger import SegmentLedger, SegmentState
from dualwrite.model import Target
from dualwrite.router import CorrelationPolicy, DualWriteRouter, RouterConfig
from dualwrite.traffic import TrafficGenerator


def _router():
    legacy_cfg = EndpointConfig("legacy", "acq_legacy")
    staging_cfg = EndpointConfig("staging", "acq_staging")
    legacy_ep, staging_ep = build_memory_endpoints(legacy_cfg, staging_cfg)
    ledger = SegmentLedger(max_inflight=10_000)
    return (
        DualWriteRouter(
            legacy_ep,
            staging_ep,
            ledger,
            RouterConfig(),
            policy=CorrelationPolicy.SEGMENT_ID,
        ),
        ledger,
        legacy_ep.backend,
        staging_ep.backend,
    )


def test_parallel_workers_reconcile_without_losing_receipts():
    router, ledger, legacy_be, staging_be = _router()
    replicas = 4
    per_replica = 60

    def worker(replica: int) -> int:
        start = replica * 100_000
        gen = TrafficGenerator(batch_size=5, start_seq=start)
        routed = 0
        for _ in range(per_replica):
            router.route(gen.segment())
            routed += 1
        return routed

    with ThreadPoolExecutor(max_workers=replicas) as pool:
        counts = list(pool.map(worker, range(replicas)))

    assert sum(counts) == replicas * per_replica
    # Every registered segment reached ACCEPTED on both targets.
    snapshot = ledger.snapshot()
    assert len(snapshot) == replicas * per_replica
    assert all(info["state"] == SegmentState.ACCEPTED.value
               for info in snapshot.values())
    assert all(
        set(info["acks"]) == {Target.LEGACY.value, Target.STAGING.value}
        for info in snapshot.values()
    )
    assert legacy_be.stored_seqs == staging_be.stored_seqs
    expected = {
        seq
        for replica in range(replicas)
        for seq in range(replica * 100_000, replica * 100_000 + per_replica * 5)
    }
    assert legacy_be.stored_seqs == expected


def test_bounded_queue_applies_backpressure():
    from dualwrite.traffic import BoundedQueue, TrafficGenerator

    queue_ = BoundedQueue(capacity=2)
    gen = TrafficGenerator()
    queue_.put(gen.segment())
    queue_.put(gen.segment())
    assert queue_.qsize() == 2
    got = queue_.get(timeout=1)
    assert got.size > 0
    assert queue_.qsize() == 1
