"""End-to-end migration scenarios executed against the in-memory backends.

The harness reproduces the operational story without needing a live server,
while using the exact router/ledger/endpoint code that the real containers
use. Three scenarios are provided:

* :func:`scenario_continuous_success` – steady dual writes;
* :func:`scenario_midstream_failure_then_retry` – one segment rejected by
  staging, accepted by legacy, then re-sent so both ends hold it;
* :func:`scenario_hot_failover` – staging fails mid-stream, traffic cuts over
  to legacy only, then recovery re-duals and back-fills the gap.

A background thread keeps submitting *other* acquisition requests the whole
time, and every small-batch receipt is timed for the P99 objective.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

from .endpoints import (
    EndpointConfig,
    MemoryBackend,
    build_memory_endpoints,
)
from .ledger import SegmentLedger
from .metrics import LatencyStats, MemoryGuard, Timer, assert_objectives
from .model import Segment, Target
from .reconcile import (
    ReconcileReport,
    assert_complete_for_segment,
    reconcile,
    reconcile_scope,
    rows_from_memory,
)
from .router import CorrelationPolicy, DualWriteRouter, RouterConfig
from .traffic import TrafficGenerator

STRICT_MESSAGE = "strict bytea envelope missing framing bytes"


@dataclass(slots=True)
class ScenarioResult:
    name: str
    router: DualWriteRouter
    legacy_backend: MemoryBackend
    staging_backend: MemoryBackend
    report: ReconcileReport
    objectives: dict[str, object]
    events: list[str] = field(default_factory=list)
    background_segments: int = 0


def _build_router(
    *,
    fail_seqs: set[int] | None = None,
    fail_all: bool = False,
    message: str = STRICT_MESSAGE,
    policy: CorrelationPolicy = CorrelationPolicy.SEGMENT_ID,
    max_inflight: int = 4096,
) -> tuple[DualWriteRouter, MemoryBackend, MemoryBackend]:
    legacy_cfg = EndpointConfig(name="legacy", table="acq_legacy")
    staging_cfg = EndpointConfig(name="staging", table="acq_staging")
    legacy_ep, staging_ep = build_memory_endpoints(
        legacy_cfg,
        staging_cfg,
        staging_fail_seqs=fail_seqs,
        fault_message=message,
        staging_fail_all=fail_all,
    )
    ledger = SegmentLedger(max_inflight=max_inflight)
    router = DualWriteRouter(
        legacy=legacy_ep,
        staging=staging_ep,
        ledger=ledger,
        config=RouterConfig(staging_failover_threshold=1),
        policy=policy,
    )
    return router, legacy_ep.backend, staging_ep.backend


def _background_traffic(
    stop: threading.Event,
    generator: TrafficGenerator,
    router_holder: dict[str, DualWriteRouter],
    stats: LatencyStats,
    counter: list[int],
) -> None:
    """Continuously submit other, healthy acquisition requests."""
    while not stop.is_set():
        segment = generator.segment(records=4)
        router = router_holder["router"]
        with Timer(stats):
            router.route(segment)
        counter[0] += 1


def _start_background(
    router: DualWriteRouter, stats: LatencyStats
) -> tuple[threading.Event, threading.Thread, list[int]]:
    stop = threading.Event()
    counter = [0]
    # Background traffic uses a high, disjoint sequence band so its business
    # sequences never collide with the foreground batch under assertion.
    worker = threading.Thread(
        target=_background_traffic,
        args=(
            stop,
            TrafficGenerator(batch_size=4, start_seq=1_000_000),
            {"router": router},
            stats,
            counter,
        ),
        daemon=True,
    )
    worker.start()
    return stop, worker, counter


# --------------------------------------------------------------------------- #
# Scenario 1: continuous dual success
# --------------------------------------------------------------------------- #
def scenario_continuous_success(
    segments: int = 200,
    policy: CorrelationPolicy = CorrelationPolicy.SEGMENT_ID,
) -> ScenarioResult:
    router, legacy_be, staging_be = _build_router(policy=policy)
    gen = TrafficGenerator(batch_size=6)
    stats = LatencyStats()
    events: list[str] = []

    with MemoryGuard() as guard:
        for _ in range(segments):
            seg = gen.segment()
            with Timer(stats):
                result = router.route(seg)
            if set(result.stored_targets) != {Target.LEGACY, Target.STAGING}:
                raise AssertionError("continuous scenario lost a target")
        objectives = assert_objectives(stats, guard.reading())

    report = reconcile(rows_from_memory(legacy_be), rows_from_memory(staging_be))
    if not report.exact_match:
        raise AssertionError(f"continuous reconcile failed: {report}")
    events.append(f"dual-wrote {segments} segments to both targets")
    return ScenarioResult(
        name="continuous_success",
        router=router,
        legacy_backend=legacy_be,
        staging_backend=staging_be,
        report=report,
        objectives=objectives,
        events=events,
    )


# --------------------------------------------------------------------------- #
# Scenario 2: mid-stream staging rejection, then retry
# --------------------------------------------------------------------------- #
def scenario_midstream_failure_then_retry(
    policy: CorrelationPolicy = CorrelationPolicy.SEGMENT_ID,
) -> ScenarioResult:
    router, legacy_be, staging_be = _build_router(policy=policy)
    gen = TrafficGenerator(batch_size=6)
    stats = LatencyStats()
    events: list[str] = []
    stop, worker, bg_counter = _start_background(router, stats)

    try:
        with MemoryGuard() as guard:
            first = gen.segment()
            router.route(first)

            # A well-formed middle segment hits a *transient* staging fault
            # (connection/COPY abort), while the legacy end accepts it fully.
            # Because the data itself is valid, the same segment id can be
            # re-sent successfully once staging recovers.
            middle = gen.segment()
            middle_seqs = set(range(middle.start_seq, middle.end_seq + 1))
            staging_be.fail_seqs = middle_seqs
            result = router.route(middle)
            assert result.staging is not None and not result.staging.ok
            assert result.legacy is not None and result.legacy.ok
            events.append(
                f"segment {middle.segment_id[:8]} rejected by staging,"
                " accepted by legacy"
            )

            after = gen.segment()
            router.route(after)

            stop.set()
            worker.join(timeout=5)

            # Clear the transient fault and retry under the same segment id.
            staging_be.fail_seqs = set()
            router.mark_staging_recovered()
            retry = router.retry_missing_on_staging(middle.segment_id)
            if not retry.staging or not retry.staging.ok:
                raise AssertionError("retry of rejected segment did not succeed")
            events.append(
                "re-sent rejected segment; staging now holds a full copy"
            )
            objectives = assert_objectives(stats, guard.reading())
    finally:
        stop.set()
        worker.join(timeout=5)

    legacy_rows = rows_from_memory(legacy_be)
    staging_rows = rows_from_memory(staging_be)
    report = reconcile(legacy_rows, staging_rows)
    expected = list(range(middle.start_seq, middle.end_seq + 1))
    scoped = reconcile_scope(legacy_rows, staging_rows, expected)
    assert_complete_for_segment(
        scoped, expected, target=Target.LEGACY, rows=legacy_rows
    )
    assert_complete_for_segment(
        scoped, expected, target=Target.STAGING, rows=staging_rows
    )
    if not scoped.exact_match:
        raise AssertionError(f"retry reconcile failed: {scoped}")

    return ScenarioResult(
        name="midstream_failure_then_retry",
        router=router,
        legacy_backend=legacy_be,
        staging_backend=staging_be,
        report=report,
        objectives=objectives,
        events=events,
        background_segments=bg_counter[0],
    )


# --------------------------------------------------------------------------- #
# Scenario 3: hot failover to legacy, then back-fill
# --------------------------------------------------------------------------- #
def scenario_hot_failover(
    policy: CorrelationPolicy = CorrelationPolicy.SEGMENT_ID,
) -> ScenarioResult:
    router, legacy_be, staging_be = _build_router(
        fail_all=True, message="staging unavailable", policy=policy
    )
    gen = TrafficGenerator(batch_size=6)
    stats = LatencyStats()
    events: list[str] = []
    stop, worker, bg_counter = _start_background(router, stats)

    try:
        with MemoryGuard() as guard:
            # First segment succeeds on both ends before the outage window.
            staging_be.fail_all = False
            healthy = gen.segment()
            router.route(healthy)

            # Staging goes down and stays down.
            staging_be.fail_all = True
            doomed = gen.segment()
            failed_result = router.route(doomed)
            assert failed_result.fell_back
            assert router.mode.value == "legacy_only"
            events.append(
                "staging unhealthy mid-stream; hot cut-over to legacy-only"
            )

            # New traffic keeps flowing and lands on legacy only.
            during_outage = [gen.segment() for _ in range(5)]
            for seg in during_outage:
                routed = router.route(seg)
                assert routed.stored_targets == [Target.LEGACY]

            stop.set()
            worker.join(timeout=5)

            # Recovery: clear the fault, return to dual, back-fill every gap.
            staging_be.fail_all = False
            router.mark_staging_recovered()
            ledger = router.ledger()
            missing = [
                sid for sid in ledger.snapshot()
                if not ledger.has_ack(sid, Target.STAGING)
            ]
            for sid in missing:
                backfill = router.retry_missing_on_staging(sid)
                if not backfill.staging or not backfill.staging.ok:
                    raise AssertionError(f"back-fill failed for {sid}")
            events.append(
                f"recovered; back-filled {len(missing)} segments onto staging"
            )
            objectives = assert_objectives(stats, guard.reading())
    finally:
        stop.set()
        worker.join(timeout=5)

    report = reconcile(rows_from_memory(legacy_be), rows_from_memory(staging_be))
    if not report.exact_match:
        raise AssertionError(f"failover reconcile failed: {report}")

    return ScenarioResult(
        name="hot_failover",
        router=router,
        legacy_backend=legacy_be,
        staging_backend=staging_be,
        report=report,
        objectives=objectives,
        events=events,
        background_segments=bg_counter[0],
    )


def run_all() -> list[ScenarioResult]:
    return [
        scenario_continuous_success(),
        scenario_midstream_failure_then_retry(),
        scenario_hot_failover(),
    ]
