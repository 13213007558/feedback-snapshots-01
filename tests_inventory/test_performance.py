"""Independent-batch latency and zero-failure cutover guarantees."""

from __future__ import annotations

import statistics
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import pytest

from inventory.batch import Batch
from inventory.dualwrite import CutoverState
from inventory.reconcile import sweep

pytestmark = pytest.mark.perf

SAMPLES = 200
ITEMS_PER_BATCH = 30


def _batch(seq) -> Batch:
    bid = next(seq)
    return Batch(
        batch_id=bid,
        customer_id=9400,
        items=tuple(f"p-{bid}-{i}" for i in range(1, ITEMS_PER_BATCH + 1)),
    )


def test_independent_batches_p99_under_100ms(writer, batch_id_seq):
    # Warm both pools before measuring so connection setup is excluded.
    writer.old.pool.check()
    writer.new.pool.check()

    latencies_ms: list[float] = []
    failures: list[Exception] = []
    for _ in range(SAMPLES):
        batch = _batch(batch_id_seq)
        start = time.monotonic()
        try:
            report = writer.submit_batch(batch)
            if not report.complete:
                failures.append(AssertionError(f"incomplete report: {report}"))
        except Exception as exc:  # pragma: no cover - reported below
            failures.append(exc)
        latencies_ms.append((time.monotonic() - start) * 1000.0)

    assert failures == []
    p99 = statistics.quantiles(latencies_ms, n=100, method="inclusive")[98]
    p50 = statistics.median(latencies_ms)
    print(
        f"\ndual-write n={SAMPLES} p50={p50:.2f}ms p99={p99:.2f}ms "
        f"max={max(latencies_ms):.2f}ms"
    )
    assert p99 < 100.0, f"p99 {p99:.2f}ms exceeded 100ms"

    for store in (writer.old, writer.new):
        assert store.find_orphans() == []
        assert sweep(store).healthy is True


def test_three_customers_concurrent_zero_failure(writer, batch_id_seq):
    """Three concurrent customers, 30-item batches, dual write, zero failure."""
    per_customer = 40
    results: list[tuple[int, bool]] = []

    def customer(customer_id: int) -> list[tuple[int, bool]]:
        local: list[tuple[int, bool]] = []
        for step in range(per_customer):
            batch = Batch(
                batch_id=next(batch_id_seq),
                customer_id=customer_id,
                items=tuple(
                    f"cust{customer_id}-{step}-{i}" for i in range(ITEMS_PER_BATCH)
                ),
            )
            report = writer.submit_batch(batch)
            local.append((batch.batch_id, report.complete))
        return local

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(customer, 9500 + idx) for idx in range(3)]
        for future in as_completed(futures):
            results.extend(future.result())

    assert len(results) == 3 * per_customer
    assert all(ok for _, ok in results), "an independent batch failed"

    for store in (writer.old, writer.new):
        assert sweep(store).healthy is True
    for batch_id, _ in results:
        assert writer.old.is_committed(batch_id)
        assert writer.new.is_committed(batch_id)


def test_cutover_state_advances_without_failure(writer, batch_id_seq):
    """Sequential state machine: each stage writes exactly its authorities."""
    expected = {
        CutoverState.OLD_ONLY: (True, False),
        CutoverState.DUAL: (True, True),
        CutoverState.NEW_ONLY: (False, True),
    }
    for state, (on_old, on_new) in expected.items():
        writer.set_state(state)
        batch = _batch(batch_id_seq)
        report = writer.submit_batch(batch)
        assert report.complete is True, state
        assert writer.old.is_committed(batch.batch_id) is on_old
        assert writer.new.is_committed(batch.batch_id) is on_new

    writer.set_state(CutoverState.DUAL)
