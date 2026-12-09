"""Latency budget: non-conflicting writes stay fast and never fail."""

from __future__ import annotations

import asyncio
import time

from reservation import (
    InMemoryReservationDB,
    InMemoryReceiptStore,
    ReservationOutcome,
    ReservationService,
)

from .conftest import make_request

P99_BUDGET_MS = 90.0


def percentile(samples, pct):
    ordered = sorted(samples)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, round((pct / 100.0) * (len(ordered) - 1)))
    return ordered[index] * 1000.0


async def test_non_conflicting_writes_zero_failures_and_p99_under_budget():
    db = InMemoryReservationDB()
    receipts = InMemoryReceiptStore()
    service = ReservationService(db, receipt_store=receipts)

    total = 200
    latencies = []

    async def timed_reserve(index):
        request = make_request(f"PERF-{index}", hour=index)
        start = time.perf_counter()
        outcome = await service.reserve(request)
        latencies.append(time.perf_counter() - start)
        return outcome

    # Spread writers across independent resources/slots so nothing conflicts.
    outcomes = await asyncio.gather(
        *[timed_reserve(i) for i in range(total)]
    )

    failures = [o for o in outcomes if o is not ReservationOutcome.CONFIRMED]
    assert failures == []
    assert len(latencies) == total
    p99 = percentile(latencies, 99)
    assert p99 < P99_BUDGET_MS, f"P99 {p99:.2f}ms exceeded {P99_BUDGET_MS}ms"


async def test_mixed_hot_and_cold_writes_keep_cold_path_fast():
    db = InMemoryReservationDB()
    service = ReservationService(db)
    # Warm up the path.
    await service.reserve(make_request("WARM", hour=0))

    cold_latencies = []

    async def cold_write(index):
        request = make_request(f"COLD-{index}", resource_id=f"res-{index}",
                               hour=index)
        start = time.perf_counter()
        outcome = await service.reserve(request)
        cold_latencies.append(time.perf_counter() - start)
        return outcome

    hot_request = make_request("HOT", resource_id="hot-res", hour=20)

    async def hot_retry():
        return await service.reserve(hot_request)

    cold = asyncio.gather(*[cold_write(i) for i in range(100)])
    hot = asyncio.gather(*[hot_retry() for _ in range(25)])
    cold_outcomes, hot_outcomes = await asyncio.gather(cold, hot)

    assert all(o is ReservationOutcome.CONFIRMED for o in cold_outcomes)
    assert sum(o is ReservationOutcome.CONFIRMED for o in hot_outcomes) == 1
    assert percentile(cold_latencies, 99) < P99_BUDGET_MS
