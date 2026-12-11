"""Lightweight overhead measurements for the P99 <= +50 ms acceptance.

Two costs are measured:

* the gate's own hot-path acquire latency when slots are available (the new
  control code must be cheap); and
* healthy tiny-job execution latency with a bare Dramatiq Worker versus the
  same path behind :class:`RateLimitMiddleware` with a queue filter that
  does not match (the neighbor-queue case).
"""

from __future__ import annotations

import statistics
import threading
import time
from typing import Any

from dramatiq import Actor, Worker
from dramatiq.brokers.stub import StubBroker
from dramatiq.middleware.rate_limit import RateLimitMiddleware
from dramatiq.rate_limits.paced import PacedRateLimiter


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))
    return ordered[index]


def gate_acquire_latency_ms(*, limit: int = 100_000, calls: int = 1000) -> dict[str, float]:
    gate = PacedRateLimiter(limit=limit)
    for _ in range(64):
        assert gate.wait_for_slot(timeout=1)
    samples: list[float] = []
    for _ in range(calls):
        started = time.perf_counter()
        assert gate.wait_for_slot(timeout=1)
        samples.append((time.perf_counter() - started) * 1000.0)
    gate.close()
    return {
        "calls": float(calls),
        "p50_ms": percentile(samples, 0.50),
        "p99_ms": percentile(samples, 0.99),
        "max_ms": max(samples),
        "mean_ms": statistics.fmean(samples),
    }


def _run_healthy_worker(*, gated_middleware: bool, jobs: int = 120, sleep_seconds: float = 0.005) -> dict[str, float]:
    broker = StubBroker()
    latencies: list[float] = []
    lock = threading.Lock()

    def healthy_job(business_id: str) -> None:
        started = time.perf_counter()
        time.sleep(sleep_seconds)
        with lock:
            latencies.append((time.perf_counter() - started) * 1000.0)

    if gated_middleware:
        gate = PacedRateLimiter(limit=10_000)
        broker.add_middleware(RateLimitMiddleware(gate=gate, queues={"some-other-group"}))

    actor = Actor(
        healthy_job,
        broker=broker,
        actor_name="bench_healthy_job",
        queue_name="healthy",
        priority=0,
        options={"max_retries": 0},
    )
    worker = Worker(broker, queues={"healthy"}, worker_threads=4, worker_timeout=20)
    worker.start()
    try:
        for index in range(jobs):
            actor.send(f"H-{index:04d}")
        deadline = time.monotonic() + 30
        while len(latencies) < jobs and time.monotonic() < deadline:
            time.sleep(0.02)
        worker.stop()
        broker.close()
    except BaseException:
        worker.stop()
        broker.close()
        raise

    return {
        "jobs": float(len(latencies)),
        "p50_ms": percentile(latencies, 0.50),
        "p99_ms": percentile(latencies, 0.99),
        "max_ms": max(latencies) if latencies else 0.0,
        "sleep_ms": sleep_seconds * 1000,
    }


def health_overhead() -> dict[str, Any]:
    baseline = _run_healthy_worker(gated_middleware=False)
    controlled = _run_healthy_worker(gated_middleware=True)
    delta_p99 = controlled["p99_ms"] - baseline["p99_ms"]
    gate = gate_acquire_latency_ms()
    return {
        "baseline": baseline,
        "middleware_filter": controlled,
        "delta_p99_ms": delta_p99,
        "gate_acquire": gate,
        "acceptance_p99_increase_ms_limit": 50.0,
        "passed": delta_p99 <= 50.0 and gate["p99_ms"] <= 50.0,
    }


if __name__ == "__main__":
    import json

    print(json.dumps(health_overhead(), indent=2, ensure_ascii=False))
