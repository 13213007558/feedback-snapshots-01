"""Latency measurement, percentiles, and a per-route memory guard.

Two service-level objectives are enforced here:

* small-batch receipt P99 under 180 ms;
* extra memory used by a single route under 20 MiB.

Memory is measured with :mod:`tracemalloc` (Python allocations, portable and
container-friendly) and cross-checked, where available, against RSS from
:mod:`resource`. The guard records the peak and exposes an explicit verdict
rather than only printing a number.
"""

from __future__ import annotations

import dataclasses
import math
import time
import tracemalloc
from dataclasses import dataclass, field

P99_LIMIT_MS = 180.0
MEMORY_LIMIT_BYTES = 20 * 1024 * 1024  # 20 MiB


@dataclass(slots=True)
class LatencyStats:
    samples_ms: list[float] = field(default_factory=list)

    def add(self, elapsed_ms: float) -> None:
        self.samples_ms.append(elapsed_ms)

    @staticmethod
    def percentile(values: list[float], pct: float) -> float:
        if not values:
            raise ValueError("no samples")
        if not 0 < pct <= 100:
            raise ValueError("pct must be in (0, 100]")
        ordered = sorted(values)
        if len(ordered) == 1:
            return ordered[0]
        # Nearest-rank method: ceil(p/100 * N), clamped to the last element.
        index = min(len(ordered) - 1, math.ceil(pct / 100.0 * len(ordered)) - 1)
        return ordered[index]

    @property
    def p99_ms(self) -> float:
        return self.percentile(self.samples_ms, 99.0)

    @property
    def count(self) -> int:
        return len(self.samples_ms)

    def meets_p99_objective(self, limit_ms: float = P99_LIMIT_MS) -> bool:
        return bool(self.samples_ms) and self.p99_ms < limit_ms

    def as_dict(self) -> dict[str, float]:
        ordered = sorted(self.samples_ms)
        return {
            "count": float(self.count),
            "min_ms": ordered[0],
            "p50_ms": self.percentile(ordered, 50.0),
            "p99_ms": self.p99_ms,
            "max_ms": ordered[-1],
        }


class Timer:
    """Context manager recording one small-batch receipt latency."""

    def __init__(self, stats: LatencyStats) -> None:
        self._stats = stats
        self._start = 0.0
        self.elapsed_ms = 0.0

    def __enter__(self) -> "Timer":
        self._start = time.perf_counter()
        return self

    def __exit__(self, *exc: object) -> None:
        self.elapsed_ms = (time.perf_counter() - self._start) * 1000.0
        self._stats.add(self.elapsed_ms)


@dataclass(slots=True)
class MemoryReading:
    peak_python_bytes: int
    rss_delta_bytes: int | None
    limit_bytes: int

    @property
    def peak_mib(self) -> float:
        return self.peak_python_bytes / (1024 * 1024)

    @property
    def within_limit(self) -> bool:
        # tracemalloc measures the extra Python allocations owned by the
        # route and is the authoritative, portable signal.
        if self.peak_python_bytes >= self.limit_bytes:
            return False
        # ru_maxrss is monotonic and coarse; only a positive overshoot can
        # violate the limit, a zero/negative delta is simply non-informative.
        if self.rss_delta_bytes is not None and self.rss_delta_bytes >= 0:
            return self.rss_delta_bytes < self.limit_bytes
        return True


class MemoryGuard:
    """Measure extra allocations produced by one route's workload."""

    def __init__(self, limit_bytes: int = MEMORY_LIMIT_BYTES) -> None:
        self._limit = limit_bytes
        self._rss_before: int | None = None
        self._running = False

    @staticmethod
    def _rss_bytes() -> int | None:
        try:
            import resource
            import sys

            usage = resource.getrusage(resource.RUSAGE_SELF)
            # ru_maxrss is bytes on macOS and kilobytes on Linux/BSD.
            if sys.platform == "darwin":
                return int(usage.ru_maxrss)
            return int(usage.ru_maxrss) * 1024
        except Exception:
            return None

    def __enter__(self) -> "MemoryGuard":
        tracemalloc.start()
        self._rss_before = self._rss_bytes()
        self._running = True
        return self

    def reading(self) -> MemoryReading:
        if not self._running:
            raise RuntimeError("MemoryGuard must be used as a context manager")
        _, peak = tracemalloc.get_traced_memory()
        rss_now = self._rss_bytes()
        rss_delta = (
            rss_now - self._rss_before
            if rss_now is not None and self._rss_before is not None
            else None
        )
        return MemoryReading(
            peak_python_bytes=peak,
            rss_delta_bytes=rss_delta,
            limit_bytes=self._limit,
        )

    def __exit__(self, *exc: object) -> None:
        tracemalloc.stop()
        self._running = False


def assert_objectives(
    stats: LatencyStats,
    reading: MemoryReading,
    *,
    p99_limit_ms: float = P99_LIMIT_MS,
) -> dict[str, object]:
    """Return a compact report and raise if an SLO is violated."""
    report = {
        "latency": stats.as_dict(),
        "memory": dataclasses.asdict(reading),
        "p99_ok": stats.meets_p99_objective(p99_limit_ms),
        "memory_ok": reading.within_limit,
    }
    if not report["p99_ok"]:
        raise AssertionError(
            f"P99 {stats.p99_ms:.2f}ms exceeds {p99_limit_ms}ms"
        )
    if not report["memory_ok"]:
        raise AssertionError(
            f"memory peak {reading.peak_mib:.2f} MiB exceeds"
            f" {reading.limit_bytes / (1024 * 1024):.0f} MiB"
        )
    return report
