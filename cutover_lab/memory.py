"""Bounded-memory instrumentation for a single export stream."""
from __future__ import annotations

import os
import threading
import time
import tracemalloc
from dataclasses import dataclass


def read_rss_kib() -> int:
    """Current resident set size from /proc (Linux lab); 0 elsewhere."""
    try:
        with open("/proc/self/status", "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def read_hwm_kib() -> int:
    try:
        with open("/proc/self/status", "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


@dataclass
class MemoryReport:
    traced_peak_bytes: int
    rss_start_kib: int
    rss_peak_kib: int
    hwm_kib: int
    elapsed_s: float

    @property
    def traced_peak_mib(self) -> float:
        return round(self.traced_peak_bytes / (1024 * 1024), 3)

    def to_dict(self) -> dict:
        return {
            "traced_peak_bytes": self.traced_peak_bytes,
            "traced_peak_mib": self.traced_peak_mib,
            "rss_start_mib": round(self.rss_start_kib / 1024, 2),
            "rss_peak_mib": round(self.rss_peak_kib / 1024, 2),
            "rss_delta_mib": round(max(0, self.rss_peak_kib - self.rss_start_kib) / 1024, 2),
            "process_hwm_mib": round(self.hwm_kib / 1024, 2),
            "elapsed_s": round(self.elapsed_s, 3),
            "limit_mib": 12,
            "within_limit": self.traced_peak_mib <= 12.0,
        }


class StreamMemoryMeter:
    """Start/stop tracemalloc plus a lightweight RSS sampler thread."""

    def __init__(self, sample_interval: float = 0.02):
        self.sample_interval = sample_interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.rss_start_kib = read_rss_kib()
        self.rss_peak_kib = self.rss_start_kib
        self._t0 = 0.0

    def _sample(self) -> None:
        while not self._stop.wait(self.sample_interval):
            rss = read_rss_kib()
            if rss > self.rss_peak_kib:
                self.rss_peak_kib = rss

    def __enter__(self) -> "StreamMemoryMeter":
        tracemalloc.start(25)
        self._t0 = time.monotonic()
        self._thread = threading.Thread(target=self._sample, name="rss-sampler", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self._peak = peak
        self._elapsed = time.monotonic() - self._t0
        # One final RSS read after the stream; HWM is the process high-water.
        self.rss_peak_kib = max(self.rss_peak_kib, read_rss_kib(), read_hwm_kib())
        self.report = MemoryReport(
            traced_peak_bytes=peak,
            rss_start_kib=self.rss_start_kib,
            rss_peak_kib=self.rss_peak_kib,
            hwm_kib=read_hwm_kib(),
            elapsed_s=self._elapsed,
        )
