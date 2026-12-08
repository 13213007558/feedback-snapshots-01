"""Container entrypoint: an independent dual-write worker.

Each replica owns no shared state beyond the two databases and the segment ids
it generates, so scaling the number of writer containers only adds throughput.
A worker pulls acquisition segments from its local generator, routes them
through the dual-write router, and periodically reports P99 latency and peak
Python memory so the deployment SLOs are observable.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

from .ledger import SegmentLedger
from .metrics import LatencyStats, MemoryGuard, Timer
from .real_backend import build_real_endpoints
from .router import DualWriteRouter, RouterConfig
from .traffic import TrafficGenerator


@dataclass(slots=True)
class WorkerConfig:
    legacy_dsn: str
    staging_dsn: str
    replica_id: int
    segments: int
    batch_size: int
    report_every: int = 50

    @classmethod
    def from_env(cls) -> "WorkerConfig":
        return cls(
            legacy_dsn=os.environ["DUALWRITE_LEGACY_DSN"],
            staging_dsn=os.environ["DUALWRITE_STAGING_DSN"],
            replica_id=int(os.environ.get("REPLICA_ID", "0")),
            segments=int(os.environ.get("SEGMENTS", "200")),
            batch_size=int(os.environ.get("BATCH_SIZE", "8")),
            report_every=int(os.environ.get("REPORT_EVERY", "50")),
        )


def run_worker(config: WorkerConfig) -> dict[str, object]:
    legacy_ep, staging_ep = build_real_endpoints(
        config.legacy_dsn, config.staging_dsn
    )
    # Disjoint sequence bands per replica keep business_seq globally unique.
    start = config.replica_id * 1_000_000
    generator = TrafficGenerator(
        batch_size=config.batch_size, start_seq=start
    )
    router = DualWriteRouter(
        legacy_ep,
        staging_ep,
        SegmentLedger(max_inflight=4096),
        RouterConfig(),
    )
    stats = LatencyStats()
    with MemoryGuard() as guard:
        for index in range(config.segments):
            segment = generator.segment()
            with Timer(stats):
                router.route(segment)
            if config.report_every and (index + 1) % config.report_every == 0:
                reading = guard.reading()
                print(
                    f"[replica {config.replica_id}] {index + 1} segments "
                    f"p99={stats.p99_ms:.3f}ms "
                    f"peak={reading.peak_mib:.3f}MiB "
                    f"mode={router.mode.value}",
                    flush=True,
                )
    reading = guard.reading()
    summary = {
        "replica_id": config.replica_id,
        "segments": config.segments,
        "p99_ms": stats.p99_ms,
        "peak_python_mib": reading.peak_mib,
        "memory_within_limit": reading.within_limit,
        "p99_within_limit": stats.meets_p99_objective(),
    }
    print("SUMMARY", summary, flush=True)
    return summary


def main() -> int:
    config = WorkerConfig.from_env()
    # Brief retry loop so workers can start before the databases are ready.
    deadline = time.time() + 60
    while True:
        try:
            run_worker(config)
            return 0
        except Exception as exc:  # pragma: no cover - operational path
            if time.time() > deadline:
                raise
            print(f"worker waiting on databases: {exc!r}", flush=True)
            time.sleep(2)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
