"""Configuration for the T27 cutover drill.

All endpoints come from the laboratory environment (``LAB_OLD_*`` /
``LAB_NEW_*``); direct URL overrides make the same drill runnable against a
local pair of ``redis-server`` processes.
"""
from __future__ import annotations

import os
import sys
import time
import uuid
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
# When launched as ``python /work/cutover_t27/drill.py`` the script directory is
# the package directory; ``PYTHONPATH=/work`` is set by the lab, but make the
# package importable regardless.
WORKSPACE = PACKAGE_DIR.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except (TypeError, ValueError):
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)))
    except (TypeError, ValueError):
        return default


def redis_url(side: str, db: int = 0) -> str:
    """Return a redis:// URL for ``side`` (``old`` or ``new``)."""
    override = _env(f"T27_{side.upper()}_URL")
    if override:
        return override if f"/{db}" in override else f"{override.rstrip('/')}/{db}"
    host = _env(f"LAB_{side.upper()}_HOST")
    port = _int(f"LAB_{side.upper()}_PORT", 6379)
    if not host:
        raise RuntimeError(
            f"missing LAB_{side.upper()}_HOST/PORT and T27_{side.upper()}_URL; "
            "run this drill through .feedback/lab.py or point it at two Redis")
    return f"redis://{host}:{port}/{db}"


class Config:
    def __init__(self, run_id: str | None = None) -> None:
        self.run_id = run_id or _env("T27_RUN_ID") or _env("LAB_EXPERIMENT") \
            or f"t27-{os.getpid()}-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        self.old_url = redis_url("old", 0)
        self.new_url = redis_url("new", 0)
        # The business job table is modelled in a separate logical DB on the
        # authoritative (new/target) Redis. The T27 lab profile provisions
        # two Redis only, so one Redis doubles as the job-table store; the
        # JSONL/Redis effect ledger is the auditable "作业表".
        self.ledger_url = _env("T27_LEDGER_URL") or redis_url("new", _int("T27_LEDGER_DB", 1))
        self.old_host = _env("LAB_OLD_HOST", "")
        self.new_host = _env("LAB_NEW_HOST", "")

        self.run_dir = PACKAGE_DIR / "runs" / self.run_id
        self.evidence_dir = self.run_dir

        # Queue / key names are namespaced per run so repeated lab requests
        # and the shared lab Redis never mix state.
        pfx = f"t27:{self.run_id}"
        self.old_queue = f"{pfx}:jobs-old"
        self.new_queue = f"{pfx}:jobs-new"
        self.marker_queue = f"{pfx}:shutdown-marker-old"
        self.old_load_queue = f"{pfx}:load-old"
        self.new_load_queue = f"{pfx}:load-new"
        self.unacked_key = f"{pfx}:unacked"
        self.unacked_index_key = f"{pfx}:unacked_index"
        self.unacked_mutex_key = f"{pfx}:unacked_mutex"
        self.jobs_hash = f"{pfx}:jobs-table"
        self.effects_list = f"{pfx}:job-effects"
        self.attempts_hash = f"{pfx}:attempts"

        # Workload sizing (small enough for the 240s lab limit).
        self.normal_count = _int("T27_NORMAL", 56)
        self.crosslease_count = _int("T27_CROSSLEASE", 8)
        self.retry_count = _int("T27_RETRY", 5)
        self.poison_count = _int("T27_POISON", 2)
        self.recovery_burst = _int("T27_RECOVERY_BURST", 24)
        self.stream_rate = _float("T27_STREAM_RATE", 5.0)  # jobs/s per side
        self.stream_seconds = _float("T27_STREAM_SECONDS", 12.0)

        # Lease / timing knobs.
        self.visibility_timeout = _float("T27_VISIBILITY", 0.7)
        self.slow_seconds = _float("T27_SLOW_SECONDS", 2.0)
        self.fast_seconds = _float("T27_FAST_SECONDS", 0.03)
        self.fault_seconds = _float("T27_FAULT_SECONDS", 3.0)
        self.fault_at = _float("T27_FAULT_AT", 9.0)
        self.sweep_interval = _float("T27_SWEEP_INTERVAL", 0.2)
        self.sample_interval = _float("T27_SAMPLE_INTERVAL", 0.5)
        self.workers_per_side = _int("T27_WORKERS", 4)
        self.drain_deadline = _float("T27_DRAIN_DEADLINE", 90.0)
        self.sla_seconds = _float("T27_SLA_SECONDS", 2.0)

        self.lab_peer = _int("LAB_PEER", 0)
        self.lab_peers = _int("LAB_PEERS", 1)

    @property
    def special_jobs(self) -> list[tuple[str, str]]:
        """Return (biz_id, kind) for the deterministic special portfolio."""
        jobs: list[tuple[str, str]] = []
        for i in range(self.crosslease_count):
            jobs.append((f"{self.run_id}-X-{i:04d}", "crosslease"))
        for i in range(self.retry_count):
            jobs.append((f"{self.run_id}-R-{i:04d}", "retry"))
        for i in range(self.poison_count):
            jobs.append((f"{self.run_id}-P-{i:04d}", "poison"))
        return jobs

    @property
    def expected_success_biz(self) -> set[str]:
        """Business ids that must end with exactly one committed effect."""
        ids = {f"{self.run_id}-N-{i:04d}" for i in range(self.normal_count)}
        ids.update(biz for biz, kind in self.special_jobs if kind != "poison")
        ids.update(f"{self.run_id}-B-{i:04d}"
                   for i in range(self.recovery_burst))
        return ids

    @property
    def poison_biz(self) -> set[str]:
        return {biz for biz, kind in self.special_jobs if kind == "poison"}

    @property
    def burst_biz(self) -> set[str]:
        return {f"{self.run_id}-B-{i:04d}"
                for i in range(self.recovery_burst)}

    @property
    def pre_burst_biz(self) -> set[str]:
        """Business ids published before the post-fault recovery burst."""
        return (self.expected_success_biz - self.burst_biz) | self.poison_biz

    def transport_options(self) -> dict:
        return {
            "visibility_timeout": self.visibility_timeout,
            "unacked_restore_interval": 1,
            "unacked_restore_throttle": 1,
            "unacked_key": self.unacked_key,
            "unacked_index_key": self.unacked_index_key,
            "unacked_mutex_key": self.unacked_mutex_key,
            "socket_timeout": 6.0,
            "socket_connect_timeout": 4.0,
            "health_check_interval": 5,
        }
