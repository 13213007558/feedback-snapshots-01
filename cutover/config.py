"""Configuration and shared run-directory protocol.

All coordination between the controller container and the three writer
containers happens through small JSON/JSONL files on the shared worktree
mount (``/work`` in the Linux lab).  Event data itself always travels over
real NATS JetStream connections to the two real brokers.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .model import AUTHORITY_NEW, AUTHORITY_OLD


@dataclass(slots=True)
class Endpoint:
    side: str
    host: str
    port: int
    domain: str

    @property
    def url(self) -> str:
        return f"nats://{self.host}:{self.port}"

    @property
    def http_base(self) -> str:
        return f"http://{self.host}:8222"


@dataclass(slots=True)
class RunConfig:
    experiment: str
    old: Endpoint
    new: Endpoint
    run_dir: Path
    old_stream: str = "REPORT_EVENTS"
    mirror_stream: str = "REPORT_EVENTS_MIRROR"
    new_stream: str = "REPORT_EVENTS_NEW"
    old_subject: str = "report.events"
    new_subject: str = "report.events.new"
    writer_count: int = 3
    publish_interval_s: float = 0.025
    publish_timeout_s: float = 3.0
    max_attempts: int = 12
    seed_count: int = 24
    warmup_s: float = 9.0
    new_primary_s: float = 12.0
    rollback_primary_s: float = 9.0
    stop_grace_s: float = 20.0
    barrier_timeout_s: float = 90.0
    lag_limit_ms: float = 300.0
    lag_poll_interval_s: float = 0.2
    lag_deadline_s: float = 25.0
    reconcile_deadline_s: float = 30.0
    scan_concurrency: int = 16
    chaos_enabled: bool = True
    chaos_drops_per_writer: int = 2
    chaos_window_radius_s: float = 0.4
    chaos_boundary_lead_s: float = 0.3
    chaos_drop_retry_delay_s: float = 0.8
    collision_min: int = 3
    log_level: str = "INFO"

    def endpoint(self, side: str) -> Endpoint:
        return self.old if side == AUTHORITY_OLD else self.new

    def stream_for(self, authority: str) -> str:
        return self.old_stream if authority == AUTHORITY_OLD else self.new_stream

    def subject_for(self, authority: str) -> str:
        return self.old_subject if authority == AUTHORITY_OLD else self.new_subject

    @staticmethod
    def from_env(run_dir: Optional[Path] = None, **overrides: object) -> "RunConfig":
        experiment = os.environ.get("LAB_EXPERIMENT") or f"local-{uuid.uuid4().hex[:12]}"

        def endpoint(side: str, default_host: str) -> Endpoint:
            prefix = f"LAB_{side.upper()}"
            host = os.environ.get(f"{prefix}_HOST", default_host)
            port = int(os.environ.get(f"{prefix}_PORT", "4222"))
            domain = os.environ.get(f"{prefix}_DOMAIN", side.lower())
            return Endpoint(side=side.lower(), host=host, port=port, domain=domain)

        base_dir = Path(os.environ.get("CUTOVER_RUN_DIR", ".cutover-run"))
        root = Path(run_dir) if run_dir is not None else base_dir / experiment
        params: dict[str, object] = dict(
            experiment=experiment,
            old=endpoint(AUTHORITY_OLD, "127.0.0.1"),
            new=endpoint(AUTHORITY_NEW, "127.0.0.1"),
            run_dir=root,
        )
        env_map = {
            "old_stream": "CUTOVER_OLD_STREAM",
            "mirror_stream": "CUTOVER_MIRROR_STREAM",
            "new_stream": "CUTOVER_NEW_STREAM",
            "old_subject": "CUTOVER_OLD_SUBJECT",
            "new_subject": "CUTOVER_NEW_SUBJECT",
            "writer_count": "CUTOVER_WRITER_COUNT",
            "seed_count": "CUTOVER_SEED_COUNT",
            "warmup_s": "CUTOVER_WARMUP_S",
            "new_primary_s": "CUTOVER_NEW_PRIMARY_S",
            "rollback_primary_s": "CUTOVER_ROLLBACK_PRIMARY_S",
            "lag_limit_ms": "CUTOVER_LAG_LIMIT_MS",
            "lag_deadline_s": "CUTOVER_LAG_DEADLINE_S",
            "barrier_timeout_s": "CUTOVER_BARRIER_TIMEOUT_S",
            "chaos_enabled": "CUTOVER_CHAOS",
        }
        for field_name, env_name in env_map.items():
            if field_name in overrides:
                continue
            raw = os.environ.get(env_name)
            if raw is None:
                continue
            if field_name in {"writer_count", "seed_count"}:
                params[field_name] = int(raw)
            elif field_name in {
                "warmup_s",
                "new_primary_s",
                "rollback_primary_s",
                "lag_limit_ms",
                "lag_deadline_s",
                "barrier_timeout_s",
            }:
                params[field_name] = float(raw)
            elif field_name == "chaos_enabled":
                params[field_name] = raw.lower() in {"1", "true", "yes", "on"}
            else:
                params[field_name] = raw
        params.update(overrides)
        return RunConfig(**params)  # type: ignore[arg-type]


@dataclass(slots=True)
class RunPaths:
    root: Path

    def ensure(self) -> "RunPaths":
        for directory in (
            self.root,
            self.root / "barrier",
            self.root / "state",
            self.root / "acks",
            self.root / "done",
            self.root / "controller",
            self.root / "repairs",
        ):
            directory.mkdir(parents=True, exist_ok=True)
        return self

    @property
    def topology_ready(self) -> Path:
        return self.root / "barrier" / "topology-ready"

    @property
    def stop_flag(self) -> Path:
        return self.root / "barrier" / "stop"

    @property
    def authority_state(self) -> Path:
        return self.root / "state" / "authority.json"

    @property
    def chaos_plan(self) -> Path:
        return self.root / "chaos.json"

    @property
    def topology_json(self) -> Path:
        return self.root / "controller" / "topology.json"

    @property
    def lag_samples(self) -> Path:
        return self.root / "controller" / "lag-samples.jsonl"

    @property
    def forward_report(self) -> Path:
        return self.root / "controller" / "forward-reconcile.json"

    @property
    def rollback_report(self) -> Path:
        return self.root / "controller" / "rollback-reconcile.json"

    @property
    def collision_report(self) -> Path:
        return self.root / "controller" / "sequence-collisions.json"

    @property
    def verdict(self) -> Path:
        return self.root / "controller" / "verdict.json"

    @property
    def repairs_journal(self) -> Path:
        return self.root / "repairs" / "repairs.jsonl"

    def ack_journal(self, writer_id: str) -> Path:
        return self.root / "acks" / f"{writer_id}.jsonl"

    def done_file(self, writer_id: str) -> Path:
        return self.root / "done" / f"{writer_id}.json"
