"""Cutover / rollback timeline controller and verdict aggregation."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Dict, List, Optional

from .broker import Broker
from .chaos import ChaosPlan, ChaosWindow
from .config import RunConfig, RunPaths
from .model import (
    AUTHORITY_NEW,
    AUTHORITY_OLD,
    append_jsonl,
    atomic_write_json,
    now_ms,
)
from .reconcile import (
    load_truth,
    repair_authority,
    scan_all,
    sequence_collision_report,
    summarize_writer_journals,
)
from .router import write_authority
from .topology import measure_lag, provision_topology
from .util import get_logger

log = get_logger("coordinator")


class CutoverController:
    def __init__(self, cfg: RunConfig, paths: RunPaths):
        self.cfg = cfg
        self.paths = paths
        self.old_broker: Optional[Broker] = None
        self.new_broker: Optional[Broker] = None
        self.lag_samples: List[Dict[str, Any]] = []

    async def connect(self) -> None:
        self.paths.ensure()
        self.old_broker = await Broker(self.cfg.old, role="controller").connect()
        self.new_broker = await Broker(self.cfg.new, role="controller").connect()

    async def close(self) -> None:
        for broker in (self.old_broker, self.new_broker):
            if broker is not None:
                await broker.close()

    def _write_chaos_plan(self, ready_ms: int) -> None:
        if not self.cfg.chaos_enabled:
            ChaosPlan(enabled=False).write(self.paths.chaos_plan)
            return
        cutover1 = ready_ms + int(self.cfg.warmup_s * 1000)
        rollback = cutover1 + int(self.cfg.new_primary_s * 1000)
        lead_ms = int(self.cfg.chaos_boundary_lead_s * 1000)
        radius_ms = int(self.cfg.chaos_window_radius_s * 1000)
        plan = ChaosPlan(
            enabled=True,
            windows=[
                ChaosWindow(
                    name="boundary-old-to-new",
                    center_ms=cutover1 - lead_ms,
                    radius_ms=radius_ms,
                    drops_per_writer=self.cfg.chaos_drops_per_writer,
                    target_side=AUTHORITY_OLD,
                ),
                ChaosWindow(
                    name="boundary-new-to-old",
                    center_ms=rollback - lead_ms,
                    radius_ms=radius_ms,
                    drops_per_writer=self.cfg.chaos_drops_per_writer,
                    target_side=AUTHORITY_NEW,
                ),
            ],
        )
        plan.write(self.paths.chaos_plan)
        log.info("chaos windows: cutover1=%s rollback=%s", cutover1, rollback)

    async def _lag_gate(self) -> Dict[str, Any]:
        """Poll mirror time lag until it is within the 300 ms threshold."""
        deadline = time.monotonic() + self.cfg.lag_deadline_s
        consecutive_ok = 0
        gate_samples: List[Dict[str, Any]] = []
        passed_at: Optional[int] = None
        while time.monotonic() < deadline:
            sample = await measure_lag(self.old_broker, self.new_broker, self.cfg)  # type: ignore[arg-type]
            row = sample.to_dict()
            gate_samples.append(row)
            append_jsonl(self.paths.lag_samples, row)
            self.lag_samples.append(row)
            if sample.lag_ms <= self.cfg.lag_limit_ms:
                consecutive_ok += 1
                if consecutive_ok >= 2 and passed_at is None:
                    passed_at = now_ms()
            else:
                consecutive_ok = 0
            log.info(
                "lag sample lag_ms=%.1f seq_lag=%s (threshold=%.0fms) ok_streak=%s",
                sample.lag_ms,
                sample.seq_lag,
                self.cfg.lag_limit_ms,
                consecutive_ok,
            )
            if consecutive_ok >= 2:
                return {
                    "ok": True,
                    "limit_ms": self.cfg.lag_limit_ms,
                    "passed_at_ms": passed_at,
                    "final_lag_ms": gate_samples[-1]["lag_ms"],
                    "min_lag_ms": min(item["lag_ms"] for item in gate_samples),
                    "samples": gate_samples[-12:],
                    "sample_count": len(gate_samples),
                }
            await asyncio.sleep(self.cfg.lag_poll_interval_s)
        return {
            "ok": False,
            "limit_ms": self.cfg.lag_limit_ms,
            "final_lag_ms": gate_samples[-1]["lag_ms"] if gate_samples else None,
            "min_lag_ms": min((item["lag_ms"] for item in gate_samples), default=None),
            "samples": gate_samples[-12:],
            "sample_count": len(gate_samples),
        }

    async def _wait_writer_done(self, timeout_s: float) -> List[Dict[str, Any]]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            stats = []
            missing = []
            for peer in range(self.cfg.writer_count):
                path = self.paths.done_file(f"w{peer}")
                if path.is_file():
                    stats.append(json.loads(path.read_text(encoding="utf-8")))
                else:
                    missing.append(f"w{peer}")
            if not missing:
                return stats
            await asyncio.sleep(0.25)
        log.warning("timed out waiting for writer done files: %s", missing)
        return [
            json.loads(self.paths.done_file(f"w{peer}").read_text(encoding="utf-8"))
            for peer in range(self.cfg.writer_count)
            if self.paths.done_file(f"w{peer}").is_file()
        ]

    async def run_timeline(self) -> Dict[str, Any]:
        started_ms = now_ms()
        started_monotonic = time.monotonic()
        await self.connect()
        assert self.old_broker and self.new_broker

        # 1. Topology: old authoritative stream + history, cross-domain mirror,
        #    fresh writable new authoritative stream. Barrier is written last
        #    so writers never start before the control plane is ready.
        topology = await provision_topology(self.cfg, self.paths, self.old_broker, self.new_broker)
        ready_ms = now_ms()
        self._write_chaos_plan(ready_ms)
        write_authority(self.paths.authority_state, AUTHORITY_OLD, "warmup-old-authority", generation=1)
        self.paths.topology_ready.write_text(json.dumps({"ready_ms": ready_ms}), encoding="utf-8")
        log.info("barrier released; %s writers warm up on OLD", self.cfg.writer_count)

        # 2. Warm-up: three writers keep publishing to the old authority.
        await asyncio.sleep(self.cfg.warmup_s)

        # 3. Online cutover to the new domain.
        cutover_state = write_authority(
            self.paths.authority_state, AUTHORITY_NEW, "cutover-to-new-authority", generation=2
        )
        cutover_ms = cutover_state.updated_ms
        log.info("=== CUTOVER old -> new at %s ===", cutover_ms)

        lag_gate = await self._lag_gate()
        # Keep the new-primary window open for the configured duration.
        new_window_remaining = max(
            0.0, self.cfg.new_primary_s - (time.monotonic() - (started_monotonic + self.cfg.warmup_s))
        )
        await asyncio.sleep(new_window_remaining)

        # 4. Forward reconciliation checkpoint against the NEW authority.
        truth_forward = load_truth(self.paths)
        indexes_forward = await scan_all(self.cfg, self.old_broker, self.new_broker)
        forward_report = await repair_authority(
            self.cfg, self.paths, AUTHORITY_NEW, indexes_forward, set(truth_forward), self.new_broker
        )
        atomic_write_json(self.paths.forward_report, forward_report)
        log.info(
            "forward reconcile ok=%s missing_after=%s duplicates=%s repaired=%s",
            forward_report["ok"],
            forward_report["missing_after_count"],
            len(forward_report["duplicate_event_ids_in_authority"]),
            forward_report["repaired_count"],
        )

        # 5. Rollback to the old domain; writers never stop.
        rollback_state = write_authority(
            self.paths.authority_state, AUTHORITY_OLD, "rollback-to-old-authority", generation=3
        )
        rollback_ms = rollback_state.updated_ms
        log.info("=== ROLLBACK new -> old at %s ===", rollback_ms)
        await asyncio.sleep(self.cfg.rollback_primary_s)

        # 6. Stop the writer fleet and wait for their final journals.
        atomic_write_json(self.paths.stop_flag, {"stop_ms": now_ms(), "reason": "timeline-complete"})
        writer_done = await self._wait_writer_done(self.cfg.stop_grace_s + 40)
        await asyncio.sleep(0.5)

        # 7. Final bidirectional reconciliation against the CURRENT authority
        #    (old after rollback), plus the sequence-collision evidence.
        truth_full = load_truth(self.paths)
        indexes = await scan_all(self.cfg, self.old_broker, self.new_broker)
        rollback_report = await repair_authority(
            self.cfg, self.paths, AUTHORITY_OLD, indexes, set(truth_full), self.old_broker
        )
        atomic_write_json(self.paths.rollback_report, rollback_report)
        collision = sequence_collision_report(indexes["mirror"], indexes["new"], self.cfg.collision_min)
        atomic_write_json(self.paths.collision_report, collision)

        journal_summary = summarize_writer_journals(self.paths)
        presence = {
            event_id: {name: event_id in index.event_ids for name, index in indexes.items()}
            for event_id in sorted(truth_full)
        }
        atomic_write_json(self.paths.root / "controller" / "presence-matrix.json", presence)

        zero_failures = self._zero_failure_check(writer_done, journal_summary)
        same_pair = self.cfg.old.host == self.cfg.new.host and self.cfg.old.port == self.cfg.new.port
        brokers_real = {
            "ok": not same_pair,
            "old": {
                "url": self.cfg.old.url,
                "domain": self.cfg.old.domain,
                "host_distinct_from_new": self.cfg.old.host != self.cfg.new.host
                or self.cfg.old.port != self.cfg.new.port,
            },
            "new": {"url": self.cfg.new.url, "domain": self.cfg.new.domain},
            "same_broker_pair": same_pair,
            "verified_by_live_stream_scans": True,
        }
        verdict = {
            "question_id": "SS-261208-T01",
            "title": "Cross-domain mirror source sequences, publish receipts and the authoritative timeline",
            "experiment": self.cfg.experiment,
            "run_dir": str(self.paths.root),
            "started_ms": started_ms,
            "finished_ms": now_ms(),
            "duration_s": round(time.monotonic() - started_monotonic, 2),
            "timeline_ms": {"ready": ready_ms, "cutover_to_new": cutover_ms, "rollback_to_old": rollback_ms},
            "topology": {k: v for k, v in topology.items() if k != "seed_event_ids"},
            "counts": {
                "acknowledged_event_ids": len(truth_full),
                "truth_ids_with_acks": len(truth_full),
                "index_sizes": {name: len(index.events) for name, index in indexes.items()},
                "index_messages": {
                    name: sum(len(items) for items in index.events.values()) for name, index in indexes.items()
                },
            },
            "checks": {
                "three_independent_writers": {
                    "ok": len(writer_done) == self.cfg.writer_count
                    and all(stats.get("writer_id", "").startswith("w") for stats in writer_done),
                    "writer_done": writer_done,
                    "journal_summary": journal_summary,
                },
                "zero_write_failures": zero_failures,
                "lag_recovered_within_300ms": lag_gate,
                "forward_cutover_reconcile_new_authority": forward_report,
                "rollback_reconcile_old_authority": rollback_report,
                "sequence_numbers_keep_distinct_events": collision,
                "two_real_brokers": brokers_real,
            },
        }
        verdict["ok"] = all(
            bool(verdict["checks"][name]["ok"])
            for name in (
                "three_independent_writers",
                "zero_write_failures",
                "lag_recovered_within_300ms",
                "forward_cutover_reconcile_new_authority",
                "rollback_reconcile_old_authority",
                "sequence_numbers_keep_distinct_events",
                "two_real_brokers",
            )
        )
        atomic_write_json(self.paths.verdict, verdict)
        self._print_summary(verdict)
        await self.close()
        return verdict

    @staticmethod
    def _zero_failure_check(writer_done: List[Dict[str, Any]], journal_summary: Dict[str, Any]) -> Dict[str, Any]:
        total_planned = sum(int(stats.get("planned", 0)) for stats in writer_done)
        total_acked = sum(int(stats.get("acked", 0)) for stats in writer_done)
        total_failed = sum(int(stats.get("failed", 0)) for stats in writer_done)
        journal_failed = [
            {"writer": writer, "failed_events": info["failed_events"]}
            for writer, info in journal_summary.get("per_writer", {}).items()
            if info.get("failed_events")
        ]
        drops = sum(info.get("injected_receipt_drops", 0) for info in journal_summary.get("per_writer", {}).values())
        cross_side = sum(
            info.get("cross_side_retried_events", 0) for info in journal_summary.get("per_writer", {}).values()
        )
        ok = total_failed == 0 and not journal_failed and total_planned == total_acked and total_planned > 0
        return {
            "ok": ok,
            "total_planned": total_planned,
            "total_acked_events": total_acked,
            "total_failed": total_failed,
            "journal_failed_writers": journal_failed,
            "injected_receipt_losses": drops,
            "cross_side_retried_events": cross_side,
            "rule": "every writer event obtained a real PubAck after idempotent retries; injected lost receipts are retried by business id",
        }

    @staticmethod
    def _print_summary(verdict: Dict[str, Any]) -> None:
        checks = verdict["checks"]
        print("=" * 78, flush=True)
        print(f"T01 CUTOVER VERDICT experiment={verdict['experiment']} ok={verdict['ok']}", flush=True)
        print(
            f"duration_s={verdict['duration_s']} acknowledged_ids={verdict['counts']['acknowledged_event_ids']}",
            flush=True,
        )
        zf = checks["zero_write_failures"]
        print(
            f"[{'PASS' if zf['ok'] else 'FAIL'}] zero write failures: planned={zf['total_planned']} "
            f"acked={zf['total_acked_events']} failed={zf['total_failed']} "
            f"injected_losses={zf['injected_receipt_losses']} cross_side_retries={zf['cross_side_retried_events']}",
            flush=True,
        )
        lag = checks["lag_recovered_within_300ms"]
        print(
            f"[{'PASS' if lag['ok'] else 'FAIL'}] mirror lag gate <= 300ms: final={lag.get('final_lag_ms')}ms "
            f"min={lag.get('min_lag_ms')}ms samples={lag.get('sample_count')}",
            flush=True,
        )
        fwd = checks["forward_cutover_reconcile_new_authority"]
        print(
            f"[{'PASS' if fwd['ok'] else 'FAIL'}] forward cutover -> NEW authority: truth={fwd['truth_count']} "
            f"missing_after={fwd['missing_after_count']} repaired={fwd['repaired_count']} "
            f"dupes={len(fwd['duplicate_event_ids_in_authority'])}",
            flush=True,
        )
        rb = checks["rollback_reconcile_old_authority"]
        print(
            f"[{'PASS' if rb['ok'] else 'FAIL'}] rollback -> OLD authority: truth={rb['truth_count']} "
            f"missing_after={rb['missing_after_count']} repaired={rb['repaired_count']} "
            f"dupes={len(rb['duplicate_event_ids_in_authority'])}",
            flush=True,
        )
        col = checks["sequence_numbers_keep_distinct_events"]
        print(
            f"[{'PASS' if col['ok'] else 'FAIL'}] sequence collision evidence: collisions={col['sequence_collision_count']} "
            f"(required>={col['required_min_collisions']}) common_seqs={col['common_sequence_numbers']} "
            f"same_seq_same_event={col['same_seq_same_event_count']}",
            flush=True,
        )
        writers = checks["three_independent_writers"]
        print(
            f"[{'PASS' if writers['ok'] else 'FAIL'}] independent writer containers/coroutines: done={len(writers['writer_done'])}",
            flush=True,
        )
        print("verdict file:", verdict["run_dir"] + "/controller/verdict.json", flush=True)
        print("=" * 78, flush=True)
