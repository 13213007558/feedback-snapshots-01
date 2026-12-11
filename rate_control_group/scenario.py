"""Run the incident timeline against :class:`RateControlService`.

Timeline (monotonic wall time):

1. Start the group and the neighbor group once (no restart at any point).
2. Two hold-mode jobs ``B-SLOW-1/2`` acquire pre-throttle permits and
   stay inside simulated I/O.
3. The operator throttles the group (effective start limit -> paused).
   A backlog of normal jobs plus one cancel target accumulates; neighbor
   traffic keeps flowing.
4. After the device recovers, the operator restores the effective limit at
   ``release_at``; the cancel target is cancelled by business id.
5. After the first paced seconds, the two pre-pause I/O jobs are released
   and complete on their original WorkerThreads.
6. Collect start cadence, gaps, ledger states, neighbor latency and thread
   identity evidence and evaluate the acceptance criteria.

The function returns a :class:`ScenarioReport` whose ``checks`` are the
discriminating invariants.  It never kills or restarts the worker.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Optional

from .service import Check, RateControlService, ScenarioReport


@dataclass
class NarrativeConfig:
    rate: int = 10
    controlled_threads: int = 8
    neighbor_threads: int = 3
    pause_seconds: float = 2.0
    backlog: int = 48
    normal_duration: float = 0.06
    slow_ids: tuple[str, ...] = ("B-SLOW-1", "B-SLOW-2")
    cancel_id: str = "B-CANCEL-1"
    pre_neighbor_count: int = 4
    pause_neighbor_count: int = 8
    post_neighbor_count: int = 8
    neighbor_duration: float = 0.02
    release_slow_after: float = 1.0
    drain_timeout: float = 25.0
    gap_limit_seconds: float = 0.6
    bucket_slack: int = 1


def _p99(values: list[float]) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(0.99 * (len(ordered) - 1))))
    return ordered[index]


def run_narrative(
    config: Optional[NarrativeConfig] = None, *, autostop: bool = True
) -> tuple[ScenarioReport, RateControlService]:
    cfg = config or NarrativeConfig()
    clock = time.monotonic
    service = RateControlService(
        rate=cfg.rate,
        controlled_threads=cfg.controlled_threads,
        neighbor_threads=cfg.neighbor_threads,
    )
    report = ScenarioReport(release_at=0.0, pid=service.pid)

    try:
        service.start()
        report.thread_idents_before = service.worker_thread_idents()

        # 1) Two jobs hold permits granted BEFORE the throttle and block in I/O.
        for slow_id in cfg.slow_ids:
            service.submit_controlled(slow_id, mode="slow-io", hold=True)
        slow_ready = service.ledger.wait_for_all(list(cfg.slow_ids), {"slow_io"}, timeout=5.0)
        report.evidence["slow_ready"] = slow_ready
        if not all(slow_ready.values()):
            raise RuntimeError(f"slow jobs did not enter I/O before throttle: {slow_ready}")
        time.sleep(0.15)  # let their permits settle into the inflight registry
        active_before_pause = service.inflight.active_ids()
        report.evidence["active_before_pause"] = active_before_pause
        for slow_id in cfg.slow_ids:
            if slow_id not in active_before_pause:
                raise RuntimeError(f"pre-pause permit for {slow_id} not held")

        # Healthy neighbor traffic before the incident.
        pre_neighbor_ids = [f"N-PRE-{index:02d}" for index in range(cfg.pre_neighbor_count)]
        for bid in pre_neighbor_ids:
            service.submit_neighbor(bid, duration=cfg.neighbor_duration)
        service.ledger.wait_for_all(pre_neighbor_ids, {"completed", "failed"}, timeout=5.0)

        # 2) Throttle the execution group (device limited / duty closes limit).
        throttle_at = clock()
        report.throttle_at = throttle_at
        service.throttle()
        report.evidence["gate_paused_after_throttle"] = service.gate.paused

        # 3) Backlog + cancel target accumulate while paused.
        normal_ids = [f"B-N-{index:03d}" for index in range(cfg.backlog)]
        report.normal_ids = normal_ids
        for bid in normal_ids:
            service.submit_controlled(bid, mode="normal", duration=cfg.normal_duration)
        service.submit_controlled(cfg.cancel_id, mode="cancel-target", duration=cfg.normal_duration)
        report.cancel_id = cfg.cancel_id

        # Neighbor traffic keeps flowing during the throttle via a feeder.
        pause_neighbor_ids = [f"N-PAUSE-{index:02d}" for index in range(cfg.pause_neighbor_count)]
        feeder_stop = threading.Event()

        def feed_during_pause() -> None:
            interval = cfg.pause_seconds / max(1, cfg.pause_neighbor_count)
            for bid in pause_neighbor_ids:
                if feeder_stop.wait(interval):
                    return
                service.submit_neighbor(bid, duration=cfg.neighbor_duration)

        feeder = threading.Thread(target=feed_during_pause, name="neighbor-feeder", daemon=True)
        feeder.start()

        time.sleep(cfg.pause_seconds / 2)
        report.evidence["active_mid_pause"] = service.inflight.active_ids()
        time.sleep(cfg.pause_seconds / 2)
        feeder_stop.set()
        feeder.join(timeout=2.0)
        # The last feeder tick may have raced the stop; ensure all pause ids sent.
        for bid in pause_neighbor_ids:
            if service.ledger.state(bid) is None:
                service.submit_neighbor(bid, duration=cfg.neighbor_duration)

        # 4) Device recovered: duty lifts the limit at release_at.
        release_at = clock()
        report.release_at = release_at
        service.restore(cfg.rate)
        report.evidence["gate_rate_after_restore"] = service.gate.limit
        report.evidence["gate_paused_after_restore"] = service.gate.paused

        # Cancel the queued business item by its business number.
        service.cancel(cfg.cancel_id)

        # Neighbor traffic after recovery.
        post_neighbor_ids = [f"N-POST-{index:02d}" for index in range(cfg.post_neighbor_count)]
        for bid in post_neighbor_ids:
            service.submit_neighbor(bid, duration=cfg.neighbor_duration)

        # 5) Observe the paced peak for a moment, then free the old I/O jobs.
        time.sleep(cfg.release_slow_after)
        service.release_slow_io()

        # 6) Wait for every business item to reach a terminal state.
        controlled_terminal = list(cfg.slow_ids) + normal_ids + [cfg.cancel_id]
        terminal = service.ledger.wait_for_all(
            controlled_terminal, {"completed", "cancelled", "failed"}, timeout=cfg.drain_timeout
        )
        report.evidence["terminal_wait"] = terminal

        neighbor_ids = pre_neighbor_ids + pause_neighbor_ids + post_neighbor_ids
        neighbor_terminal = service.ledger.wait_for_all(
            neighbor_ids, {"completed", "failed"}, timeout=cfg.drain_timeout
        )
        report.evidence["neighbor_terminal_wait"] = neighbor_terminal

        # Let late start/ledger events settle and collect evidence.
        time.sleep(0.25)
        report.starts = [event for event in service.start_events() if event.queue == service.controlled_queue]
        report.neighbor_samples = service.neighbor_samples()
        report.thread_idents_after = service.worker_thread_idents()
        report.gate_snapshot = service.gate.snapshot()
        report.slow_ids = list(cfg.slow_ids)

        pause_window_starts = [
            event
            for event in report.starts
            if report.throttle_at is not None and report.throttle_at <= event.at < report.release_at
        ]
        report.evidence["starts_during_pause"] = len(pause_window_starts)
        report.evidence["slow_start_offsets"] = {
            slow_id: next((e.at - report.throttle_at for e in report.starts if e.business_id == slow_id), None)
            for slow_id in cfg.slow_ids
        }
        report.evidence["neighbor_during_pause_completions"] = sum(
            1
            for sample in report.neighbor_samples
            if report.throttle_at is not None and report.throttle_at <= sample.finished_at < report.release_at + 0.5
        )
        report.timings["neighbor_p99_ms"] = (report.p99_neighbor_latency() or 0.0) * 1000
        report.timings["rolling_max_starts"] = float(report.rolling_max(1.0))
        report.timings["max_gap_ms"] = (report.max_gap() or 0.0) * 1000
        report.timings["first_two_seconds"] = float(
            sum(1 for event in report.starts if 0 <= event.at - report.release_at < 2.0)
        )

        collect_ledger_evidence(report, service, cfg)
        _evaluate_checks(report, cfg, neighbor_ids)
        return report, service

    finally:
        if autostop:
            service.stop()


def _evaluate_checks(report: ScenarioReport, cfg: NarrativeConfig, neighbor_ids: list[str]) -> None:
    rate = cfg.rate
    per_second = report.per_second_counts()
    max_per_second = max(per_second, default=0)
    rolling_max = report.rolling_max(1.0)
    first_two = int(report.timings.get("first_two_seconds", 0))
    max_gap = report.max_gap()

    report.checks.append(
        Check(
            "per_second_starts_match_effective_limit",
            max_per_second <= rate + cfg.bucket_slack and rolling_max <= rate + cfg.bucket_slack,
            f"rate={rate} max_calendar_second={max_per_second} max_rolling_1s={rolling_max} "
            f"per_second={per_second}",
        )
    )
    report.checks.append(
        Check(
            "no_burst_in_first_two_seconds",
            first_two <= 2 * rate + 2 * cfg.bucket_slack,
            f"first_2s_starts={first_two} budget={2 * rate + 2 * cfg.bucket_slack}",
        )
    )
    report.checks.append(
        Check(
            "no_idle_gap_after_peak",
            max_gap is not None and max_gap <= cfg.gap_limit_seconds,
            f"max_inter_start_gap={None if max_gap is None else round(max_gap * 1000, 1)}ms "
            f"limit={cfg.gap_limit_seconds * 1000:.0f}ms",
        )
    )
    report.checks.append(
        Check(
            "no_starts_while_paused",
            report.evidence.get("starts_during_pause", 0) == 0,
            f"starts_in_pause_window={report.evidence.get('starts_during_pause')}",
        )
    )

    for slow_id in cfg.slow_ids:
        record_state = report.evidence.get("slow_states", {}).get(slow_id)
        offset = report.evidence.get("slow_start_offsets", {}).get(slow_id)
        thread_persisted = report.evidence.get(f"slow_thread_persisted::{slow_id}", False)
        report.checks.append(
            Check(
                f"pre_pause_io_job_continues::{slow_id}",
                record_state == "completed" and offset is not None and offset < -0.05 and thread_persisted,
                f"state={record_state} start_offset_vs_throttle={None if offset is None else round(offset, 3)}s "
                f"original_thread_persisted={thread_persisted}",
            )
        )

    cancel_state = report.evidence.get("cancel_state")
    report.checks.append(
        Check(
            "cancel_by_business_id",
            cancel_state == "cancelled",
            f"{cfg.cancel_id} state={cancel_state}",
        )
    )

    normal_states = report.evidence.get("normal_states", {})
    missing_normal = [bid for bid in report.normal_ids if normal_states.get(bid) != "completed"]
    report.checks.append(
        Check(
            "normal_jobs_complete_by_business_id",
            not missing_normal,
            f"completed={len(report.normal_ids) - len(missing_normal)}/{len(report.normal_ids)} "
            f"bad={missing_normal[:5]}",
        )
    )

    neighbor_states = report.evidence.get("neighbor_states", {})
    bad_neighbors = [bid for bid in neighbor_ids if neighbor_states.get(bid) != "completed"]
    pause_neighbor_completions = report.evidence.get("neighbor_during_pause_completions", 0)
    p99 = report.p99_neighbor_latency()
    report.checks.append(
        Check(
            "neighbor_queue_processes_normally",
            not bad_neighbors and pause_neighbor_completions >= 3 and (p99 is None or p99 < 0.25),
            f"neighbors_completed={len(neighbor_ids) - len(bad_neighbors)}/{len(neighbor_ids)} "
            f"during_pause={pause_neighbor_completions} p99_ms={None if p99 is None else round(p99 * 1000, 2)} "
            f"bad={bad_neighbors[:5]}",
        )
    )

    before_c = report.thread_idents_before.get("controlled", set())
    after_c = report.thread_idents_after.get("controlled", set())
    before_n = report.thread_idents_before.get("neighbor", set())
    after_n = report.thread_idents_after.get("neighbor", set())
    report.checks.append(
        Check(
            "original_worker_threads_persist",
            bool(before_c) and before_c == after_c and bool(before_n) and before_n == after_n,
            f"controlled_idents_before={len(before_c)} after={len(after_c)} "
            f"neighbor_before={len(before_n)} after={len(after_n)} pid={report.pid}",
        )
    )

    # Business-id traceability via the ledger API.
    trace_ids = list(cfg.slow_ids) + [cfg.cancel_id] + report.normal_ids[:3]
    trace_ok = all(report.evidence.get("ledger_query", {}).get(bid) is not None for bid in trace_ids)
    report.checks.append(
        Check(
            "ledger_queryable_by_business_id",
            trace_ok,
            f"queried={len(trace_ids)} ids={trace_ids[:6]}...",
        )
    )


def collect_ledger_evidence(report: ScenarioReport, service: RateControlService, cfg: NarrativeConfig) -> None:
    """Populate report.evidence from the live ledger (called pre-stop)."""
    report.evidence["slow_states"] = {sid: service.ledger.state(sid) for sid in cfg.slow_ids}
    report.evidence["cancel_state"] = service.ledger.state(cfg.cancel_id)
    report.evidence["normal_states"] = {bid: service.ledger.state(bid) for bid in report.normal_ids}
    neighbor_ids = (
        [f"N-PRE-{index:02d}" for index in range(cfg.pre_neighbor_count)]
        + [f"N-PAUSE-{index:02d}" for index in range(cfg.pause_neighbor_count)]
        + [f"N-POST-{index:02d}" for index in range(cfg.post_neighbor_count)]
    )
    report.evidence["neighbor_states"] = {bid: service.ledger.state(bid) for bid in neighbor_ids}
    report.evidence["ledger_query"] = {
        bid: service.query(bid) for bid in list(cfg.slow_ids) + [cfg.cancel_id] + report.normal_ids[:3]
    }
    for slow_id in cfg.slow_ids:
        record = service.ledger.get(slow_id)
        idents = (
            {
                event.detail.get("thread_ident")
                for event in record.events
                if event.detail.get("thread_ident") is not None
            }
            if record
            else set()
        )
        report.evidence.setdefault("slow_thread_idents", {})[slow_id] = sorted(idents)
        before = report.thread_idents_before.get("controlled", set())
        after = report.thread_idents_after.get("controlled", set())
        report.evidence[f"slow_thread_persisted::{slow_id}"] = bool(idents & before and idents & after)
