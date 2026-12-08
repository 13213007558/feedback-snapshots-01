"""End-to-end migration orchestration over two real PostgreSQL clusters.

Phases:

1. Create both logical slots *before* any cutover so each retains every
   transaction committed while the workload is live (overlapping retention).
2. Start continuous writers and a receiver per slot; writers keep committing
   through the whole exercise.
3. Drive a deterministic fault: the old-slot receiver disconnects after it has
   read a transaction but before journaling/acknowledging it.
4. Cut writes over to the new cluster at a durable sequence fence.
5. Drain both streams, resolve the authoritative old/new boundary from the
   journal, and assert no gaps, no duplicate application and fast backlog drain.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import psycopg2

from .journal import ReceiverJournal
from .lsn import lsn_str
from .receiver import LogicalReceiver, ReceiverConfig, ReceiverStats
from .topology import CutoverPlan, Server, Topology
from .writer import (
    LoadGenerator,
    SequenceCounter,
    WriteTarget,
    write_failures_report,
)

log = logging.getLogger("cdc.orchestrator")


def slot_lag(server: Server, slot: str) -> Optional[dict]:
    """Read retained/lag bytes for a slot from pg_replication_slots."""
    conn = psycopg2.connect(server.dsn)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT slot_name, active, restart_lsn, confirmed_flush_lsn,
                   pg_current_wal_lsn() AS current_lsn,
                   pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)
                       AS lag_bytes
              FROM pg_replication_slots WHERE slot_name = %s
            """,
            (slot,),
        )
        cols = [d[0] for d in cur.description]
        row = cur.fetchone()
        if not row:
            return None
        data = dict(zip(cols, row))
        for key in ("restart_lsn", "confirmed_flush_lsn", "current_lsn"):
            if data.get(key) is not None:
                data[key] = lsn_str(data[key])
        data["lag_bytes"] = int(data["lag_bytes"] or 0)
        return data
    finally:
        conn.close()


@dataclass
class MigrationResult:
    boundary: dict
    write_report: dict
    receiver_stats: Dict[str, ReceiverStats]
    redeliveries: list
    backlog_trace: List[dict] = field(default_factory=list)
    drain_seconds: Optional[float] = None
    consistency: dict = field(default_factory=dict)
    plan: Optional[CutoverPlan] = None


class MigrationOrchestrator:
    def __init__(
        self,
        topology: Topology,
        journal: ReceiverJournal,
        state_dir: str,
        rate_per_sec: float = 25.0,
        fault_source: str = "old",
        stable_lag_bytes: int = 1_048_576,
    ):
        self.topo = topology
        self.journal = journal
        self.state_dir = state_dir
        self.rate = rate_per_sec
        self.fault_source = fault_source
        self.stable_lag_bytes = stable_lag_bytes
        self._fault_events: Dict[str, threading.Event] = {
            "old": threading.Event(),
            "new": threading.Event(),
        }
        self._fault_done: Dict[str, threading.Event] = {
            "old": threading.Event(),
            "new": threading.Event(),
        }
        self.receivers: Dict[str, LogicalReceiver] = {}
        self._stop = threading.Event()

    # ----------------------------------------------------------------- fault

    def _fault_after_read(self, source: str, seq: int) -> None:
        # Record the crash window.  The receiver closes the replication socket
        # immediately after this returns -- before any journal write or slot
        # feedback -- so the read transaction stays retained by the slot.
        log.warning("FAULT: source=%s read seq=%s, disconnecting before ack",
                    source, seq)
        self._fault_done[source].set()

    # --------------------------------------------------------------- build

    def _make_receiver(self, source: str, server: Server) -> LogicalReceiver:
        cfg = ReceiverConfig(
            server=server,
            slot=server.slot,
            journal=self.journal,
            source=source,
            poll_timeout=0.25,
            status_interval=5.0,
            fault_after_read=(
                self._fault_after_read if source == self.fault_source else None
            ),
            fault_budget=1,
        )
        return LogicalReceiver(cfg)

    def _run_receiver(self, source: str, receiver: LogicalReceiver) -> None:
        try:
            receiver.run(ensure_slot=False)
        except Exception as exc:  # pragma: no cover - logged for diagnosis
            log.exception("receiver %s stopped: %s", source, exc)

    # ----------------------------------------------------------------- main

    def execute(
        self,
        pre_cutover_writes: int = 40,
        post_cutover_writes: int = 40,
        drain_idle_rounds: int = 8,
    ) -> MigrationResult:
        topo = self.topo
        # Pre-create both slots before the workload so both retain history.
        boot_old = self._make_receiver("old", topo.old)
        boot_new = self._make_receiver("new", topo.new)
        boot_old._ensure_slot()
        boot_new._ensure_slot()

        counter = SequenceCounter(f"{self.state_dir}/seq.counter", start=1)
        target = WriteTarget("old")
        writers = [
            LoadGenerator(topo.old, topo.table, counter, target, self._stop,
                          rate_per_sec=self.rate),
            LoadGenerator(topo.new, topo.table, counter, target, self._stop,
                          rate_per_sec=self.rate),
        ]
        for writer in writers:
            writer.start()

        # Receivers run on their own threads so both slots stream concurrently
        # while writes continue on whichever cluster is active.
        self.receivers = {
            "old": self._make_receiver("old", topo.old),
            "new": self._make_receiver("new", topo.new),
        }
        threads = {
            source: threading.Thread(
                target=self._run_receiver, args=(source, recv), daemon=True,
                name=f"receiver-{source}")
            for source, recv in self.receivers.items()
        }
        for thread in threads.values():
            thread.start()

        try:
            self._phase_writes_until(counter, pre_cutover_writes, writers)
            # Allow the old receiver to read+fault at least once.
            self._wait_fault(self.fault_source, timeout=15.0)

            # ----- cutover: fence = highest seq allowed on the old cluster.
            fence_seq = counter.next_value - 1
            target.switch("new")
            self.journal.record_cutover_fence(
                fence_seq, topo.old.slot, topo.new.slot)
            log.info("CUTOVER fence_seq=%s old->new", fence_seq)

            self._phase_writes_until(
                counter, fence_seq + post_cutover_writes, writers)
            self._stop.set()
            for writer in writers:
                writer.join(timeout=5)

            drain_start = time.monotonic()
            backlog_trace = self._drain_and_trace(drain_idle_rounds)
            drain_seconds = time.monotonic() - drain_start

            for recv in self.receivers.values():
                recv.stop()
            for thread in threads.values():
                thread.join(timeout=10)
        finally:
            self._stop.set()

        boundary = self.journal.resolve_boundary()
        plan = self._build_plan(boundary)
        consistency = self._consistency_checks(writers)
        return MigrationResult(
            boundary=boundary,
            write_report=write_failures_report(writers),
            receiver_stats={s: r.stats for s, r in self.receivers.items()},
            redeliveries=self.journal.redeliveries(),
            backlog_trace=backlog_trace,
            drain_seconds=drain_seconds,
            consistency=consistency,
            plan=plan,
        )

    # ------------------------------------------------------------- helpers

    def _phase_writes_until(self, counter, target_seq, writers) -> None:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            committed = sum(len(w.successes) for w in writers)
            if counter.next_value - 1 >= target_seq and committed >= target_seq:
                return
            time.sleep(0.1)
        raise TimeoutError("workload did not reach the requested sequence")

    def _wait_fault(self, source: str, timeout: float) -> None:
        if not self._fault_done[source].wait(timeout=timeout):
            raise TimeoutError(f"expected fault on {source} did not occur")

    def _drain_and_trace(self, idle_rounds: int) -> List[dict]:
        trace: List[dict] = []
        # Recovery origin is the first sample that still shows backlog; if the
        # slots are already stable at the first sample the origin is that
        # sample.  Stability must then hold continuously for hold_seconds, and
        # the first stable reading must fall inside the two-second budget.
        hold_seconds = 0.5
        origin: Optional[float] = None
        stable_since: Optional[float] = None
        first_stable_offset: Optional[float] = None
        start = time.monotonic()
        while time.monotonic() - start < 20.0:
            now = time.monotonic()
            snap = {
                "t": round(now - start, 3),
                "old": slot_lag(self.topo.old, self.topo.old.slot),
                "new": slot_lag(self.topo.new, self.topo.new.slot),
            }
            trace.append(snap)
            lags = [
                (s["lag_bytes"] if s else 0)
                for s in (snap["old"], snap["new"])
            ]
            is_stable = all(lag <= self.stable_lag_bytes for lag in lags)
            if not is_stable:
                if origin is None:
                    origin = now
                stable_since = None
                first_stable_offset = None
            else:
                if origin is None:
                    origin = now
                if stable_since is None:
                    stable_since = now
                    first_stable_offset = now - origin
                if now - stable_since >= hold_seconds:
                    break
            time.sleep(0.1)
        self._settle_seconds = first_stable_offset
        return trace

    def _build_plan(self, boundary: dict) -> CutoverPlan:
        old_last = boundary.get("old_last") or {}
        new_first = boundary.get("new_first") or {}
        return CutoverPlan(
            fence_seq=boundary.get("fence_seq") or 0,
            old_slot=boundary.get("old_slot") or self.topo.old.slot,
            new_slot=boundary.get("new_slot") or self.topo.new.slot,
            old_last_commit_lsn=old_last.get("commit_lsn"),
            old_last_xid=old_last.get("xid"),
            new_first_commit_lsn=new_first.get("commit_lsn"),
            new_first_xid=new_first.get("xid"),
        )

    def _consistency_checks(self, writers) -> dict:
        all_seqs = []
        for writer in writers:
            all_seqs.extend(writer.committed_seqs())
        written = sorted(all_seqs)
        applied_seqs = self.journal.applied_seqs()
        written_set = set(written)
        applied_set = set(applied_seqs)
        expected_contiguous = (
            written == list(range(min(written), max(written) + 1))
            if written else True
        )
        return {
            "written_count": len(written),
            "applied_count": len(applied_seqs),
            "distinct_applied": self.journal.distinct_seqs(),
            "missing": sorted(written_set - applied_set),
            "unexpected": sorted(applied_set - written_set),
            "duplicate_application": len(applied_seqs) != len(applied_set),
            "contiguous_writes": expected_contiguous,
            "exact_match": written_set == applied_set,
            "backlog_settled_within_2s": getattr(
                self, "_settle_seconds", None) is not None
            and self._settle_seconds <= 2.0,
            "backlog_settle_seconds": getattr(self, "_settle_seconds", None),
        }
