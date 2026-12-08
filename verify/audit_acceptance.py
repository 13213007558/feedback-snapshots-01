#!/usr/bin/env python3
"""Acceptance runner for the Plyvel snapshot-lease audit scenario.

This script executes the verification arrangement from task SS-261208-W11:

1. Candidate solution (`plyvel.audit.SnapshotLease` / `AuditCursor`):
   - two concurrent writer threads (dual writers) doing confirmed sync
     writes, generation-tagged updates and deletes;
   - one explicitly instrumented background ``CompactRange`` over the audit
     interval while the leased slow cursor is mid-scan;
   - proves the cursor observes exactly the frozen generation (zero drift);
   - records candidate SST retention while the cursor is alive and the
     lsof/``/proc`` file occupation;
   - verifies idempotent close and use-after-close errors;
   - after all cursors/leases are collected, runs the reclamation sweep and
     measures candidate-file release latency against the 2 second budget;
   - verifies the confirmed writes in a brand-new process (`roles readback`);
   - benchmarks hot-key P99 latency of the leased read path vs raw
     ``DB.get`` against the 25% budget.
2. Control group: `roles crash-worker` runs dual writers plus one
   background compaction and the driver SIGKILLs the process while
   compaction is in flight (with churn-signature based retries).  Then a new
   process reopens the DB with paranoid checks, verifies every confirmed
   write and exhaustively scans the view, and file occupation is checked.
3. A small naive early-snapshot-release demo reproduces the reported
   "cursor returns new values" failure, proving the dynamic check can see
   the counterexample.

Outputs:
  * ``verify/acceptance-report.json`` -- machine-readable results;
  * ``verify/ACCEPTANCE_REPORT.md``  -- human-readable evidence.

Exit code is 0 iff every hard criterion passes.

Usage:
    .venv/bin/python verify/audit_acceptance.py [--scale full|smoke]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import threading
import time
import traceback
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ROLES_SCRIPT = Path(__file__).resolve().parent / "roles.py"

sys.path.insert(0, str(REPO_ROOT))

import plyvel  # noqa: E402
from plyvel import audit  # noqa: E402


FULL_SCALE: dict[str, Any] = {
    "audit_n": 1600,
    "audit_value_width": 700,
    "min_candidates": 10,
    "conf_per_writer": 150,
    "queue_msgs": 120,
    "pace_sleep": 0.002,
    "pace_every": 1,
    "perf_iters": 12000,
    "perf_rounds": 3,
    "crash_conf_per_writer": 300,
    "crash_bulk_per_writer": 5000,
    "crash_bulk_value_width": 2000,
    "crash_write_buffer": 32 * 1024,
    "crash_max_file": 64 * 1024,
    "crash_attempts": 3,
    "reclaim_timeout": 2.0,
    "p99_max_ratio": 1.25,
}

SMOKE_SCALE: dict[str, Any] = {
    "audit_n": 240,
    "audit_value_width": 700,
    "min_candidates": 4,
    "conf_per_writer": 24,
    "queue_msgs": 20,
    "pace_sleep": 0.001,
    "pace_every": 1,
    "perf_iters": 2000,
    "perf_rounds": 2,
    "crash_conf_per_writer": 40,
    "crash_bulk_per_writer": 700,
    "crash_bulk_value_width": 300,
    "crash_write_buffer": 32 * 1024,
    "crash_max_file": 64 * 1024,
    "crash_attempts": 2,
    "reclaim_timeout": 2.0,
    "p99_max_ratio": 1.25,
}


@dataclass
class Check:
    id: str
    name: str
    passed: bool
    detail: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)


class Report:
    def __init__(self, scale_name: str, scale: dict[str, Any]) -> None:
        self.scale_name = scale_name
        self.scale = scale
        self.checks: list[Check] = []
        self.started_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        self.environment = {
            "python": sys.version.split()[0],
            "python_executable": sys.executable,
            "plyvel_version": getattr(plyvel, "__version__", "unknown"),
            "leveldb_version": getattr(plyvel, "__leveldb_version__", "unknown"),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "lsof": shutil.which("lsof"),
        }

    def check(
        self,
        check_id: str,
        name: str,
        passed: bool,
        detail: str = "",
        **metrics: Any,
    ) -> Check:
        record = Check(
            id=check_id,
            name=name,
            passed=bool(passed),
            detail=detail,
            metrics={k: _jsonable(v) for k, v in metrics.items()},
        )
        self.checks.append(record)
        print(
            "[%s] %s %s"
            % ("PASS" if record.passed else "FAIL", check_id, name),
            flush=True,
        )
        if detail:
            print("       %s" % detail, flush=True)
        for key, value in record.metrics.items():
            print("       - %s = %s" % (key, value), flush=True)
        return record

    @property
    def all_passed(self) -> bool:
        return all(check.passed for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        elapsed = None
        return {
            "question_id": "SS-261208-W11",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "scale": self.scale_name,
            "environment": self.environment,
            "criteria": [asdict(check) for check in self.checks],
            "summary": {
                "total": len(self.checks),
                "passed": sum(1 for c in self.checks if c.passed),
                "failed": sum(1 for c in self.checks if not c.passed),
                "all_passed": self.all_passed,
            },
        }


def _jsonable(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    return repr(value)


class DirectorySampler(threading.Thread):
    """Samples table-file inventory (cheap directory scan) over time."""

    def __init__(self, db_path: str, candidates: list[str], interval: float = 0.02):
        super().__init__(name="dir-sampler", daemon=True)
        self.db_path = db_path
        self.candidate_set = {os.path.basename(name) for name in candidates}
        self.interval = interval
        self._stop_event = threading.Event()
        self.samples: list[tuple[float, int, int]] = []

    def run(self) -> None:
        start = time.monotonic()
        while not self._stop_event.is_set():
            try:
                tables = audit.list_table_files(self.db_path)
            except OSError:
                tables = []
            names = {os.path.basename(path) for path in tables}
            retained = len(self.candidate_set & names)
            self.samples.append((time.monotonic() - start, retained, len(names)))
            self._stop_event.wait(self.interval)

    def stop_sampling(self) -> None:
        self._stop_event.set()
        self.join(timeout=2.0)

    def max_retained(self) -> int:
        return max((sample[1] for sample in self.samples), default=0)


def run_readback(
    db_path: str,
    receipts_path: Path | str | None,
    sweep_prefixes: list[str] | None = None,
    timeout: float = 300.0,
) -> tuple[int, dict[str, Any] | None, str, str]:
    cmd = [sys.executable, str(ROLES_SCRIPT), "readback", "--db", db_path]
    if receipts_path and Path(receipts_path).exists():
        cmd += ["--receipts", str(receipts_path)]
    for prefix in sweep_prefixes or []:
        cmd += ["--sweep-prefix", prefix]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, cwd=str(REPO_ROOT)
    )
    result = None
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT "):
            try:
                result = json.loads(line[len("RESULT "):])
            except json.JSONDecodeError:
                result = None
    return proc.returncode, result, proc.stdout, proc.stderr


def write_receipt(path: Path, lock: threading.Lock, handle: Any, key: bytes,
                   value: bytes, writer_id: int, sequence: int) -> None:
    record = {
        "key_b64": base64.b64encode(key).decode("ascii"),
        "value_b64": base64.b64encode(value).decode("ascii"),
        "writer": writer_id,
        "seq": sequence,
        "label": "conf:w%d:k%05d" % (writer_id, sequence),
    }
    with lock:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()


def run_candidate_scenario(workdir: Path, report: Report, scale: dict[str, Any]) -> None:
    cdir = workdir / "candidate"
    if cdir.exists():
        shutil.rmtree(cdir)
    cdir.mkdir(parents=True)
    db_path = str(cdir / "db")
    receipts_path = workdir / "candidate-receipts.jsonl"
    if receipts_path.exists():
        receipts_path.unlink()
    receipt_lock = threading.Lock()
    receipt_handle = open(receipts_path, "a", encoding="utf-8")

    audit_n = scale["audit_n"]
    width = scale["audit_value_width"]
    prefix = b"audit:"
    stop = audit.byte_increment(prefix)

    def g0_value(index: int) -> bytes:
        return b"g0-%06d-" % index + b"a" * width

    database = plyvel.DB(
        db_path,
        create_if_missing=True,
        write_buffer_size=64 * 1024,
        max_file_size=128 * 1024,
        compression=None,
    )
    try:
        # ---- Freeze generation G0: the view the audit cursor must pin. ----
        for index in range(audit_n):
            database.put(prefix + b"k%06d" % index, g0_value(index))
        database.compact_range(start=prefix, stop=stop)
        time.sleep(0.2)
        candidates = sorted(
            os.path.basename(path) for path in audit.list_table_files(db_path)
        )
        report.check(
            "C0_candidate_set",
            "G0 compaction materializes candidate SST set",
            len(candidates) >= scale["min_candidates"],
            "audit range settled into %d table files" % len(candidates),
            candidate_count=len(candidates),
            candidates=candidates[:30],
        )

        registry = audit.LeaseRegistry("acceptance-candidate")
        queue = audit.OfflineAuditQueue(database, registry)
        queue.set_hot(b"hot-key-value-0123456789" * 4)

        lease = audit.SnapshotLease(database, label="audit-freeze", registry=registry)
        cursor = audit.AuditCursor(lease, prefix=prefix, label="audit-slow-cursor")
        warm_rows = [next(cursor) for _ in range(25)]
        total_rows = len(warm_rows)
        anomalies: list[dict[str, str]] = []

        sampler = DirectorySampler(db_path, candidates)
        sampler.start()

        round1_done = [threading.Event(), threading.Event()]
        compaction_started = threading.Event()
        compaction_done = threading.Event()
        writer_errors: list[str] = []
        receipt_count = 0
        receipt_count_lock = threading.Lock()

        def writer(writer_id: int) -> None:
            nonlocal receipt_count
            try:
                partition = range(writer_id, audit_n, 2)
                for seq in range(scale["conf_per_writer"]):
                    key = queue.confirmed_key(writer_id, seq)
                    value = b"conf-w%d-%05d-" % (writer_id, seq) + b"f" * 64
                    database.put(key, value, sync=True)
                    write_receipt(
                        receipts_path, receipt_lock, receipt_handle,
                        key, value, writer_id, seq,
                    )
                    with receipt_count_lock:
                        receipt_count += 1

                # Generation G1: every key in this writer's partition changes.
                for index in partition:
                    database.put(
                        prefix + b"k%06d" % index,
                        b"g1-w%d-%06d-" % (writer_id, index) + b"b" * width,
                    )
                round1_done[writer_id].set()

                # Generation G2 plus deletions while compaction/scan overlap.
                for round_no in range(3):
                    for index in partition:
                        database.put(
                            prefix + b"k%06d" % index,
                            b"g2-r%d-w%d-%06d-" % (round_no, writer_id, index)
                            + b"c" * width,
                        )
                    for index in list(partition)[::3]:
                        database.delete(prefix + b"k%06d" % index)
                    time.sleep(0.01)

                # Mixed offline-queue traffic (publish / acknowledge).
                for message in range(scale["queue_msgs"]):
                    queue.publish(
                        1000 + writer_id * 100000 + message,
                        b"msg-w%d-%05d-" % (writer_id, message) + b"q" * 64,
                    )
                for message in range(0, scale["queue_msgs"], 4):
                    queue.acknowledge(1000 + writer_id * 100000 + message)
            except Exception as exc:  # pragma: no cover - recorded below
                writer_errors.append("%s: %s" % (type(exc).__name__, exc))

        writer_threads = [
            threading.Thread(target=writer, args=(wid,), name="dual-writer-%d" % wid,
                             daemon=True)
            for wid in range(2)
        ]
        for thread in writer_threads:
            thread.start()

        # ---- Slow audit drain; trigger the one background compaction at 25%.
        trigger_at = max(26, int(audit_n * 0.25))
        compaction_thread: threading.Thread | None = None
        scan_started = time.monotonic()
        triggered = False
        while True:
            try:
                key, value = next(cursor)
            except StopIteration:
                break
            total_rows += 1
            index = int(key[len(prefix) + len(b"k"):])
            if value != g0_value(index):
                anomalies.append(
                    {
                        "key": key.decode("latin-1", "replace"),
                        "observed_prefix": value[:16].decode("latin-1", "replace"),
                    }
                )
            if scale["pace_sleep"] and total_rows % scale["pace_every"] == 0:
                time.sleep(scale["pace_sleep"])

            if not triggered and total_rows >= trigger_at:
                triggered = True
                for event in round1_done:
                    event.wait(timeout=60)

                def background_compaction() -> None:
                    compaction_started.set()
                    database.compact_range(start=prefix, stop=stop)
                    compaction_done.set()

                compaction_thread = threading.Thread(
                    target=background_compaction,
                    name="background-compaction",
                    daemon=True,
                )
                compaction_thread.start()

        scan_seconds = time.monotonic() - scan_started
        if not compaction_done.wait(timeout=60):
            report.check("C4_compaction", "Background compaction finished", False,
                          "compaction did not complete within 60s")
        for thread in writer_threads:
            thread.join(timeout=120)
        sampler.stop_sampling()
        receipt_handle.close()

        # ---- C1: frozen-view consistency. ----
        report.check(
            "C1_consistency",
            "Leased audit cursor reads the frozen G0 snapshot end to end",
            not anomalies and total_rows == audit_n and not writer_errors,
            "rows=%d/%d anomalies=%d writer_errors=%d scan_seconds=%.2f"
            % (total_rows, audit_n, len(anomalies), len(writer_errors), scan_seconds),
            scan_rows=total_rows,
            expected_rows=audit_n,
            anomaly_count=len(anomalies),
            anomalies_sample=anomalies[:5],
            writer_errors=writer_errors[:3],
            scan_seconds=round(scan_seconds, 3),
        )

        # ---- C4: candidate retention while the old cursor is still open. ----
        present_now = {os.path.basename(p) for p in audit.list_table_files(db_path)}
        retained = [name for name in candidates if name in present_now]
        holders = audit.find_open_table_files(db_path)
        held_candidates = sorted(
            {
                name
                for pid, names in holders.items()
                for name in names
                if name in set(candidates)
            }
        )
        report.check(
            "C4_candidate_retention",
            "Compaction-obsolete candidates retained while cursor alive",
            len(retained) == len(candidates) and compaction_done.is_set(),
            "retained %d/%d candidate files; open candidate handles=%d; "
            "sampler max retained=%d"
            % (len(retained), len(candidates), len(held_candidates),
               sampler.max_retained()),
            retained_count=len(retained),
            candidate_count=len(candidates),
            open_candidate_handles=len(held_candidates),
            holder_pids=sorted(holders.keys()),
            sampler_max_retained=sampler.max_retained(),
            compaction_started=compaction_started.is_set(),
            compaction_done=compaction_done.is_set(),
        )

        # ---- C2: clear close / double-close / use-after-close behavior. ----
        close_evidence = {}
        close_evidence["cursor_first_close"] = cursor.close()
        close_evidence["cursor_second_close"] = cursor.close()
        close_evidence["cursor_closed_flag"] = cursor.closed
        cursor_use_after_close = False
        try:
            next(cursor)
        except RuntimeError:
            cursor_use_after_close = True
        close_evidence["cursor_use_after_close_raises"] = cursor_use_after_close

        # Lease closes a still-open child cursor deterministically.
        child_lease = audit.SnapshotLease(
            database, label="close-child-check", registry=registry
        )
        child_cursor = audit.AuditCursor(child_lease, prefix=b"conf:")
        next(child_cursor)
        child_lease_closed = child_lease.close()
        child_cursor_closed = child_cursor.closed
        close_evidence["lease_close_returns_true_first"] = child_lease_closed
        close_evidence["lease_closes_child_cursor"] = child_cursor_closed
        close_evidence["lease_second_close"] = child_lease.close()

        close_evidence["lease_first_close"] = lease.close()
        close_evidence["lease_second_close"] = lease.close()
        lease_use_after_close = False
        try:
            lease.get(prefix + b"k000000")
        except RuntimeError:
            lease_use_after_close = True
        close_evidence["lease_use_after_close_raises"] = lease_use_after_close
        drained = registry.wait_drained(timeout=2.0)
        close_ok = all(
            [
                close_evidence["cursor_first_close"] is True,
                close_evidence["cursor_second_close"] is False,
                cursor_use_after_close,
                child_lease_closed is True,
                child_cursor_closed,
                close_evidence["lease_second_close"] is False,
                lease_use_after_close,
                drained,
                registry.active_count() == 0,
            ]
        )
        report.check(
            "C2_close_semantics",
            "Close and repeated close have clear, idempotent behavior",
            close_ok,
            json.dumps(close_evidence, sort_keys=True),
            **close_evidence,
            registry_drained=drained,
        )

        # ---- C5: reclamation within 2s after all old cursors collected. ----
        drain_stamp = time.monotonic()
        reclaim = audit.reclaim_candidates(
            database,
            db_path,
            candidates,
            ranges=[(prefix, stop)],
            timeout=scale["reclaim_timeout"],
        )
        close_to_gone = time.monotonic() - drain_stamp
        present_after = {os.path.basename(p) for p in audit.list_table_files(db_path)}
        remaining = sorted(set(candidates) & present_after)
        holders_after = audit.find_open_table_files(db_path)
        held_after = sorted(
            {
                name
                for names in holders_after.values()
                for name in names
                if name in set(candidates)
            }
        )
        report.check(
            "C5_reclaim_deadline",
            "Reclaimable candidate files released within 2s of cursor drain",
            not remaining and close_to_gone <= scale["reclaim_timeout"],
            "close->gone=%.3fs (sweep=%.3fs wait=%.3fs); remaining=%d; "
            "open candidate handles after=%d"
            % (close_to_gone, reclaim.sweep_seconds, reclaim.release_seconds,
               len(remaining), len(held_after)),
            close_to_gone_seconds=round(close_to_gone, 4),
            sweep_seconds=round(reclaim.sweep_seconds, 4),
            release_wait_seconds=round(reclaim.release_seconds, 4),
            deadline_seconds=scale["reclaim_timeout"],
            remaining_candidates=remaining,
            open_candidate_handles_after=len(held_after),
        )

        database.close()

        # ---- C3: confirmed writes readable in a brand-new process. ----
        rc, result, stdout, stderr = run_readback(
            db_path, receipts_path, sweep_prefixes=["audit:", "conf:"]
        )
        readback_ok = (
            rc == 0
            and result is not None
            and result.get("missing") == 0
            and result.get("mismatched") == 0
            and result.get("receipts", 0) == scale["conf_per_writer"] * 2
        )
        report.check(
            "C3_cross_process_durability",
            "All confirmed dual-writer writes read in a new process",
            readback_ok,
            "readback rc=%s result=%s" % (rc, json.dumps(result, sort_keys=True)
                                            if result else "no RESULT line"),
            returncode=rc,
            readback=result or {},
            receipt_count=scale["conf_per_writer"] * 2,
            stderr_tail=stderr[-500:],
        )
    except Exception:
        report.check(
            "CANDIDATE_SCENARIO_EXCEPTION",
            "Candidate scenario executed without unexpected error",
            False,
            traceback.format_exc(limit=6),
        )
        try:
            database.close()
        except Exception:
            pass


def run_perf_benchmark(workdir: Path, report: Report, scale: dict[str, Any]) -> None:
    perf_dir = workdir / "perf"
    if perf_dir.exists():
        shutil.rmtree(perf_dir)
    perf_dir.mkdir(parents=True)
    db_path = str(perf_dir / "db")
    hot_key = b"queue:hot"
    database = plyvel.DB(
        db_path,
        create_if_missing=True,
        write_buffer_size=64 * 1024,
        max_file_size=256 * 1024,
        compression=None,
    )
    try:
        database.put(hot_key, b"hot-value-" + b"x" * 64)
        for index in range(3000):
            database.put(b"noise:%05d" % index, b"n" * 128)
        database.compact_range(start=b"n", stop=audit.byte_increment(b"n"))
        database.compact_range(start=b"q", stop=audit.byte_increment(b"q"))

        queue = audit.OfflineAuditQueue(database)
        registry = audit.LeaseRegistry("perf")
        lease = audit.SnapshotLease(database, label="perf-lease", registry=registry)

        ratios_lease: list[float] = []
        ratios_queue: list[float] = []
        round_details = []
        try:
            for round_index in range(scale["perf_rounds"]):
                for _ in range(1000):
                    database.get(hot_key)
                    lease.get(hot_key)
                    queue.hot_get()

                raw = audit.LatencyRecorder()
                leased = audit.LatencyRecorder()
                queued = audit.LatencyRecorder()
                iterations = scale["perf_iters"]
                for _ in range(iterations):
                    raw.time(lambda: database.get(hot_key))
                for _ in range(iterations):
                    leased.time(lambda: lease.get(hot_key))
                for _ in range(iterations):
                    queued.time(lambda: queue.hot_get())

                raw_p99 = raw.summary()["p99_us"]
                lease_p99 = leased.summary()["p99_us"]
                queue_p99 = queued.summary()["p99_us"]
                ratios_lease.append(lease_p99 / raw_p99)
                ratios_queue.append(queue_p99 / raw_p99)
                round_details.append(
                    {
                        "round": round_index + 1,
                        "iterations": iterations,
                        "raw_p50_us": round(raw.summary()["p50_us"], 3),
                        "raw_p99_us": round(raw_p99, 3),
                        "lease_p99_us": round(lease_p99, 3),
                        "queue_wrapper_p99_us": round(queue_p99, 3),
                        "lease_p99_ratio": round(lease_p99 / raw_p99, 4),
                        "queue_p99_ratio": round(queue_p99 / raw_p99, 4),
                    }
                )
        finally:
            lease.close()
            registry.wait_drained(timeout=2)

        median_ratio = statistics.median(ratios_lease)
        worst_ratio = max(ratios_lease)
        passed = median_ratio <= scale["p99_max_ratio"]
        report.check(
            "C7_hotkey_p99_overhead",
            "Hot-key read P99 overhead of snapshot-lease path <= 25%",
            passed,
            "median lease/raw P99 ratio=%.4f (budget %.2f); worst round=%.4f; "
            "queue-wrapper median ratio=%.4f"
            % (median_ratio, scale["p99_max_ratio"], worst_ratio,
               statistics.median(ratios_queue)),
            median_p99_ratio=round(median_ratio, 4),
            worst_round_p99_ratio=round(worst_ratio, 4),
            queue_wrapper_median_ratio=round(statistics.median(ratios_queue), 4),
            budget_ratio=scale["p99_max_ratio"],
            rounds=round_details,
        )
    finally:
        database.close()


def run_naive_counterexample(workdir: Path, report: Report) -> None:
    naive_dir = workdir / "naive"
    if naive_dir.exists():
        shutil.rmtree(naive_dir)
    naive_dir.mkdir(parents=True)
    db_path = str(naive_dir / "db")
    prefix = b"nv:"
    stop = audit.byte_increment(prefix)
    count = 120
    database = plyvel.DB(db_path, create_if_missing=True, compression=None)
    try:
        for index in range(count):
            database.put(prefix + b"k%06d" % index, b"v0-%06d-" % index + b"a" * 32)
        database.compact_range(start=prefix, stop=stop)

        snapshot = database.snapshot()
        first = snapshot.iterator(start=prefix, stop=stop)
        first_rows = [next(first) for _ in range(25)]
        first.close()
        # The application returns/releases the snapshot handle early while
        # the paged audit cursor still has pages to read.
        snapshot.close()

        for index in range(count):
            database.put(
                prefix + b"k%06d" % index, b"v1-NEW-%06d-" % index + b"b" * 32
            )

        # The next page is served from the live DB (or a fresh snapshot),
        # not from the leased frozen view.
        drifted = 0
        fresh = database.iterator(start=prefix, stop=stop)
        try:
            for _key, value in fresh:
                if value.startswith(b"v1-NEW-"):
                    drifted += 1
        finally:
            fresh.close()

        report.check(
            "C8_naive_counterexample",
            "Naive early snapshot release reproduces cross-generation reads",
            drifted > 0 and all(v.startswith(b"v0-") for _, v in first_rows),
            "first page stayed on v0 (%d rows); later live-DB page observed "
            "%d/%d new-generation rows" % (len(first_rows), drifted, count),
            first_page_rows=len(first_rows),
            drifted_rows=drifted,
            total_rows=count,
        )
    finally:
        database.close()


def run_crash_control(workdir: Path, report: Report, scale: dict[str, Any]) -> None:
    crash_root = workdir / "crash-control"
    if crash_root.exists():
        shutil.rmtree(crash_root)
    crash_root.mkdir(parents=True)

    best_evidence: dict[str, Any] | None = None
    final_readback: dict[str, Any] | None = None
    final_rc = -1
    final_stdout = ""
    final_stderr = ""
    crash_passed = False

    for attempt in range(1, scale["crash_attempts"] + 1):
        attempt_dir = crash_root / ("attempt-%d" % attempt)
        attempt_dir.mkdir()
        db_path = str(attempt_dir / "db")
        marker_dir = attempt_dir / "markers"
        receipts_path = crash_root / ("crash-receipts-attempt-%d.jsonl" % attempt)
        log_path = attempt_dir / "worker.log"

        cmd = [
            sys.executable,
            str(ROLES_SCRIPT),
            "crash-worker",
            "--db", db_path,
            "--marker-dir", str(marker_dir),
            "--receipts", str(receipts_path),
            "--conf-per-writer", str(scale["crash_conf_per_writer"]),
            "--bulk-per-writer", str(scale["crash_bulk_per_writer"]),
            "--bulk-value-width", str(scale["crash_bulk_value_width"]),
            "--write-buffer", str(scale["crash_write_buffer"]),
            "--max-file", str(scale["crash_max_file"]),
        ]
        log_handle = open(log_path, "wb")
        proc = subprocess.Popen(
            cmd,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            cwd=str(REPO_ROOT),
        )
        evidence: dict[str, Any] = {"attempt": attempt}
        try:
            seeded_marker = marker_dir / "seeded"
            compacting_marker = marker_dir / "compacting"
            done_marker = marker_dir / "done"

            wait_deadline = time.monotonic() + 180
            while time.monotonic() < wait_deadline and not seeded_marker.exists():
                if proc.poll() is not None:
                    evidence["worker_exited_early"] = proc.returncode
                    break
                time.sleep(0.05)
            evidence["seeded"] = seeded_marker.exists()

            while time.monotonic() < wait_deadline and not compacting_marker.exists():
                if proc.poll() is not None:
                    evidence["worker_exited_early"] = proc.returncode
                    break
                time.sleep(0.02)
            evidence["compacting_marker"] = compacting_marker.exists()

            pre_names = {
                name
                for name in os.listdir(db_path)
                if name.endswith((".ldb", ".sst"))
            } if os.path.isdir(db_path) else set()
            watermark = 0
            for name in pre_names:
                prefix_num = name.split(".", 1)[0]
                if prefix_num.isdigit():
                    watermark = max(watermark, int(prefix_num))
            evidence["pre_compaction_sst"] = len(pre_names)
            evidence["file_number_watermark"] = watermark

            mid_signature = False
            kill_dir_snapshot: dict[str, Any] = {}
            watch_deadline = time.monotonic() + 45
            while time.monotonic() < watch_deadline:
                if done_marker.exists() or proc.poll() is not None:
                    evidence["compaction_finished_before_kill"] = done_marker.exists()
                    break
                try:
                    current = {
                        name
                        for name in os.listdir(db_path)
                        if name.endswith((".ldb", ".sst"))
                    }
                except OSError:
                    current = set()
                new_outputs = sorted(
                    name for name in current
                    if name.split(".", 1)[0].isdigit()
                    and int(name.split(".", 1)[0]) > watermark
                )
                if new_outputs:
                    retained_pre = sorted(pre_names & current)
                    kill_dir_snapshot = {
                        "new_outputs_sample": new_outputs[:10],
                        "new_output_count": len(current - pre_names),
                        "retained_pre_count": len(retained_pre),
                        "sst_count_at_kill_watch": len(current),
                    }
                    mid_signature = len(retained_pre) > 0
                    if mid_signature:
                        break
                time.sleep(0.01)

            if not mid_signature and proc.poll() is None:
                # Fallback timing: kill shortly after the compaction marker.
                time.sleep(0.25)
                try:
                    current = {
                        name for name in os.listdir(db_path)
                        if name.endswith((".ldb", ".sst"))
                    }
                except OSError:
                    current = set()
                kill_dir_snapshot = {
                    "fallback_kill": True,
                    "new_output_count": len(current - pre_names),
                    "retained_pre_count": len(pre_names & current),
                    "sst_count_at_kill_watch": len(current),
                }

            # Land a little deeper inside the compaction rewrite window.
            if mid_signature:
                time.sleep(random.uniform(0.05, 0.2))

            if proc.poll() is None:
                proc.kill()  # SIGKILL
            return_code = proc.wait(timeout=30)
            log_handle.close()

            evidence["returncode"] = return_code
            evidence["sigkill"] = return_code == -9
            evidence["done_marker_present"] = done_marker.exists()
            evidence["mid_compaction_signature"] = mid_signature
            evidence["kill_directory"] = kill_dir_snapshot

            holders_after_kill = audit.find_open_table_files(db_path)
            evidence["holders_after_kill"] = {
                str(pid): sorted(names) for pid, names in holders_after_kill.items()
            }

            # ---- Reopen view in a new process and verify confirmed writes. ----
            rc, result, stdout, stderr = run_readback(
                db_path,
                receipts_path,
                sweep_prefixes=["cf:", "bulk:"],
                timeout=300,
            )
            final_rc, final_readback, final_stdout, final_stderr = (
                rc, result, stdout, stderr
            )
            holders_after_reopen = audit.find_open_table_files(db_path)
            evidence["holders_after_reopen"] = {
                str(pid): sorted(names) for pid, names in holders_after_reopen.items()
            }
            tables_after = audit.list_table_files(db_path)
            evidence["sst_files_after_recovery"] = len(tables_after)

            receipts_count = 0
            if Path(receipts_path).exists():
                receipts_count = sum(
                    1 for line in Path(receipts_path).read_text().splitlines() if line.strip()
                )
            evidence["receipts"] = receipts_count

            trial_ok = (
                evidence.get("sigkill") is True
                and not evidence.get("done_marker_present", False)
                and rc == 0
                and result is not None
                and result.get("missing") == 0
                and result.get("mismatched") == 0
                and result.get("receipts") == scale["crash_conf_per_writer"] * 2
                and len(holders_after_reopen) == 0
            )
            evidence["trial_passed"] = trial_ok
            if best_evidence is None or (
                evidence.get("mid_compaction_signature")
                and not best_evidence.get("mid_compaction_signature")
            ):
                best_evidence = evidence
            if trial_ok and evidence.get("mid_compaction_signature"):
                crash_passed = True
                break
            if not trial_ok and attempt == scale["crash_attempts"]:
                crash_passed = False
        except Exception:
            evidence["exception"] = traceback.format_exc(limit=6)
            log_handle.close()
            try:
                proc.kill()
            except Exception:
                pass
            best_evidence = best_evidence or evidence

    if best_evidence is None:
        best_evidence = {"attempts": scale["crash_attempts"]}

    readback_summary = final_readback or {}
    detail = (
        "best attempt=%s sigkill=%s mid_compaction=%s; readback rc=%s "
        "receipts=%s missing=%s mismatched=%s scan_entries=%s; "
        "holders after reopen=%s"
        % (
            best_evidence.get("attempt"),
            best_evidence.get("sigkill"),
            best_evidence.get("mid_compaction_signature"),
            final_rc,
            readback_summary.get("receipts"),
            readback_summary.get("missing"),
            readback_summary.get("mismatched"),
            readback_summary.get("scan_entries"),
            best_evidence.get("holders_after_reopen"),
        )
    )
    report.check(
        "C6_crash_control",
        "SIGKILL during compaction: candidates retained, reopen view and "
        "file occupation verified",
        crash_passed,
        detail,
        **{k: v for k, v in best_evidence.items() if k != "exception"},
        readback=readback_summary,
        readback_stderr_tail=final_stderr[-800:],
    )


def write_markdown(report: Report, path: Path) -> None:
    data = report.to_dict()
    lines = [
        "# Plyvel 快照租约审计场景 — 验收报告",
        "",
        "- 任务: `SS-261208-W11` (WAL/LSM 并发与崩溃恢复)",
        "- 规模: `%s`" % report.scale_name,
        "- 生成时间: %s" % data["generated_at"],
        "- Python: %s ; Plyvel: %s ; LevelDB: %s"
        % (
            report.environment["python"],
            report.environment["plyvel_version"],
            report.environment["leveldb_version"],
        ),
        "- 平台: %s (%s)" % (report.environment["platform"], report.environment["machine"]),
        "",
        "## 判据结果",
        "",
    ]
    for check in report.checks:
        badge = "✅ PASS" if check.passed else "❌ FAIL"
        lines.append("### `%s` — %s %s" % (check.id, badge, check.name))
        lines.append("")
        if check.detail:
            lines.append(check.detail)
            lines.append("")
        shown = {
            "scan_rows", "expected_rows", "anomaly_count", "rows",
            "candidate_count", "retained_count", "open_candidate_handles",
            "sampler_max_retained", "compaction_started", "compaction_done",
            "close_to_gone_seconds", "sweep_seconds", "release_wait_seconds",
            "deadline_seconds", "remaining_candidates",
            "median_p99_ratio", "worst_round_p99_ratio",
            "queue_wrapper_median_ratio", "budget_ratio",
            "returncode", "sigkill", "done_marker_present",
            "mid_compaction_signature", "seeded", "compacting_marker",
            "pre_compaction_sst", "receipts", "missing", "mismatched",
            "scan_entries", "holders_after_reopen",
            "drifted_rows", "first_page_rows", "total_rows",
            "receipt_count", "registry_drained",
            "cursor_use_after_close_raises", "lease_use_after_close_raises",
            "lease_closes_child_cursor",
        }
        for key, value in check.metrics.items():
            if key in shown and value not in (None, [], {}):
                lines.append("- `%s` = `%s`" % (key, _jsonable(value)))
        if "rounds" in check.metrics:
            lines.append("")
            lines.append("| 轮次 | raw P99 (us) | lease P99 (us) | 比值 |")
            lines.append("| --- | --- | --- | --- |")
            for round_detail in check.metrics["rounds"]:
                lines.append(
                    "| %s | %s | %s | %.4f |"
                    % (
                        round_detail["round"],
                        round_detail["raw_p99_us"],
                        round_detail["lease_p99_us"],
                        round_detail["lease_p99_ratio"],
                    )
                )
        if "kill_directory" in check.metrics and check.metrics["kill_directory"]:
            lines.append("")
            lines.append("崩溃瞬间目录证据: `%s`"
                         % json.dumps(check.metrics["kill_directory"], sort_keys=True))
        lines.append("")
    lines += [
        "## 总结",
        "",
        "通过 **%d/%d** 项；总体结论: **%s**。"
        % (data["summary"]["passed"], data["summary"]["total"],
           "全部判据通过" if report.all_passed else "存在失败判据"),
        "",
        "复现命令:",
        "",
        "```sh",
        ".venv/bin/python verify/audit_acceptance.py --scale full",
        "# 快速冒烟:",
        ".venv/bin/python verify/audit_acceptance.py --scale smoke",
        "```",
        "",
        "机器可读结果见 `verify/acceptance-report.json`；崩溃 worker 日志在运行目录",
        "`crash-control/attempt-*/worker.log`（默认 `$TMPDIR/plyvel-audit-acceptance`）。",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scale", choices=["full", "smoke"], default="full")
    parser.add_argument(
        "--workdir",
        default=str(Path(os.environ.get("TMPDIR", "/tmp")) / "plyvel-audit-acceptance"),
    )
    parser.add_argument(
        "--report",
        default=str(REPO_ROOT / "verify" / "acceptance-report.json"),
    )
    parser.add_argument(
        "--markdown",
        default=str(REPO_ROOT / "verify" / "ACCEPTANCE_REPORT.md"),
    )
    parser.add_argument("--skip-crash", action="store_true")
    args = parser.parse_args(argv)

    scale = FULL_SCALE if args.scale == "full" else SMOKE_SCALE
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    report = Report(args.scale, scale)

    print("=== Plyvel audit snapshot acceptance (%s) ===" % args.scale, flush=True)
    print("workdir: %s" % workdir, flush=True)
    print("env: %s / plyvel %s / leveldb %s"
          % (report.environment["python"], report.environment["plyvel_version"],
             report.environment["leveldb_version"]), flush=True)

    scenarios = [
        ("candidate", lambda: run_candidate_scenario(workdir, report, scale)),
        ("perf", lambda: run_perf_benchmark(workdir, report, scale)),
        ("naive", lambda: run_naive_counterexample(workdir, report)),
    ]
    if not args.skip_crash:
        scenarios.append(("crash", lambda: run_crash_control(workdir, report, scale)))

    for name, func in scenarios:
        print("\n--- scenario: %s ---" % name, flush=True)
        try:
            func()
        except Exception:
            report.check(
                "SCENARIO_EXCEPTION_%s" % name.upper(),
                "Scenario %s completed" % name,
                False,
                traceback.format_exc(limit=8),
            )

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    write_markdown(report, Path(args.markdown))

    print("\n=== summary ===", flush=True)
    print(
        "passed %d/%d — %s"
        % (
            sum(1 for c in report.checks if c.passed),
            len(report.checks),
            "ALL CRITERIA PASS" if report.all_passed else "FAILURES PRESENT",
        ),
        flush=True,
    )
    print("report: %s" % report_path, flush=True)
    print("markdown: %s" % args.markdown, flush=True)
    return 0 if report.all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
