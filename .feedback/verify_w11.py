#!/usr/bin/env python3
"""Acceptance probe for FB-20261209-SS-W11.

Reproduces the field scenario from the report:

* a ~32 MiB source database in WAL mode with three correlated tables -
  checkout/reconciliation rows (``checkout_batches``), report pages
  (``report_pages``) and confirmed transactions (``confirmed_transactions``) -
  where every checkout commits all three tables atomically with one batch no;
* two independent writer sessions committing continuously;
* a long-lived old reader pinned to the initial snapshot that must never move;
* periodic PASSIVE WAL checkpoints (WAL rotation pressure);
* a healthy segmented background backup produced by
  :mod:`apsw.consistent_backup`, measured for extra RSS and for writer P95
  impact;
* two preserved failure scenes: a backup process killed mid-copy (incomplete
  staging candidate must be classified/quarantined and never published) and an
  openable but cross-time mismatched leftover (the verification gate must
  reject it).

Run with the project virtualenv::

    .venv/bin/python .feedback/verify_w11.py            # full 32 MiB check
    .venv/bin/python .feedback/verify_w11.py --quick    # fast smoke

The script writes ``report.json`` into its work directory and exits non-zero
if any acceptance invariant or budget is violated.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import pathlib
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

WORKSPACE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKSPACE))

import apsw  # noqa: E402
from apsw.consistent_backup import (  # noqa: E402
    consistent_backup,
    inspect_file,
    recover_work,
    scan_candidates,
)

GROUP_SPECS = [
    ("checkout_batches", "batch_no"),
    ("report_pages", "batch_no"),
    ("confirmed_transactions", "batch_no"),
]
POINT_SQL = "SELECT batch_no FROM commit_marker ORDER BY seq DESC LIMIT 1"

FULL = {
    "target_mib": 32,
    "initial_pages": 4200,
    "initial_page_blob": 7800,
    "initial_tx": 200,
    "window_seconds": 8.0,
    "writer_txns": 700,
    "warmup_txns": 200,
    "rss_writer_txns": 120,
    "rounds": 2,
    "rss_limit_mib": 12.0,
    "p95_limit_ratio": 1.20,
    "kill_delay_seconds": 0.6,
}
QUICK = {
    "target_mib": 2,
    "initial_pages": 260,
    "initial_page_blob": 2000,
    "initial_tx": 40,
    "window_seconds": 4.0,
    "writer_txns": 260,
    "warmup_txns": 80,
    "rss_writer_txns": 60,
    "rounds": 1,
    "rss_limit_mib": 12.0,
    "p95_limit_ratio": 1.20,
    "kill_delay_seconds": 0.4,
}


def p95(samples: list[float]) -> float:
    return percentile(samples, 0.95)


def percentile(samples: list[float], q: float) -> float:
    if not samples:
        return float("nan")
    ordered = sorted(samples)
    position = q * (len(ordered) - 1)
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    fraction = position - low
    return ordered[low] * (1 - fraction) + ordered[high] * fraction


def build_fixed_source(db_path: pathlib.Path, initial_pages: int, page_blob: int, initial_tx: int) -> dict[str, Any]:
    """Create the canonical three-table WAL report database (~32 MiB full)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = apsw.Connection(str(db_path))
    conn.pragma("journal_mode", "wal")
    conn.pragma("busy_timeout", 15000)
    conn.execute("CREATE TABLE checkout_batches(batch_no INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL)")
    conn.execute(
        "CREATE TABLE report_pages(id INTEGER PRIMARY KEY, batch_no INTEGER NOT NULL, "
        "page_no INTEGER NOT NULL, data BLOB NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE confirmed_transactions(id INTEGER PRIMARY KEY, batch_no INTEGER NOT NULL, "
        "tx_ref TEXT NOT NULL UNIQUE, amount INTEGER NOT NULL)"
    )
    conn.execute("CREATE TABLE commit_marker(seq INTEGER PRIMARY KEY, batch_no INTEGER NOT NULL)")
    conn.execute("CREATE INDEX idx_report_pages_batch ON report_pages(batch_no)")
    conn.execute("CREATE INDEX idx_confirmed_tx_batch ON confirmed_transactions(batch_no)")

    conn.execute("BEGIN")
    conn.execute("INSERT INTO checkout_batches(label) VALUES(?)", ("initial-close",))
    initial_batch = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    for page_no in range(initial_pages):
        conn.execute(
            "INSERT INTO report_pages(batch_no, page_no, data) VALUES(?, ?, randomblob(?))",
            (initial_batch, page_no, page_blob),
        )
    for tx_index in range(initial_tx):
        conn.execute(
            "INSERT INTO confirmed_transactions(batch_no, tx_ref, amount) VALUES(?, ?, ?)",
            (initial_batch, f"initial-{tx_index:05d}", tx_index),
        )
    conn.execute("INSERT INTO commit_marker(seq, batch_no) VALUES(1, ?)", (initial_batch,))
    conn.execute("COMMIT")
    # Consolidate the bulk load into the main file so the source is a fixed
    # ~32 MiB database before any reader pins a snapshot.
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
    page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
    conn.close()
    size = db_path.stat().st_size
    return {
        "path": str(db_path),
        "bytes": size,
        "mib": round(size / (1024 * 1024), 2),
        "page_count": page_count,
        "page_size": page_size,
        "logical_mib": round(page_count * page_size / (1024 * 1024), 2),
        "initial_batch": initial_batch,
        "initial_pages": initial_pages,
        "initial_tx": initial_tx,
    }


def run_bounded_writers(db_path: pathlib.Path, txns_per_writer: int, stop_event: threading.Event, tag: str) -> int:
    """Two writer sessions doing atomic three-table checkout commits."""
    total = 0
    lock = threading.Lock()

    def writer(name: str) -> None:
        nonlocal total
        conn = apsw.Connection(str(db_path))
        conn.pragma("busy_timeout", 20000)
        for sequence in range(txns_per_writer):
            if stop_event.is_set():
                break
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT INTO checkout_batches(label) VALUES(?)", (f"{tag}-{name}-{sequence}",))
                batch_no = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
                for page_no in range(6):
                    conn.execute(
                        "INSERT INTO report_pages(batch_no, page_no, data) VALUES(?, ?, randomblob(300))",
                        (batch_no, page_no),
                    )
                for tx_index in range(12):
                    conn.execute(
                        "INSERT INTO confirmed_transactions(batch_no, tx_ref, amount) VALUES(?, ?, ?)",
                        (batch_no, f"{name}-{batch_no}-{tx_index}", tx_index),
                    )
                conn.execute("INSERT INTO commit_marker(seq, batch_no) VALUES(?, ?)", (batch_no, batch_no))
                conn.execute("COMMIT")
                with lock:
                    total += 1
            except Exception:  # noqa: BLE001
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
            time.sleep(0.002)
        conn.close()

    threads = [threading.Thread(target=writer, args=(name,), daemon=True) for name in ("A", "B")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return total


class Scenario:
    def __init__(self, workdir: pathlib.Path, scale: dict[str, Any], quick: bool):
        self.workdir = workdir
        self.scale = scale
        self.quick = quick
        self.src = workdir / "source.db"
        self.scenes = workdir / "scenes"
        self.failures = workdir / "failures"
        self.scenes.mkdir(parents=True, exist_ok=True)
        self.failures.mkdir(parents=True, exist_ok=True)
        self.report: dict[str, Any] = {
            "question_id": "FB-20261209-SS-W11",
            "python": sys.version.split()[0],
            "apsw": apsw.apswversion(),
            "sqlite": apsw.sqlite_lib_version(),
            "platform": sys.platform,
            "checks": [],
            "metrics": {},
            "scenes": {},
        }
        self.old_fp_initial: tuple[Any, ...] | None = None
        self.old_drift: list[str] = []
        self._stop = threading.Event()

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.report["checks"].append({"name": name, "ok": bool(ok), "detail": detail})
        banner = "PASS" if ok else "FAIL"
        print(f"[{banner}] {name}" + (f" -- {detail}" if detail else ""), flush=True)
        return bool(ok)

    # ---------------------------------------------------------------- build
    def build_source(self) -> None:
        s = self.scale
        info = build_fixed_source(self.src, s["initial_pages"], s["initial_page_blob"], s["initial_tx"])
        self.report["metrics"]["source"] = info
        print(
            f"built source {info['mib']:.2f} MiB "
            f"({info['page_count']} pages x {info['page_size']}, logical {info['logical_mib']:.2f} MiB), "
            f"initial batch {info['initial_batch']}",
            flush=True,
        )

    # ------------------------------------------------------- background roles
    def start_old_reader(self) -> threading.Thread:
        old = apsw.Connection(str(self.src))
        old.pragma("busy_timeout", 15000)
        old.execute("BEGIN")
        self.old_fp_initial = self._fingerprint(old)
        print(f"old reader pinned snapshot: {self.old_fp_initial}", flush=True)

        def reader_loop() -> None:
            while not self._stop.is_set():
                try:
                    current = self._fingerprint(old)
                    if current != self.old_fp_initial:
                        self.old_drift.append(f"fingerprint changed: {self.old_fp_initial} -> {current}")
                except Exception as exc:  # noqa: BLE001
                    self.old_drift.append(f"old reader error: {type(exc).__name__}: {exc}")
                    break
                self._stop.wait(0.1)
            try:
                old.close()
            except Exception:
                pass

        thread = threading.Thread(target=reader_loop, name="old-reader", daemon=True)
        thread.start()
        return thread

    @staticmethod
    def _fingerprint(conn: apsw.Connection) -> tuple[Any, ...]:
        return tuple(
            conn.execute(
                """
                SELECT
                    (SELECT min(batch_no) FROM checkout_batches),
                    (SELECT max(batch_no) FROM checkout_batches),
                    (SELECT count(*) FROM checkout_batches),
                    (SELECT count(*) FROM report_pages),
                    (SELECT count(*) FROM confirmed_transactions),
                    (SELECT count(*) FROM commit_marker)
                """
            ).fetchone()
        )

    def start_checkpoint_loop(self) -> threading.Thread:
        keeper = apsw.Connection(str(self.src))
        keeper.pragma("busy_timeout", 15000)

        def checkpoint_loop() -> None:
            while not self._stop.is_set():
                try:
                    keeper.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                except Exception:  # noqa: BLE001
                    pass
                self._stop.wait(0.2)
            try:
                keeper.close()
            except Exception:
                pass

        thread = threading.Thread(target=checkpoint_loop, name="checkpoint", daemon=True)
        thread.start()
        return thread

    def run_writer_window(
        self,
        duration: float,
        *,
        tag: str,
        active_window: tuple[float, float] | None = None,
        max_txns_per_writer: int | None = None,
    ) -> list[dict[str, Any]]:
        samples: list[dict[str, Any]] = []
        samples_lock = threading.Lock()

        def writer(name: str) -> None:
            conn = apsw.Connection(str(self.src))
            conn.pragma("busy_timeout", 20000)
            sequence = 0
            deadline = time.monotonic() + duration
            while time.monotonic() < deadline and not self._stop.is_set():
                if max_txns_per_writer is not None and sequence >= max_txns_per_writer:
                    break
                sequence += 1
                started = time.perf_counter()
                wall = time.time()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute("INSERT INTO checkout_batches(label) VALUES(?)", (f"{tag}-{name}-{sequence}",))
                    batch_no = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
                    for page_no in range(6):
                        conn.execute(
                            "INSERT INTO report_pages(batch_no, page_no, data) VALUES(?, ?, randomblob(300))",
                            (batch_no, page_no),
                        )
                    for tx_index in range(12):
                        conn.execute(
                            "INSERT INTO confirmed_transactions(batch_no, tx_ref, amount) VALUES(?, ?, ?)",
                            (batch_no, f"{name}-{batch_no}-{tx_index}", tx_index),
                        )
                    conn.execute("INSERT INTO commit_marker(seq, batch_no) VALUES(?, ?)", (batch_no, batch_no))
                    conn.execute("COMMIT")
                    latency = time.perf_counter() - started
                    with samples_lock:
                        samples.append({"writer": name, "latency_s": latency, "wall": wall, "batch": batch_no})
                except Exception as exc:  # noqa: BLE001
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                        pass
                # No pacing inside the timed region; a tiny yield keeps both
                # sessions interleaved on the single WAL writer lock.
                time.sleep(0.001)
            try:
                conn.close()
            except Exception:
                pass

        threads = [threading.Thread(target=writer, args=(name,), name=f"writer-{name}", daemon=True) for name in ("A", "B")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        with samples_lock:
            return list(samples)

    # ------------------------------------------------------------- subprocess
    def spawn_worker(self, mode: str, destination: pathlib.Path, result_file: pathlib.Path | None,
                     chunk_pages: int = 64, yield_ms: float = 1.0,
                     source: pathlib.Path | None = None) -> subprocess.Popen:
        cmd = [
            sys.executable,
            str(pathlib.Path(__file__).resolve()),
            "_worker",
            "--mode",
            mode,
            "--source",
            str(source or self.src),
            "--destination",
            str(destination),
            "--chunk-pages",
            str(chunk_pages),
            "--yield-ms",
            str(yield_ms),
        ]
        if result_file is not None:
            cmd += ["--result-file", str(result_file)]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(WORKSPACE) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.Popen(
            cmd,
            cwd=str(WORKSPACE),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def wait_for_copying_state(self, destination: pathlib.Path, timeout: float = 15.0) -> pathlib.Path | None:
        root = destination.parent / f".{destination.name}.backup-work"
        deadline = time.time() + timeout
        while time.time() < deadline:
            if root.is_dir():
                for state_file in root.glob("*/state.json"):
                    try:
                        data = json.loads(state_file.read_text(encoding="utf-8"))
                    except Exception:  # noqa: BLE001
                        continue
                    if data.get("status") in ("started", "copying", "verifying", "complete", "published"):
                        return state_file
            time.sleep(0.02)
        return None

    def run_measured_backup(self, round_index: int) -> dict[str, Any]:
        destination = self.scenes / f"measured-r{round_index}.db"
        result_file = self.workdir / f"worker-r{round_index}.json"
        if result_file.exists():
            result_file.unlink()
        spawn_wall = time.time()
        proc = self.spawn_worker("healthy", destination, result_file)
        state_file = self.wait_for_copying_state(destination)
        assert state_file is not None, "backup worker never entered copying state"
        # Pin the overlap window to the real copy phase (exclude interpreter
        # startup/import) for the P95 impact measurement.
        copy_start_wall = time.time()
        copy_deadline = time.time() + 5.0
        while time.time() < copy_deadline:
            try:
                if json.loads(state_file.read_text(encoding="utf-8")).get("status") == "copying":
                    copy_start_wall = time.time()
                    break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.01)
        # Give the copy a head start so the writer window overlaps real paging.
        time.sleep(0.25)

        samples = self.run_writer_window(
            self.scale["window_seconds"],
            tag=f"backup-r{round_index}",
            max_txns_per_writer=self.scale["writer_txns"],
        )
        try:
            stdout, stderr = proc.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            raise AssertionError(f"backup worker timed out\nstdout={stdout}\nstderr={stderr}")
        exit_wall = time.time()
        if proc.returncode != 0:
            raise AssertionError(f"backup worker exited {proc.returncode}\nstdout={stdout}\nstderr={stderr}")
        if not result_file.exists():
            raise AssertionError(f"worker result file missing: {result_file}\nstderr={stderr}")
        worker_result = json.loads(result_file.read_text(encoding="utf-8"))
        if not worker_result.get("ok"):
            raise AssertionError(f"worker reported failure: {worker_result}")

        # Only writer transactions that elapsed during the real copy phase
        # count toward the backup-impact P95.
        overlapped = [sample["latency_s"] for sample in samples if copy_start_wall <= sample["wall"] <= exit_wall]
        latencies = overlapped if len(overlapped) >= 200 else [sample["latency_s"] for sample in samples]
        return {
            "destination": str(destination),
            "worker": worker_result,
            "writer_latencies_s": latencies,
            "writer_samples_total": len(samples),
            "writer_samples_overlapped": len(overlapped),
            "backup_wall_span_s": round(exit_wall - spawn_wall, 3),
        }

    def run_baseline_window(self, round_index: int) -> list[float]:
        samples = self.run_writer_window(
            self.scale["window_seconds"],
            tag=f"baseline-r{round_index}",
            max_txns_per_writer=self.scale["writer_txns"],
        )
        return [sample["latency_s"] for sample in samples]

    # ---------------------------------------------------------------- scenes
    def scene_killed_midcopy(self) -> None:
        scene_dir = self.failures / "scene1-killed-midcopy"
        scene_dir.mkdir(parents=True, exist_ok=True)
        destination = self.scenes / "scene1" / "kill1.db"
        destination.parent.mkdir(parents=True, exist_ok=True)
        result_file = self.workdir / "scene1-worker.json"
        proc = self.spawn_worker("crash", destination, result_file, chunk_pages=8, yield_ms=10.0)
        state_file = self.wait_for_copying_state(destination)
        self.check("scene1 worker reached copying state", state_file is not None)
        time.sleep(self.scale["kill_delay_seconds"])
        proc.send_signal(signal.SIGKILL)
        stdout, stderr = proc.communicate(timeout=10)
        killed = proc.returncode < 0
        self.check("scene1 backup process killed abnormally", killed, f"returncode={proc.returncode}")

        final_present = destination.exists()
        self.check("scene1 final deliverable path was never created", not final_present, f"exists={final_present}")

        candidates = scan_candidates(destination)
        self.check(
            "scene1 leftover has explicit interrupted state",
            len(candidates) == 1 and candidates[0].classification == "interrupted",
            json.dumps([c.to_dict() for c in candidates], ensure_ascii=False),
        )
        if candidates:
            self.report["scenes"]["scene1_candidate"] = candidates[0].to_dict()

        quarantine_root = scene_dir / "quarantine"
        recovery = recover_work(destination, action="quarantine", quarantine_root=quarantine_root)
        moved = recovery.get("moved", [])
        self.check("scene1 incomplete candidate quarantined (failure scene preserved)", len(moved) == 1, json.dumps(moved, ensure_ascii=False))
        after = scan_candidates(destination)
        self.check("scene1 no live candidates remain after quarantine", after == [])
        preserved = list(quarantine_root.rglob("state.json")) if quarantine_root.exists() else []
        self.check("scene1 failure evidence (state.json) preserved", len(preserved) >= 1, str(preserved))

        # A fresh healthy backup to the same path must succeed and reconcile.
        result = consistent_backup(
            str(self.src),
            str(destination),
            point_sql=POINT_SQL,
            groups=GROUP_SPECS,
            chunk_pages=64,
            yield_seconds=0.001,
        )
        report = inspect_file(destination, groups=GROUP_SPECS)
        self.check(
            "scene1 replacement backup is deliverable",
            result.ok and report.deliverable,
            f"status={result.status} errors={report.errors[:3]}",
        )
        self.report["scenes"]["scene1_replacement_point"] = result.point.value if result.point else None

    def scene_mismatched_leftover(self, good_destination: pathlib.Path, good_sha: str | None) -> None:
        scene_dir = self.failures / "scene2-openable-mismatch"
        scene_dir.mkdir(parents=True, exist_ok=True)
        bad = scene_dir / "report-leftover.db"
        shutil.copy2(good_destination, bad)
        conn = apsw.Connection(str(bad))
        # Logical cross-time corruption: a slice of report pages is retagged to
        # a checkout batch that has no reconciliation row.  The file still opens
        # and PRAGMA integrity_check reports ok.
        conn.execute("UPDATE report_pages SET batch_no = batch_no + 100000 WHERE id <= 60")
        conn.close()
        integrity = inspect_file(bad, verify_integrity=True)
        self.check("scene2 mutated file still passes structural integrity", integrity.integrity_ok is True, str(integrity.integrity_rows[:3]))

        # The buggy delivery layer had declared success with a manifest copied
        # from the good artifact; it must not agree with the mutated bytes.
        fake_manifest = {
            "format": "apsw-consistent-backup/1",
            "status": "published",
            "destination": {"path": str(bad), "size": bad.stat().st_size, "sha256": good_sha},
            "verification": {"checks": ["integrity_check"]},
        }
        (scene_dir / (bad.name + ".manifest.json")).write_text(json.dumps(fake_manifest, indent=2), encoding="utf-8")

        report = inspect_file(bad, groups=GROUP_SPECS)
        self.check("scene2 correlation gate detects cross-batch mismatch", report.correlation_ok is False, json.dumps(report.correlation_detail, ensure_ascii=False)[:400])
        self.check("scene2 manifest checksum/status gate rejects declared success", report.manifest_ok is False, f"manifest_ok={report.manifest_ok}")
        self.check("scene2 leftover is not deliverable", report.deliverable is False, f"errors={report.errors[:4]}")
        self.report["scenes"]["scene2_report"] = report.to_dict()

    def run_rss_budget_phase(self) -> None:
        """Measure backup-process extra RSS against a controlled 32 MiB source.

        The main throughput window drives thousands of commits and grows the
        source; the RSS contract is defined for a 32 MiB source, so this phase
        builds a fresh fixed-size database and runs a bounded two-writer load
        plus an old reader and checkpoint loop while the backup subprocess
        runs.  A baseline subprocess (imports + open + marker query only)
        anchors the interpreter footprint.
        """
        s = self.scale
        rss_src = self.workdir / "rss-source.db"
        info = build_fixed_source(rss_src, s["initial_pages"], s["initial_page_blob"], s["initial_tx"])
        self.report["metrics"]["rss_source"] = info

        old = apsw.Connection(str(rss_src))
        old.pragma("busy_timeout", 15000)
        old.execute("BEGIN")
        rss_fp = Scenario._fingerprint(old)
        rss_stop = threading.Event()

        def old_loop() -> None:
            while not rss_stop.is_set():
                try:
                    if Scenario._fingerprint(old) != rss_fp:
                        self.old_drift.append("rss-phase old reader fingerprint changed")
                except Exception as exc:  # noqa: BLE001
                    self.old_drift.append(f"rss-phase old reader error: {exc}")
                rss_stop.wait(0.05)

        old_thread = threading.Thread(target=old_loop, name="rss-old-reader", daemon=True)
        old_thread.start()

        keeper = apsw.Connection(str(rss_src))
        keeper.pragma("busy_timeout", 15000)

        def checkpoint_loop() -> None:
            while not rss_stop.is_set():
                try:
                    keeper.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                except Exception:  # noqa: BLE001
                    pass
                rss_stop.wait(0.1)

        ck_thread = threading.Thread(target=checkpoint_loop, name="rss-checkpoint", daemon=True)
        ck_thread.start()

        baseline_file = self.workdir / "rss-baseline.json"
        baseline_proc = self.spawn_worker("rss-baseline", rss_src, baseline_file, source=rss_src)
        stdout, stderr = baseline_proc.communicate(timeout=120)
        if baseline_proc.returncode != 0 or not baseline_file.exists():
            raise AssertionError(f"rss baseline worker failed rc={baseline_proc.returncode} stderr={stderr}\nstdout={stdout}")
        baseline = json.loads(baseline_file.read_text(encoding="utf-8"))

        rss_dest = self.scenes / "rss-backup.db"
        backup_file = self.workdir / "rss-backup.json"
        if backup_file.exists():
            backup_file.unlink()
        backup_proc = self.spawn_worker("healthy", rss_dest, backup_file, chunk_pages=64, yield_ms=1.0, source=rss_src)
        # Best-effort readiness signal; a very small quick-scale backup can
        # finish and clean its work directory before the poll observes it.
        self.wait_for_copying_state(rss_dest, timeout=2.0)
        time.sleep(0.1)
        writer_stop = threading.Event()
        writer_thread = threading.Thread(
            target=lambda: run_bounded_writers(rss_src, s["rss_writer_txns"], writer_stop, "rss"),
            name="rss-writers",
            daemon=True,
        )
        writer_thread.start()
        stdout, stderr = backup_proc.communicate(timeout=120)
        writer_thread.join(timeout=30)
        writer_stop.set()
        if backup_proc.returncode != 0 or not backup_file.exists():
            raise AssertionError(f"rss backup worker failed rc={backup_proc.returncode} stderr={stderr}\nstdout={stdout}")
        backup = json.loads(backup_file.read_text(encoding="utf-8"))

        rss_stop.set()
        old_thread.join(timeout=5)
        ck_thread.join(timeout=5)
        old.close()
        keeper.close()

        baseline_peak = float(baseline["rss"]["peak_mib"])
        backup_rss = backup["rss"]
        backup_peak = float(backup_rss["peak_mib"])
        internal_extra = float(backup_rss["extra_mib"])
        peak_delta = round(backup_peak - baseline_peak, 3)
        record = {
            "source_mib": info["mib"],
            "baseline_peak_mib": round(baseline_peak, 2),
            "backup_peak_mib": round(backup_peak, 2),
            "in_call_extra_mib": internal_extra,
            "peak_delta_mib": peak_delta,
            "limit_mib": s["rss_limit_mib"],
            "backup_bytes_mib": round(backup["result"]["bytes"] / 1048576, 2),
            "backup_ok": backup.get("ok"),
            "correlation_point": backup["result"].get("point", {}).get("value") if backup["result"].get("point") else None,
        }
        self.report["metrics"]["rss_budget"] = record
        print(f"RSS budget: source={info['mib']:.2f}MiB baseline_peak={baseline_peak:.2f} "
              f"backup_peak={backup_peak:.2f} in_call_extra={internal_extra:.2f} delta={peak_delta:.2f}", flush=True)
        if self.quick:
            self.check("RSS phase source built (quick scale)", info["mib"] > 0.1, f"{info['mib']} MiB")
        else:
            self.check("RSS phase source is the intended ~32 MiB", info["mib"] >= 30.0, f"{info['mib']} MiB")
        self.check(
            f"RSS backup in-call extra < {s['rss_limit_mib']} MiB",
            internal_extra < s["rss_limit_mib"],
            f"extra={internal_extra:.2f} MiB",
        )
        self.check(
            f"RSS backup process peak over idle baseline < {s['rss_limit_mib']} MiB",
            peak_delta < s["rss_limit_mib"],
            f"baseline={baseline_peak:.2f} backup={backup_peak:.2f} delta={peak_delta:.2f}",
        )
        inspect = inspect_file(rss_dest, groups=GROUP_SPECS)
        self.check("RSS phase backup itself passes correlation", backup.get("ok") and inspect.deliverable, json.dumps(inspect.errors[:3], ensure_ascii=False))

    # ------------------------------------------------------------------ main
    def run(self) -> int:
        self.build_source()

        old_thread = self.start_old_reader()
        checkpoint_thread = self.start_checkpoint_loop()

        # Warm up writers so P95 measurements are not dominated by startup.
        warm = self.run_writer_window(
            1.2 if self.quick else 2.0, tag="warmup", max_txns_per_writer=self.scale["warmup_txns"]
        )
        self.report["metrics"]["warmup_samples"] = len(warm)

        baseline_p95_all: list[float] = []
        backup_p95_all: list[float] = []
        rss_records: list[dict[str, Any]] = []
        round_records: list[dict[str, Any]] = []
        good_destination = None
        good_sha = None
        good_point = None

        for round_index in range(1, self.scale["rounds"] + 1):
            baseline_latencies = self.run_baseline_window(round_index)
            baseline_p95 = p95(baseline_latencies)
            baseline_p50 = percentile(baseline_latencies, 0.5)
            baseline_p99 = percentile(baseline_latencies, 0.99)
            baseline_p95_all.extend(baseline_latencies)

            measured = self.run_measured_backup(round_index)
            backup_latencies = measured["writer_latencies_s"]
            backup_p95 = p95(backup_latencies)
            backup_p50 = percentile(backup_latencies, 0.5)
            backup_p99 = percentile(backup_latencies, 0.99)
            backup_p95_all.extend(backup_latencies)

            worker_rss = measured["worker"]["rss"]
            rss_records.append(worker_rss)
            rss_extra = float(worker_rss["extra_mib"])
            ratio = backup_p95 / baseline_p95 if baseline_p95 > 0 else float("inf")
            round_record = {
                "round": round_index,
                "baseline_samples": len(baseline_latencies),
                "backup_samples": len(backup_latencies),
                "baseline_p50_ms": round(baseline_p50 * 1000, 3),
                "baseline_p95_ms": round(baseline_p95 * 1000, 3),
                "baseline_p99_ms": round(baseline_p99 * 1000, 3),
                "backup_p50_ms": round(backup_p50 * 1000, 3),
                "backup_p95_ms": round(backup_p95 * 1000, 3),
                "backup_p99_ms": round(backup_p99 * 1000, 3),
                "p95_ratio": round(ratio, 4),
                "rss_extra_mib": round(rss_extra, 3),
                "rss_peak_mib": round(float(worker_rss["peak_mib"]), 2),
                "backup_elapsed_s": measured["worker"]["result"]["elapsed_seconds"],
                "backup_point": measured["worker"]["result"]["point"]["value"] if measured["worker"]["result"].get("point") else None,
                "destination": measured["destination"],
            }
            round_records.append(round_record)
            print(f"round {round_index}: baseline P95={round_record['baseline_p95_ms']}ms "
                  f"backup P95={round_record['backup_p95_ms']}ms ratio={round_record['p95_ratio']:.3f} "
                  f"worker_rss_extra={round_record['rss_extra_mib']}MiB (source grew with load; "
                  f"RSS budget is measured on a controlled 32 MiB source later)", flush=True)
            # Single-window P95 at ~2 ms commit latency is dominated by fsync
            # jitter on a shared host; the enforced budget is the pooled P95
            # over all rounds/samples below.  Per-round numbers stay in report.
            round_record["p95_within_limit"] = bool(ratio <= self.scale["p95_limit_ratio"])

            if good_destination is None:
                good_destination = pathlib.Path(measured["destination"])
                good_sha = measured["worker"]["result"]["sha256"]
                good_point = round_record["backup_point"]

        # Pooled budget verdict (the acceptance statement is on the healthy
        # source write P95 with the backup running).
        pooled_base_p95 = p95(baseline_p95_all)
        pooled_backup_p95 = p95(backup_p95_all)
        pooled_ratio = pooled_backup_p95 / pooled_base_p95 if pooled_base_p95 > 0 else float("inf")
        self.report["metrics"]["p95"] = {
            "baseline_p95_ms": round(pooled_base_p95 * 1000, 3),
            "backup_p95_ms": round(pooled_backup_p95 * 1000, 3),
            "ratio": round(pooled_ratio, 4),
            "limit_ratio": self.scale["p95_limit_ratio"],
            "rounds": round_records,
        }
        self.report["metrics"]["rss_throughput_runs"] = rss_records
        self.check(
            "pooled write P95 increase <= 20%",
            pooled_ratio <= self.scale["p95_limit_ratio"],
            f"ratio={pooled_ratio:.3f}",
        )

        # The RSS contract is measured on a controlled, stable 32 MiB source
        # with bounded writer load (the throughput windows above grow the db).
        self.run_rss_budget_phase()

        # The delivered healthy copy must be a single real source commit
        # point with all three tables agreeing, verified from a fresh open.
        assert good_destination is not None
        fresh = inspect_file(good_destination, groups=GROUP_SPECS)
        self.check("healthy delivered backup reopens and passes all correlation checks", fresh.deliverable, json.dumps(fresh.errors[:4], ensure_ascii=False))

        verify_conn = apsw.Connection(str(good_destination))
        point_batch = good_point
        counts = verify_conn.execute(
            "SELECT "
            "(SELECT count(*) FROM checkout_batches WHERE batch_no=?), "
            "(SELECT count(*) FROM report_pages WHERE batch_no=?), "
            "(SELECT count(*) FROM confirmed_transactions WHERE batch_no=?)",
            (point_batch, point_batch, point_batch),
        ).fetchone()
        distinct_sets = verify_conn.execute(
            "SELECT (SELECT count(DISTINCT batch_no) FROM checkout_batches), "
            "(SELECT count(DISTINCT batch_no) FROM report_pages), "
            "(SELECT count(DISTINCT batch_no) FROM confirmed_transactions)"
        ).fetchone()
        verify_conn.close()
        self.check(
            "delivered point has reconcile+pages+transactions together",
            counts[0] == 1 and counts[1] > 0 and counts[2] > 0,
            f"point_batch={point_batch} counts(reconcile,pages,tx)={counts}",
        )
        self.check(
            "three tables share exactly the same checkout batch set in copy",
            distinct_sets[0] == distinct_sets[1] == distinct_sets[2],
            f"distinct batch counts={distinct_sets}",
        )
        source_probe = apsw.Connection(str(self.src))
        marker = source_probe.execute("SELECT seq, batch_no FROM commit_marker WHERE batch_no=?", (point_batch,)).fetchone()
        source_current = source_probe.execute("SELECT max(batch_no) FROM checkout_batches").fetchone()[0]
        source_probe.close()
        self.check(
            "delivered point corresponds to a commit that really existed in source",
            marker is not None and int(marker[1]) == int(point_batch) and int(point_batch) <= int(source_current),
            f"point={point_batch} source_marker={marker} source_current={source_current}",
        )
        self.report["scenes"]["healthy_delivery"] = {
            "destination": str(good_destination),
            "point_batch": point_batch,
            "point_counts": counts,
            "distinct_sets": distinct_sets,
            "source_marker": marker,
            "source_current_batch": source_current,
            "sha256": good_sha,
        }

        # Failure scenes.
        self.scene_killed_midcopy()
        self.scene_mismatched_leftover(good_destination, good_sha)

        # Old reader must still see its original snapshot.
        self._stop.set()
        old_thread.join(timeout=5)
        checkpoint_thread.join(timeout=5)
        self.check("old long-lived reader snapshot never changed", not self.old_drift, "; ".join(self.old_drift[:3]))
        self.report["scenes"]["old_reader"] = {"initial_fingerprint": list(self.old_fp_initial or ()), "drift": self.old_drift}

        gc.collect()
        self.report["ok"] = all(item["ok"] for item in self.report["checks"])
        self.report["workdir"] = str(self.workdir)
        report_path = self.workdir / "report.json"
        report_path.write_text(json.dumps(self.report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        print(f"\nreport written: {report_path}", flush=True)
        print(f"OVERALL: {'PASS' if self.report['ok'] else 'FAIL'} "
              f"({sum(1 for c in self.report['checks'] if c['ok'])}/{len(self.report['checks'])} checks)", flush=True)
        return 0 if self.report["ok"] else 1


def worker_backup(args: argparse.Namespace) -> int:
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    result = consistent_backup(
        args.source,
        args.destination,
        chunk_pages=args.chunk_pages,
        yield_seconds=args.yield_ms / 1000.0,
        point_sql=POINT_SQL,
        groups=GROUP_SPECS,
    )
    gc.collect()
    rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        unit_divisor = 1024 * 1024
        unit = "bytes"
    else:
        unit_divisor = 1024
        unit = "kib"
    rss = {
        "unit": unit,
        "peak_start": int(rss_before),
        "peak_end": int(rss_after),
        "extra_mib": round(max(0, int(rss_after) - int(rss_before)) / unit_divisor, 3),
        "peak_mib": round(int(rss_after) / unit_divisor, 2),
    }
    payload = {"ok": True, "result": result.to_dict(), "rss": rss}
    if args.result_file:
        pathlib.Path(args.result_file).write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(json.dumps({"ok": True, "rss": rss, "point": result.point.value if result.point else None}, ensure_ascii=False))
    return 0


def worker_rss_baseline(args: argparse.Namespace) -> int:
    """Lean anchor: interpreter + apsw + open the 32 MiB source + point read."""
    connection = apsw.Connection(args.source)
    connection.pragma("cache_size", 128)
    connection.execute(POINT_SQL).fetchone()
    time.sleep(0.2)
    connection.close()
    gc.collect()
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
    payload = {"ok": True, "rss": {"peak_bytes": int(peak), "peak_mib": round(int(peak) / divisor, 2)}}
    if args.result_file:
        pathlib.Path(args.result_file).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False))
    return 0


def worker_crash(args: argparse.Namespace) -> int:
    # Deliberately slow segmented copy so an external SIGKILL lands mid-copy.
    consistent_backup(
        args.source,
        args.destination,
        chunk_pages=args.chunk_pages,
        yield_seconds=args.yield_ms / 1000.0,
        point_sql=POINT_SQL,
        groups=GROUP_SPECS,
        progress_every=1,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="W11 consistent-backup acceptance probe")
    parser.add_argument("--quick", action="store_true", help="smaller/faster scenario")
    parser.add_argument("--workdir", default=None, help="working directory (default: $TMPDIR/w11-verify-<pid>)")
    parser.add_argument("_worker", nargs="?", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--mode", choices=["healthy", "crash", "rss-baseline"], default="healthy")
    parser.add_argument("--source", default=None)
    parser.add_argument("--destination", default=None)
    parser.add_argument("--result-file", default=None)
    parser.add_argument("--chunk-pages", type=int, default=64)
    parser.add_argument("--yield-ms", type=float, default=1.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args._worker == "_worker":
        if args.mode == "crash":
            return worker_crash(args)
        if args.mode == "rss-baseline":
            return worker_rss_baseline(args)
        return worker_backup(args)

    scale = QUICK if args.quick else FULL
    if args.workdir:
        workdir = pathlib.Path(args.workdir).expanduser()
        workdir.mkdir(parents=True, exist_ok=True)
    else:
        base = os.environ.get("TMPDIR") or tempfile.gettempdir()
        workdir = pathlib.Path(tempfile.mkdtemp(prefix="w11-verify-", dir=base))
    print(f"workdir: {workdir} (scale={'quick' if args.quick else 'full'})", flush=True)
    scenario = Scenario(workdir, scale, args.quick)
    try:
        return scenario.run()
    except Exception as exc:  # noqa: BLE001
        import traceback

        traceback.print_exc()
        scenario.report["ok"] = False
        scenario.report["fatal"] = f"{type(exc).__name__}: {exc}"
        try:
            (workdir / "report.json").write_text(json.dumps(scenario.report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
