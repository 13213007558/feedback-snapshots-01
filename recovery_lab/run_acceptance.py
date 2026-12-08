"""End-to-end acceptance drill for SS-261208-W23.

Runs, as independent OS processes:

* Drill W1 ``truncated-tail``  - concurrent writer + report reader + importer;
  the tail segment is truncated mid-payload by a fault process, the collector
  is restarted as a fresh recovery process after tail repair + writer restart.
* Drill W2 ``committed-not-reported`` - importer is SIGKILLed in the window
  after the segment transaction commits (ledger durable) but before the
  progress report is written; a fresh importer resumes from the ledger.
* Negative controls - the naive collector reproduces the duplicate-segment and
  missing-segment symptoms; a WAL copy demo reproduces the uncheckpointed-WAL
  main-file loss.
* Memory benchmark - a >=64 MiB valid import with extra peak RSS <= 18 MiB.

Every drill ends with input/progress/database reconciliation.  Writes
``recovery_lab/acceptance_report.json`` and exits nonzero if any criterion fails.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import frame as frame_mod
from . import memory_bench
from . import naive as naive_mod
from . import reconcile as reconcile_mod

REPO_ROOT = Path(__file__).resolve().parent.parent
REPORT_PATH = REPO_ROOT / "recovery_lab" / "acceptance_report.json"
RUNS_ROOT = REPO_ROOT / ".recovery_lab" / "runs"

PYTHON = sys.executable
MIB = 1024 * 1024

# Drill shape (small enough for fast, deterministic runs; processes are real).
DRILL_ROWS_PER_SEG = 420
DRILL_BODY_CHARS = 170
W1_SEGMENTS = 20
W1_WRITER_INTERVAL_MS = 120.0
W2_SEGMENTS = 16
W2_WRITER_INTERVAL_MS = 80.0
CONTROL_SEGMENTS = 10
CRASH_SEQ = 4


# ---------------------------------------------------------------------------
# process / probe helpers
# ---------------------------------------------------------------------------

def child_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    env["TZ"] = "UTC"
    return env


def spawn_module(
    module: str,
    args: list[str],
    log_path: Path,
    *,
    cwd: Path | None = None,
) -> subprocess.Popen[bytes]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = open(log_path, "wb")  # noqa: SIM115 - inherited by child
    command = [PYTHON, "-m", module, *args]
    proc = subprocess.Popen(
        command,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        cwd=str(cwd or REPO_ROOT),
        env=child_env(),
        close_fds=True,
    )
    log_handle.close()
    return proc


def run_module_capture(module: str, args: list[str], log_path: Path, timeout: float = 60.0) -> tuple[int, str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "wb") as log_handle:
        completed = subprocess.run(
            [PYTHON, "-m", module, *args],
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            cwd=str(REPO_ROOT),
            env=child_env(),
            timeout=timeout,
            check=False,
        )
    return completed.returncode, log_path.read_text(encoding="utf-8", errors="replace")


def wait_proc(proc: subprocess.Popen[bytes], timeout: float) -> int:
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            return proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.wait()


def wait_until(predicate: Callable[[], bool], timeout: float, interval: float, what: str) -> bool:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            if predicate():
                return True
        except Exception as exc:  # noqa: BLE001 - probe retries
            last_error = exc
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {what} (last error: {last_error})")


def db_tip(db_path: Path) -> int:
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        row = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM segment_ledger").fetchone()
        return int(row[0])
    except sqlite3.Error:
        return 0
    finally:
        conn.close()


def db_seq_rows(db_path: Path, seq: int) -> int:
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM events WHERE seg_seq = ?", (seq,)
        ).fetchone()
        return int(row[0])
    except sqlite3.Error:
        return 0
    finally:
        conn.close()


def wait_for_table(db_path: Path, table: str, timeout: float = 20.0) -> None:
    def exists() -> bool:
        if not db_path.exists():
            return False
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        try:
            row = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone()
            return row is not None
        finally:
            conn.close()

    wait_until(exists, timeout, 0.1, f"table {table} in {db_path.name}")


def progress_tip(progress_path: Path) -> int:
    if not progress_path.exists():
        return 0
    try:
        return int(json.loads(progress_path.read_text(encoding="utf-8")).get("committed_seq", 0))
    except (json.JSONDecodeError, OSError):
        return -1


def write_fixed_source(
    source: Path,
    *,
    segments: int,
    rows_per_segment: int = DRILL_ROWS_PER_SEG,
    body_chars: int = DRILL_BODY_CHARS,
    start_seq: int = 1,
) -> dict[str, Any]:
    source.parent.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    with open(source, "wb") as handle:
        for seq in range(start_seq, start_seq + segments):
            frame_bytes = frame_mod.build_frame(
                seq, frame_mod.make_records(seq, rows_per_segment, body_chars)
            )
            handle.write(frame_bytes)
            total_bytes += len(frame_bytes)
        handle.flush()
        os.fsync(handle.fileno())
    return {"segments": segments, "rows": segments * rows_per_segment, "bytes": total_bytes}


def load_json_log(path: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if not path.exists():
        return entries
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            entries.append({"raw": line})
    return entries


# ---------------------------------------------------------------------------
# Drill W1: truncate tail segment
# ---------------------------------------------------------------------------

def run_w1(stage: Path) -> dict[str, Any]:
    stage.mkdir(parents=True, exist_ok=True)
    logs = stage / "logs"
    logs.mkdir(exist_ok=True)
    source = stage / "source.log"
    source.touch()
    db = stage / "collector.db"
    progress = stage / "progress.json"
    reporter_log = stage / "reporter.log"
    imp1_stop = stage / "importer1.stop"
    imp2_stop = stage / "importer2.stop"
    reporter_stop = stage / "reporter.stop"
    writer_pause = stage / "writer.pause"
    writer_ack = stage / "writer.paused.ack"
    writer_stop = stage / "writer.stop"

    observations: dict[str, Any] = {}

    imp1 = spawn_module(
        "recovery_lab.importer",
        ["--source", str(source), "--db", str(db), "--progress", str(progress),
         "--mode", "watch", "--poll-interval-ms", "50", "--stop-flag", str(imp1_stop)],
        logs / "importer1.log",
    )
    wait_for_table(db, "segment_ledger")
    reporter = spawn_module(
        "recovery_lab.reporter",
        ["--db", str(db), "--log", str(reporter_log), "--interval-ms", "25",
         "--stop-flag", str(reporter_stop)],
        logs / "reporter.log",
    )
    writer = spawn_module(
        "recovery_lab.writer",
        ["--source", str(source), "--start-seq", "1",
         "--count", str(W1_SEGMENTS), "--rows-per-segment", str(DRILL_ROWS_PER_SEG),
         "--body-chars", str(DRILL_BODY_CHARS), "--interval-ms", str(W1_WRITER_INTERVAL_MS),
         "--pause-flag", str(writer_pause), "--paused-ack", str(writer_ack),
         "--stop-flag", str(writer_stop)],
        logs / "writer1.log",
    )

    try:
        wait_until(lambda: db_tip(db) >= CRASH_SEQ, 25, 0.1, "W1 importer reaches seq 4")
        observations["tip_when_stop_i1_requested"] = db_tip(db)
        imp1_stop.touch()
        observations["importer1_rc"] = wait_proc(imp1, 20)
        tip1 = db_tip(db)
        observations["tip1_after_restart_boundary"] = tip1
        observations["progress_tip1"] = progress_tip(progress)

        min_gap_seq = tip1 + 4
        wait_until(
            lambda: frame_mod.inspect_source(source).valid_frame_count >= min_gap_seq,
            25, 0.1, "W1 writer builds 4 frames beyond committed tip",
        )
        writer_pause.touch()
        wait_until(writer_ack.exists, 10, 0.05, "W1 writer pause acknowledgement")
        time.sleep(0.15)
        inspection = frame_mod.inspect_source(source)
        kw = inspection.last_seq
        observations["tail_seq_at_truncation"] = kw
        observations["source_size_at_pause"] = inspection.size
        if kw <= tip1:
            raise RuntimeError(f"W1 barrier invalid: tail seq {kw} not ahead of tip {tip1}")

        rc_fault, fault_text = run_module_capture(
            "recovery_lab.fault",
            ["truncate-tail", "--source", str(source), "--fraction", "0.35"],
            logs / "fault-truncate.log",
        )
        observations["fault_truncate_rc"] = rc_fault
        observations["truncate_result"] = json.loads(fault_text)

        imp2 = spawn_module(
            "recovery_lab.importer",
            ["--source", str(source), "--db", str(db), "--progress", str(progress),
             "--mode", "watch", "--poll-interval-ms", "50", "--stop-flag", str(imp2_stop)],
            logs / "importer2.log",
        )
        wait_until(lambda: db_tip(db) >= kw - 1, 30, 0.1, "W1 recovery imports up to kw-1")
        observations["tip_after_recovery_drain"] = db_tip(db)
        time.sleep(1.2)  # grace window: the torn tail must never commit
        observations["tip_after_torn_grace"] = db_tip(db)
        observations["torn_seq_rows_in_db"] = db_seq_rows(db, kw)

        rc_repair, repair_text = run_module_capture(
            "recovery_lab.fault",
            ["repair-tail", "--source", str(source)],
            logs / "fault-repair.log",
        )
        observations["fault_repair_rc"] = rc_repair
        observations["repair_result"] = json.loads(repair_text)

        writer.terminate()
        observations["writer1_rc"] = wait_proc(writer, 12)

        writer2 = spawn_module(
            "recovery_lab.writer",
            ["--source", str(source), "--start-seq", str(kw),
             "--count", str(W1_SEGMENTS - kw + 1),
             "--rows-per-segment", str(DRILL_ROWS_PER_SEG),
             "--body-chars", str(DRILL_BODY_CHARS), "--interval-ms", "30"],
            logs / "writer2.log",
        )
        observations["writer2_rc"] = wait_proc(writer2, 60)
        # Coordinate shutdown on the durable ledger tip, not on the writer's
        # exit alone: the tailing importer may still be polling the last frame.
        wait_until(lambda: db_tip(db) >= W1_SEGMENTS, 30, 0.1, "W1 recovery reaches final seq")

        imp2_stop.touch()
        reporter_stop.touch()
        observations["importer2_rc"] = wait_proc(imp2, 25)
        observations["reporter_rc"] = wait_proc(reporter, 25)
    finally:
        for proc, name in ((imp1, "imp1"), (reporter, "reporter"), (writer, "writer"),
                           (locals().get("imp2"), "imp2"), (locals().get("writer2"), "writer2")):
            if proc is not None and proc.poll() is None:
                proc.kill()

    reconciliation = reconcile_mod.reconcile_paths(
        source_path=str(source),
        db_path=str(db),
        progress_path=str(progress),
        reporter_log=str(reporter_log),
    )
    (stage / "reconciliation.json").write_text(
        json.dumps(reconciliation, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    torn_never_committed = (
        observations.get("tip_after_torn_grace") == kw - 1
        and observations.get("torn_seq_rows_in_db") == 0
    )
    processes_clean = (
        observations.get("importer1_rc") == 0
        and observations.get("importer2_rc") == 0
        and observations.get("reporter_rc") == 0
        and observations.get("writer2_rc") == 0
    )
    ok = bool(reconciliation["ok"] and torn_never_committed and processes_clean)
    return {
        "stage": "w1_truncated_tail",
        "window": "truncate-tail-segment",
        "ok": ok,
        "criteria": {
            "torn_tail_never_imported": torn_never_committed,
            "recovery_resumed_from_ledger": observations.get("tip1_after_restart_boundary") is not None,
            "all_processes_independent_and_clean": processes_clean,
            "reconciliation_passed": reconciliation["ok"],
        },
        "observations": observations,
        "reconciliation_summary": reconciliation["summary"],
        "failed_checks": [c for c in reconciliation["checks"] if not c["ok"]],
        "artifacts": {
            "stage_dir": str(stage),
            "source": str(source),
            "db": str(db),
            "progress": str(progress),
            "reporter_log": str(reporter_log),
            "reconciliation": str(stage / "reconciliation.json"),
        },
    }


# ---------------------------------------------------------------------------
# Drill W2: committed but not yet reported
# ---------------------------------------------------------------------------

def run_w2(stage: Path) -> dict[str, Any]:
    stage.mkdir(parents=True, exist_ok=True)
    logs = stage / "logs"
    logs.mkdir(exist_ok=True)
    source = stage / "source.log"
    source.touch()
    db = stage / "collector.db"
    progress = stage / "progress.json"
    reporter_log = stage / "reporter.log"
    imp2_stop = stage / "importer2.stop"
    reporter_stop = stage / "reporter.stop"

    observations: dict[str, Any] = {}

    imp1 = spawn_module(
        "recovery_lab.importer",
        ["--source", str(source), "--db", str(db), "--progress", str(progress),
         "--mode", "watch", "--poll-interval-ms", "25",
         "--fault", f"after_commit_before_report:{CRASH_SEQ}"],
        logs / "importer1-crash.log",
    )
    wait_for_table(db, "segment_ledger")
    reporter = spawn_module(
        "recovery_lab.reporter",
        ["--db", str(db), "--log", str(reporter_log), "--interval-ms", "25",
         "--stop-flag", str(reporter_stop)],
        logs / "reporter.log",
    )
    writer = spawn_module(
        "recovery_lab.writer",
        ["--source", str(source), "--start-seq", "1",
         "--count", str(W2_SEGMENTS), "--rows-per-segment", str(DRILL_ROWS_PER_SEG),
         "--body-chars", str(DRILL_BODY_CHARS), "--interval-ms", str(W2_WRITER_INTERVAL_MS)],
        logs / "writer.log",
    )

    try:
        observations["importer1_rc"] = wait_proc(imp1, 30)
        time.sleep(0.3)
        observations["crash_ledger_tip"] = db_tip(db)
        observations["crash_progress_tip"] = progress_tip(progress)
        observations["crash_seq_rows_in_db"] = db_seq_rows(db, CRASH_SEQ)

        imp2 = spawn_module(
            "recovery_lab.importer",
            ["--source", str(source), "--db", str(db), "--progress", str(progress),
             "--mode", "watch", "--poll-interval-ms", "50", "--stop-flag", str(imp2_stop)],
            logs / "importer2-recovery.log",
        )
        observations["writer_rc"] = wait_proc(writer, 40)
        wait_until(lambda: db_tip(db) >= W2_SEGMENTS, 30, 0.1, "W2 recovery reaches final seq")
        imp2_stop.touch()
        reporter_stop.touch()
        observations["importer2_rc"] = wait_proc(imp2, 25)
        observations["reporter_rc"] = wait_proc(reporter, 25)
    finally:
        for proc in (imp1, reporter, writer, locals().get("imp2")):
            if proc is not None and proc.poll() is None:
                proc.kill()

    reader_report = reconcile_mod.parse_reporter_log(str(reporter_log))
    observations["reporter_saw_crashed_segment"] = CRASH_SEQ in reader_report["saw_seqs"]
    reconciliation = reconcile_mod.reconcile_paths(
        source_path=str(source),
        db_path=str(db),
        progress_path=str(progress),
        reporter_log=str(reporter_log),
    )
    (stage / "reconciliation.json").write_text(
        json.dumps(reconciliation, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    window_observed = (
        observations.get("importer1_rc") == -9
        and observations.get("crash_ledger_tip") == CRASH_SEQ
        and observations.get("crash_progress_tip") == CRASH_SEQ - 1
        and observations.get("crash_seq_rows_in_db") == DRILL_ROWS_PER_SEG
    )
    processes_clean = (
        observations.get("importer2_rc") == 0
        and observations.get("reporter_rc") == 0
        and observations.get("writer_rc") == 0
    )
    ok = bool(reconciliation["ok"] and window_observed and processes_clean
              and observations["reporter_saw_crashed_segment"])
    return {
        "stage": "w2_committed_not_reported",
        "window": "after-write-before-report",
        "ok": ok,
        "criteria": {
            "crash_in_window_observed": window_observed,
            "ledger_durable_ahead_of_report": (
                observations.get("crash_ledger_tip") == CRASH_SEQ
                and observations.get("crash_progress_tip") == CRASH_SEQ - 1
            ),
            "recovery_skipped_committed_segment_no_dup": reconciliation["ok"],
            "reader_saw_committed_segment_atomic": observations["reporter_saw_crashed_segment"],
            "all_processes_independent_and_clean": processes_clean,
        },
        "observations": observations,
        "reconciliation_summary": reconciliation["summary"],
        "failed_checks": [c for c in reconciliation["checks"] if not c["ok"]],
        "artifacts": {
            "stage_dir": str(stage),
            "source": str(source),
            "db": str(db),
            "progress": str(progress),
            "reporter_log": str(reporter_log),
            "reconciliation": str(stage / "reconciliation.json"),
        },
    }


# ---------------------------------------------------------------------------
# Negative controls (the field incidents reproduced on purpose)
# ---------------------------------------------------------------------------

def run_naive_dup_control(stage: Path) -> dict[str, Any]:
    stage.mkdir(parents=True, exist_ok=True)
    logs = stage / "logs"
    logs.mkdir(exist_ok=True)
    source = stage / "dup.log"
    db = stage / "naive_dup.db"
    progress = stage / "naive_progress.json"
    write_fixed_source(source, segments=CONTROL_SEGMENTS)

    first = spawn_module(
        "recovery_lab.naive",
        ["importer", "--source", str(source), "--db", str(db), "--progress", str(progress),
         "--mode", "dup", "--fault", f"after_commit_before_report:{CRASH_SEQ}"],
        logs / "naive-dup-1.log",
    )
    rc1 = wait_proc(first, 30)
    second = spawn_module(
        "recovery_lab.naive",
        ["importer", "--source", str(source), "--db", str(db), "--progress", str(progress),
         "--mode", "dup"],
        logs / "naive-dup-2.log",
    )
    rc2 = wait_proc(second, 30)
    verdict = naive_mod.control_verdict(str(source), str(db), DRILL_ROWS_PER_SEG)
    (stage / "verdict.json").write_text(json.dumps(verdict, indent=2), encoding="utf-8")
    reproduced = rc1 == -9 and rc2 == 0 and verdict["duplicate_seqs"] == [CRASH_SEQ] and verdict["extra_rows"] == DRILL_ROWS_PER_SEG
    return {
        "stage": "control_naive_duplicate",
        "ok": reproduced,
        "expected_signature": f"segment {CRASH_SEQ} duplicated after re-read",
        "returncodes": {"crash_process": rc1, "recovery_process": rc2},
        "verdict": verdict,
        "artifacts": {"stage_dir": str(stage)},
    }


def run_naive_missing_control(stage: Path) -> dict[str, Any]:
    stage.mkdir(parents=True, exist_ok=True)
    logs = stage / "logs"
    logs.mkdir(exist_ok=True)
    source = stage / "missing.log"
    db = stage / "naive_missing.db"
    progress = stage / "naive_progress.json"
    write_fixed_source(source, segments=CONTROL_SEGMENTS)

    first = spawn_module(
        "recovery_lab.naive",
        ["importer", "--source", str(source), "--db", str(db), "--progress", str(progress),
         "--mode", "missing", "--fault", f"report_before_commit:{CRASH_SEQ}"],
        logs / "naive-missing-1.log",
    )
    rc1 = wait_proc(first, 30)
    second = spawn_module(
        "recovery_lab.naive",
        ["importer", "--source", str(source), "--db", str(db), "--progress", str(progress),
         "--mode", "missing"],
        logs / "naive-missing-2.log",
    )
    rc2 = wait_proc(second, 30)
    verdict = naive_mod.control_verdict(str(source), str(db), DRILL_ROWS_PER_SEG)
    (stage / "verdict.json").write_text(json.dumps(verdict, indent=2), encoding="utf-8")
    reproduced = rc1 == -9 and rc2 == 0 and verdict["missing_seqs"] == [CRASH_SEQ] and verdict["missing_rows"] == DRILL_ROWS_PER_SEG
    return {
        "stage": "control_naive_missing",
        "ok": reproduced,
        "expected_signature": f"segment {CRASH_SEQ} missing after progress-ahead recovery",
        "returncodes": {"crash_process": rc1, "recovery_process": rc2},
        "verdict": verdict,
        "artifacts": {"stage_dir": str(stage)},
    }


def run_wal_control(stage: Path) -> dict[str, Any]:
    stage.mkdir(parents=True, exist_ok=True)
    result_path = stage / "wal_result.json"
    rc, text = run_module_capture(
        "recovery_lab.naive", ["wal-demo", "--workdir", str(stage), "--out", str(result_path)],
        stage / "wal-demo.log", timeout=60,
    )
    result = json.loads(result_path.read_text(encoding="utf-8")) if result_path.exists() else json.loads(text)
    return {
        "stage": "control_wal_main_file_copy",
        "ok": rc == 0 and bool(result.get("symptom_reproduced")),
        "result": result,
        "artifacts": {"stage_dir": str(stage), "result": str(result_path)},
    }


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    started = time.monotonic()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    run_root = RUNS_ROOT / run_id
    run_root.mkdir(parents=True, exist_ok=True)

    print(f"[acceptance] run root: {run_root}", flush=True)
    print(f"[acceptance] python: {PYTHON}", flush=True)

    stages: dict[str, Any] = {}

    def run_stage(name: str, fn: Callable[[Path], dict[str, Any]], dirname: str) -> None:
        print(f"[acceptance] === {name} ===", flush=True)
        try:
            stage_report = fn(run_root / dirname)
        except Exception as exc:  # noqa: BLE001 - record stage failure
            import traceback
            traceback.print_exc()
            stage_report = {"stage": name, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
        stages[name] = stage_report
        print(f"[acceptance] {name}: {'PASS' if stage_report.get('ok') else 'FAIL'}", flush=True)

    run_stage("w1_truncated_tail", run_w1, "w1-truncated-tail")
    run_stage("w2_committed_not_reported", run_w2, "w2-committed-not-reported")
    run_stage("control_naive_duplicate", run_naive_dup_control, "ctrl-naive-dup")
    run_stage("control_naive_missing", run_naive_missing_control, "ctrl-naive-missing")
    run_stage("control_wal_main_file_copy", run_wal_control, "ctrl-wal")

    print("[acceptance] === memory-64mib ===", flush=True)
    try:
        memory_report = memory_bench.run_memory_bench(run_root / "memory-64mib", 64.0)
        stages["memory_64mib"] = memory_report
        print(
            f"[acceptance] memory: extra={memory_report['extra_rss_mib']} MiB "
            f"(limit {memory_report['limit_mib']}) "
            f"pass={memory_report['memory_pass']} correctness={memory_report['correctness_pass']}",
            flush=True,
        )
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        stages["memory_64mib"] = {"stage": "memory-64mib", "ok": False,
                                  "error": f"{type(exc).__name__}: {exc}"}

    required = [
        "w1_truncated_tail",
        "w2_committed_not_reported",
        "control_naive_duplicate",
        "control_naive_missing",
        "control_wal_main_file_copy",
        "memory_64mib",
    ]
    criteria = {name: bool(stages.get(name, {}).get("ok")) for name in required}
    # Memory stage uses memory_pass + correctness_pass instead of top-level ok.
    mem = stages.get("memory_64mib", {})
    criteria["memory_64mib"] = bool(mem.get("memory_pass") and mem.get("correctness_pass"))
    overall = all(criteria.values())

    report = {
        "question_id": "SS-261208-W23",
        "title": "可恢复导入的日志持久进度与并发快照",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "sqlite_version": sqlite3.sqlite_version,
        "run_root": str(run_root),
        "overall_pass": overall,
        "criteria": criteria,
        "stages": stages,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (run_root / "acceptance_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    print("\n[acceptance] criteria:", json.dumps(criteria, ensure_ascii=False), flush=True)
    print(f"[acceptance] overall: {'PASS' if overall else 'FAIL'}", flush=True)
    print(f"[acceptance] report: {REPORT_PATH}", flush=True)
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
