#!/usr/bin/env python3
"""
End-to-end acceptance scenario for cooperative, throttlable aiosqlite backup.

Builds a ~64 MiB file-backed SQLite baseline, measures an exclusive
full-speed backup, then runs one overlap session with:

  * a continuous writer on the same aiosqlite connection,
  * a continuous reader on the same connection,
  * the cooperative backup whose workload is throttled once the current
    copy pass is near completion,
  * a high-frequency short-request latency probe during the throttle
    window (hard limit 250 ms),
  * a publication observer that only ever sees the atomic final path,
  * independent open + PRAGMA integrity_check + per-row consistency
    validation of the published backup,
  * PID / worker-TID recording for strace correlation,
  * the <= 3x exclusive-duration ratio check (bench tag only).

Outputs: report-<tag>.json, events-<tag>.jsonl, worker-markers-<tag>.log.
Exit code is non-zero if any required check fails.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import faulthandler
import json
import os
import platform
import sqlite3 as stdlib_sqlite3
import struct
import sys
import tempfile
import time
from pathlib import Path

faulthandler.dump_traceback_later(200, exit=True)

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import aiosqlite  # noqa: E402
from aiosqlite import BackupControl  # noqa: E402

MIB = 1024 * 1024
TARGET_DB_BYTES = 64 * MIB
BASE_PAD_LEN = 512
LIVE_PAD_LEN = 256

SHORT_LIMIT_S = 0.250
RATIO_LIMIT = 3.0
TRIGGER_RATIO = 0.35
PROBE_COUNT = 12
PROBE_SPACING_S = 0.004
WRITER_ROWS = 12000
WRITER_COMMIT_EVERY = 100
WRITER_READY_ROWS = 100
WRITER_PACE_S = 0.003
READER_PACE_S = 0.005
THROTTLE_PAGES = 16
THROTTLE_DELAY_S = 0.006


def base_pad(seq: int) -> bytes:
    return struct.pack("<Q", seq) + bytes([0x51]) * (BASE_PAD_LEN - 8)


def live_pad(seq: int) -> bytes:
    return struct.pack("<Q", seq) + bytes([0x51 + (seq % 7)]) * (LIVE_PAD_LEN - 8)


def build_baseline(path: Path):
    """Build a dense ~64 MiB database; return (file_size, base_row_count)."""
    for suffix in ("", "-wal", "-shm", "-journal"):
        with contextlib.suppress(FileNotFoundError):
            Path(str(path) + suffix).unlink()
    con = stdlib_sqlite3.connect(str(path))
    base_rows = 0
    try:
        con.execute("PRAGMA busy_timeout=8000")
        con.execute(
            "CREATE TABLE base_rows ("
            "seq INTEGER PRIMARY KEY, pad BLOB NOT NULL)"
        )
        con.execute(
            "CREATE TABLE live_events ("
            "seq INTEGER PRIMARY KEY, pad BLOB NOT NULL)"
        )
        page_size = con.execute("PRAGMA page_size").fetchone()[0]
        batch_size = 2000
        while True:
            batch = [
                (base_rows + i + 1, base_pad(base_rows + i + 1))
                for i in range(batch_size)
            ]
            con.executemany(
                "INSERT INTO base_rows (seq, pad) VALUES (?, ?)", batch
            )
            base_rows += batch_size
            con.commit()
            page_count = con.execute("PRAGMA page_count").fetchone()[0]
            if page_count * page_size >= TARGET_DB_BYTES:
                break
        mode = con.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.commit()
        print(
            f"baseline journal_mode={mode} base_rows={base_rows} "
            f"pages={page_count} page_size={page_size}",
            flush=True,
        )
    finally:
        con.close()
    return path.stat().st_size, base_rows


def validate_published(path: Path, expected_base: int) -> dict:
    con = stdlib_sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    try:
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        base_count = con.execute("SELECT COUNT(*) FROM base_rows").fetchone()[0]
        live_count = con.execute("SELECT COUNT(*) FROM live_events").fetchone()[0]

        bad_base = 0
        for seq, head, length in con.execute(
            "SELECT seq, substr(pad, 1, 8), length(pad) FROM base_rows"
        ):
            if length != BASE_PAD_LEN or struct.unpack("<Q", head)[0] != seq:
                bad_base += 1
        bad_live = 0
        for seq, head, length in con.execute(
            "SELECT seq, substr(pad, 1, 8), length(pad) FROM live_events"
        ):
            if length != LIVE_PAD_LEN or struct.unpack("<Q", head)[0] != seq:
                bad_live += 1

        base_checksum = con.execute(
            "SELECT COALESCE(SUM(seq), 0), COALESCE(SUM(length(pad)), 0) "
            "FROM base_rows"
        ).fetchone()
        return {
            "integrity_check": integrity,
            "base_rows": base_count,
            "base_rows_expected": expected_base,
            "live_rows": live_count,
            "base_content_bad": bad_base,
            "live_content_bad": bad_live,
            "base_sum_seq": base_checksum[0],
            "base_sum_pad_bytes": base_checksum[1],
            "openable": True,
        }
    finally:
        con.close()


class AcceptanceScenario:
    def __init__(self, tag: str, evidence_dir: Path, work_dir: Path,
                 enforce_ratio: bool):
        self.tag = tag
        self.evidence_dir = evidence_dir
        self.work_dir = work_dir
        self.enforce_ratio = enforce_ratio
        self.events: list[dict] = []
        self.latencies: list[dict] = []
        self.latency_errors: list[str] = []
        self.observer_checks = 0
        self.observer_bad = 0
        self.observer_samples: list[str] = []
        self.observer_errors: list[str] = []
        self.observer_first_seen = None
        self.throttle_armed = asyncio.Event()
        self.probes_done = asyncio.Event()
        self.stop_load = asyncio.Event()
        self.writer_ready = asyncio.Event()
        self.arm_perf = 0.0
        self.throttle_window_s: float | None = None
        self.committed_seq = 0
        self.writer_rows = 0
        self.db: aiosqlite.Connection | None = None
        self.backup_result = None
        self.pid = os.getpid()
        self.base_rows_expected = 0
        self.report: dict = {
            "tag": tag,
            "enforce_ratio": enforce_ratio,
            "pid": self.pid,
            "python": sys.version.split()[0],
            "sqlite_version": stdlib_sqlite3.sqlite_version,
            "platform": platform.platform(),
            "short_limit_s": SHORT_LIMIT_S,
            "ratio_limit": RATIO_LIMIT,
            "parameters": {
                "target_db_bytes": TARGET_DB_BYTES,
                "base_pad_len": BASE_PAD_LEN,
                "live_pad_len": LIVE_PAD_LEN,
                "trigger_ratio": TRIGGER_RATIO,
                "probe_count": PROBE_COUNT,
                "probe_spacing_s": PROBE_SPACING_S,
                "throttle_pages": THROTTLE_PAGES,
                "throttle_delay_s": THROTTLE_DELAY_S,
            },
            "checks": {},
        }

    def log(self, kind: str, **fields) -> dict:
        record = {
            "mono": time.monotonic(),
            "wall": time.time(),
            "kind": kind,
            **fields,
        }
        self.events.append(record)
        return record

    def write_outputs(self) -> None:
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        events_path = self.evidence_dir / f"events-{self.tag}.jsonl"
        with events_path.open("w", encoding="utf-8") as fh:
            for record in self.events:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        report_path = self.evidence_dir / f"report-{self.tag}.json"
        report_path.write_text(
            json.dumps(self.report, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        print(f"[{self.tag}] wrote {report_path}", flush=True)
        print(f"[{self.tag}] wrote {events_path}", flush=True)

    def on_backup_event(self, event, control: BackupControl, state: dict) -> None:
        if (
            event.kind == "step"
            and not state["armed"]
            and event.rc == 0
            and event.total
        ):
            ratio = (event.remaining or 0) / event.total
            if ratio <= TRIGGER_RATIO:
                state["armed"] = True
                self.arm_perf = time.perf_counter()
                control.throttle(
                    pages_per_slice=THROTTLE_PAGES,
                    delay=THROTTLE_DELAY_S,
                )
                self.log(
                    "THROTTLE_APPLIED",
                    ratio=round(ratio, 4),
                    remaining=event.remaining,
                    total=event.total,
                    slice_no=event.slices,
                    pages=THROTTLE_PAGES,
                    delay_s=THROTTLE_DELAY_S,
                )
                self.throttle_armed.set()
        if event.kind in ("restart", "converge", "busy", "paused"):
            self.log(
                "BACKUP_" + event.kind.upper(),
                rc=event.rc,
                remaining=event.remaining,
                total=event.total,
                slices=event.slices,
                mode=event.mode,
                message=event.message,
            )

    async def writer_loop(self) -> None:
        seq = 0
        try:
            while not self.stop_load.is_set() and seq < WRITER_ROWS:
                seq += 1
                assert self.db is not None
                await self.db.execute(
                    "INSERT INTO live_events (seq, pad) VALUES (?, ?)",
                    (seq, live_pad(seq)),
                )
                if seq % WRITER_COMMIT_EVERY == 0:
                    await self.db.commit()
                    self.committed_seq = seq
                    if self.committed_seq >= WRITER_READY_ROWS:
                        self.writer_ready.set()
                await asyncio.sleep(WRITER_PACE_S)
            await self.db.commit()
            self.committed_seq = seq
        except asyncio.CancelledError:
            with contextlib.suppress(Exception):
                await self.db.commit()  # type: ignore[union-attr]
            raise
        except Exception as exc:  # noqa BLE001
            self.report.setdefault("load_errors", []).append(f"writer: {exc!r}")
        finally:
            self.writer_rows = seq

    async def reader_loop(self) -> None:
        try:
            while not self.stop_load.is_set():
                assert self.db is not None
                async with self.db.execute(
                    "SELECT COUNT(*) FROM live_events"
                ) as cursor:
                    await cursor.fetchone()
                await asyncio.sleep(READER_PACE_S)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa BLE001
            self.report.setdefault("load_errors", []).append(f"reader: {exc!r}")

    async def latency_probe(self) -> None:
        await self.throttle_armed.wait()
        for index in range(PROBE_COUNT):
            started = time.perf_counter()
            try:
                assert self.db is not None
                async with self.db.execute("SELECT 1 AS ok") as cursor:
                    row = await cursor.fetchone()
                elapsed = time.perf_counter() - started
                if row != (1,):
                    self.latency_errors.append(f"bad row {row!r}")
                self.latencies.append(
                    {
                        "i": index,
                        "ms": round(elapsed * 1000.0, 3),
                        "wall": time.time(),
                    }
                )
            except Exception as exc:  # noqa BLE001
                self.latency_errors.append(repr(exc))
            await asyncio.sleep(PROBE_SPACING_S)
        self.probes_done.set()

    async def publish_observer(self, published: Path) -> None:
        while not self.stop_load.is_set():
            if published.exists():
                if self.observer_first_seen is None:
                    self.observer_first_seen = time.perf_counter()
                    self.log("PUBLISHED_PATH_FIRST_SEEN", path=str(published))

                def check() -> str:
                    con = stdlib_sqlite3.connect(
                        f"file:{published}?mode=ro", uri=True, timeout=2
                    )
                    try:
                        return str(
                            con.execute("PRAGMA integrity_check").fetchone()[0]
                        )
                    finally:
                        con.close()

                try:
                    result = await asyncio.to_thread(check)
                    self.observer_checks += 1
                    if result != "ok":
                        self.observer_bad += 1
                        self.observer_samples.append(result)
                except Exception as exc:  # noqa BLE001
                    self.observer_bad += 1
                    self.observer_errors.append(repr(exc))
            await asyncio.sleep(0.005)

    async def run(self) -> dict:
        self.log("SCENARIO_START", pid=self.pid, tag=self.tag)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.work_dir.mkdir(parents=True, exist_ok=True)

        db_path = self.work_dir / "source-64m.db"
        size, base_rows = await asyncio.to_thread(build_baseline, db_path)
        self.base_rows_expected = base_rows
        self.report["db_size_bytes"] = size
        self.report["db_size_mib"] = round(size / MIB, 2)
        self.report["base_rows_built"] = base_rows
        self.log("DB_READY", size_bytes=size, mib=round(size / MIB, 2),
                 base_rows=base_rows)

        self.db = await aiosqlite.connect(str(db_path))
        await self.db.execute("PRAGMA journal_mode=WAL")
        await self.db.execute("PRAGMA busy_timeout=8000")
        await self.db.execute("PRAGMA synchronous=NORMAL")
        self.log("CONNECTION_READY", worker_tid=self.db.worker_tid)

        load_tasks: list[asyncio.Task] = []
        try:
            # ---- exclusive full-speed baseline timings (same engine) ----
            excl_dir = self.work_dir / "exclusive"
            excl_dir.mkdir(exist_ok=True)
            excl_times: list[float] = []
            excl_elapsed: list[float] = []
            for index in range(2):
                target = excl_dir / f"exclusive-{index}.db"
                markers = (
                    self.evidence_dir
                    / f"worker-markers-{self.tag}-excl{index}.log"
                )
                if markers.exists():
                    markers.unlink()
                wall_started = time.perf_counter()
                result = await self.db.backup_cooperative(
                    target,
                    control=BackupControl(pages_per_slice=256, delay=0.0),
                    trace_path=markers,
                )
                wall = time.perf_counter() - wall_started
                excl_times.append(wall)
                excl_elapsed.append(result.elapsed)
                assert result.integrity == "ok"
                validation = await asyncio.to_thread(
                    validate_published, target, base_rows
                )
                assert validation["integrity_check"] == "ok"
                assert validation["base_rows"] == base_rows
            t_exclusive = min(excl_elapsed)
            self.report["exclusive"] = {
                "wall_runs_s": [round(x, 4) for x in excl_times],
                "driver_elapsed_runs_s": [round(x, 4) for x in excl_elapsed],
                "used_s": round(t_exclusive, 4),
            }
            self.log("EXCLUSIVE_DONE",
                     runs=[round(x, 4) for x in excl_elapsed],
                     used=round(t_exclusive, 4))

            std_target = excl_dir / "stdlib-onetime.db"
            std_con = stdlib_sqlite3.connect(str(std_target))
            std_started = time.perf_counter()
            await self.db.backup(std_con)
            std_dt = time.perf_counter() - std_started
            std_con.close()
            self.report["exclusive"]["stdlib_onetime_s"] = round(std_dt, 4)
            self.log("STDLIB_REF_DONE", seconds=round(std_dt, 4))

            # ---- overlapping write + read + throttled backup ----
            published_dir = self.work_dir / "published"
            published_dir.mkdir(exist_ok=True)
            published = published_dir / "service-backup.db"
            markers_path = self.evidence_dir / f"worker-markers-{self.tag}.log"
            if markers_path.exists():
                markers_path.unlink()

            control = BackupControl(pages_per_slice=256, delay=0.0)
            state = {"armed": False}

            # Start the write/read load first and let the writer commit a
            # deterministic batch so the backup's consistent snapshot is
            # guaranteed to contain overlapping live writes.
            writer_task = asyncio.create_task(self.writer_loop())
            reader_task = asyncio.create_task(self.reader_loop())
            load_tasks = [writer_task, reader_task]
            await asyncio.wait_for(self.writer_ready.wait(), timeout=20.0)
            self.log(
                "WRITER_HEAD_START",
                committed_seq=self.committed_seq,
            )

            backup_task = asyncio.create_task(
                self.db.backup_cooperative(
                    published,
                    control=control,
                    on_event=lambda event: self.on_backup_event(
                        event, control, state
                    ),
                    trace_path=markers_path,
                )
            )
            observer_task = asyncio.create_task(self.publish_observer(published))
            probe_task = asyncio.create_task(self.latency_probe())
            load_tasks.extend([observer_task, probe_task])

            arm_wait = asyncio.create_task(self.throttle_armed.wait())
            finished, _pending = await asyncio.wait(
                {arm_wait, backup_task},
                return_when=asyncio.FIRST_COMPLETED,
                timeout=90.0,
            )
            if backup_task in finished:
                exc = backup_task.exception()
                if exc is not None:
                    raise exc
                raise RuntimeError(
                    "backup completed before the throttle trigger armed; "
                    "progress threshold was never observed"
                )
            if arm_wait not in finished:
                raise TimeoutError("throttle was never armed within 90s")
            arm_wait.cancel()
            self.log("THROTTLE_OBSERVED", committed_seq_at_arm=self.committed_seq)

            await asyncio.wait_for(self.probes_done.wait(), timeout=30.0)
            self.throttle_window_s = time.perf_counter() - self.arm_perf
            control.restore()
            self.log(
                "RESUME_REQUESTED",
                throttle_window_s=round(self.throttle_window_s, 4),
                committed_seq_at_resume=self.committed_seq,
            )

            result = await asyncio.wait_for(backup_task, timeout=120.0)
            self.backup_result = result
            self.log(
                "BACKUP_DONE",
                elapsed_s=round(result.elapsed, 4),
                slices=result.slices,
                total_pages=result.total_pages,
                worker_tid=result.worker_tid,
            )

            self.stop_load.set()
            await asyncio.gather(*load_tasks, return_exceptions=True)
            load_tasks = []
            self.log("LOAD_STOPPED", writer_rows=self.writer_rows,
                     committed_seq=self.committed_seq)

            validation = await asyncio.to_thread(
                validate_published, result.path, base_rows
            )
            self.report["validation"] = validation
            self.report["backup"] = {
                "published": str(result.path),
                "temp_path": str(result.temp_path),
                "integrity": result.integrity,
                "total_pages": result.total_pages,
                "slices": result.slices,
                "elapsed_s": round(result.elapsed, 4),
                "pid": result.pid,
                "worker_tid": result.worker_tid,
                "markers": str(markers_path),
            }
            self.report["load"] = {
                "writer_rows": self.writer_rows,
                "committed_seq": self.committed_seq,
                "reader_pace_s": READER_PACE_S,
                "writer_pace_s": WRITER_PACE_S,
            }
            self.report["observer"] = {
                "checks": self.observer_checks,
                "bad": self.observer_bad,
                "samples": self.observer_samples[:5],
                "errors": self.observer_errors[:5],
                "first_seen_perf": self.observer_first_seen,
            }
            self.report["throttle_window_s"] = round(
                self.throttle_window_s or 0.0, 4
            )

            if self.latencies:
                values = sorted(item["ms"] for item in self.latencies)

                def percentile(p: float) -> float:
                    idx = min(
                        len(values) - 1,
                        int(round(p * (len(values) - 1))),
                    )
                    return values[idx]

                self.report["latency_ms"] = {
                    "count": len(values),
                    "min": round(values[0], 3),
                    "median": round(percentile(0.50), 3),
                    "p95": round(percentile(0.95), 3),
                    "p99": round(percentile(0.99), 3),
                    "max": round(values[-1], 3),
                    "over_250ms": sum(
                        1 for value in values if value > SHORT_LIMIT_S * 1000
                    ),
                    "samples": self.latencies,
                    "errors": self.latency_errors,
                }

            ratio = (
                result.elapsed / t_exclusive if t_exclusive > 0 else float("inf")
            )
            self.report["timing_ratio"] = round(ratio, 3)
            self.report["pid_end"] = os.getpid()

            self.evaluate_checks()
            self.write_outputs()
            self.print_summary()
            return self.report
        finally:
            self.stop_load.set()
            for task in load_tasks:
                task.cancel()
            if load_tasks:
                await asyncio.gather(*load_tasks, return_exceptions=True)
            if self.db is not None:
                with contextlib.suppress(Exception):
                    await self.db.close()
                self.db = None
            if not self.report.get("required_ok") and not self.report.get("checks"):
                self.report["required_ok"] = False
                self.report["failed_checks"] = ["scenario_exception"]
                with contextlib.suppress(Exception):
                    self.write_outputs()

    def evaluate_checks(self) -> None:
        latency = self.report.get("latency_ms", {})
        validation = self.report.get("validation", {})
        checks = self.report["checks"]

        checks["pid_constant"] = self.report["pid_end"] == self.pid
        checks["worker_tid_present"] = bool(
            self.report.get("backup", {}).get("worker_tid")
        )
        checks["latency_probes_complete"] = (
            latency.get("count", 0) >= PROBE_COUNT
            and not latency.get("errors")
        )
        checks["short_requests_within_250ms"] = (
            latency.get("over_250ms", 1) == 0
            and latency.get("max", float("inf")) <= SHORT_LIMIT_S * 1000
        )
        checks["published_openable"] = bool(validation.get("openable"))
        checks["integrity_check_ok"] = (
            validation.get("integrity_check") == "ok"
        )
        checks["baseline_rows_complete"] = (
            validation.get("base_rows") == self.base_rows_expected
            and validation.get("base_content_bad") == 0
        )
        checks["overlap_writes_captured"] = (
            validation.get("live_rows", 0) >= 50
            and validation.get("live_content_bad") == 0
        )
        checks["no_partial_publish_observed"] = (
            self.observer_bad == 0 and not self.observer_errors
        )
        checks["no_load_errors"] = not self.report.get("load_errors")
        if self.enforce_ratio:
            checks["backup_within_3x_exclusive"] = (
                self.report.get("timing_ratio", float("inf")) <= RATIO_LIMIT
            )
        else:
            checks["backup_within_3x_exclusive"] = None

        required = [key for key, value in checks.items() if value is not None]
        self.report["required_ok"] = all(checks[key] for key in required)
        self.report["failed_checks"] = [
            key for key in required if not checks[key]
        ]

    def print_summary(self) -> None:
        rep = self.report
        lat = rep.get("latency_ms", {})
        print("=" * 72, flush=True)
        print(
            f"ACCEPTANCE tag={self.tag} pid={rep['pid']} "
            f"worker_tid={rep.get('backup', {}).get('worker_tid')}",
            flush=True,
        )
        print(
            f"db={rep.get('db_size_mib')} MiB rows={rep.get('base_rows_built')} "
            f"sqlite={rep['sqlite_version']} py={rep['python']}",
            flush=True,
        )
        excl = rep.get("exclusive", {})
        print(
            f"exclusive backup used={excl.get('used_s')}s "
            f"stdlib_one_shot={excl.get('stdlib_onetime_s')}s",
            flush=True,
        )
        bk = rep.get("backup", {})
        print(
            f"overlap backup elapsed={bk.get('elapsed_s')}s slices="
            f"{bk.get('slices')} ratio={rep.get('timing_ratio')}x "
            f"(limit {RATIO_LIMIT}x, enforced={self.enforce_ratio})",
            flush=True,
        )
        print(f"throttle window={rep.get('throttle_window_s')}s", flush=True)
        if lat:
            print(
                f"short-request latency ms: max={lat.get('max')} "
                f"p95={lat.get('p95')} median={lat.get('median')} "
                f"over_250ms={lat.get('over_250ms')} n={lat.get('count')}",
                flush=True,
            )
        val = rep.get("validation", {})
        print(
            f"published: integrity={val.get('integrity_check')} "
            f"base_rows={val.get('base_rows')}/{val.get('base_rows_expected')} "
            f"live_rows={val.get('live_rows')} "
            f"bad={val.get('base_content_bad', 0) + val.get('live_content_bad', 0)}",
            flush=True,
        )
        print(
            f"observer checks={self.observer_checks} bad={self.observer_bad} "
            f"errors={len(self.observer_errors)}",
            flush=True,
        )
        print("checks:", json.dumps(rep["checks"], ensure_ascii=False), flush=True)
        print(
            f"REQUIRED_OK={rep['required_ok']} failed={rep['failed_checks']}",
            flush=True,
        )
        print("=" * 72, flush=True)


async def amain(args: argparse.Namespace) -> int:
    evidence_dir = Path(args.evidence_dir).resolve()
    work_dir = (
        Path(args.work_dir).resolve()
        if args.work_dir
        else Path(tempfile.mkdtemp(prefix=f"aiosqlite-acc-{args.tag}-"))
    )
    scenario = AcceptanceScenario(
        tag=args.tag,
        evidence_dir=evidence_dir,
        work_dir=work_dir,
        enforce_ratio=not args.trace_mode,
    )
    report = await scenario.run()
    return 0 if report["required_ok"] else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="bench")
    parser.add_argument("--evidence-dir", default=None)
    parser.add_argument("--work-dir", default=None)
    parser.add_argument(
        "--trace-mode",
        action="store_true",
        help="run under strace: ratio check is advisory",
    )
    args = parser.parse_args()
    if not args.evidence_dir:
        args.evidence_dir = os.environ.get(
            "ACC_EVID_DIR",
            str(Path(tempfile.gettempdir()) / "aiosqlite-acc-evid"),
        )
    return asyncio.run(amain(args))


if __name__ == "__main__":
    raise SystemExit(main())
