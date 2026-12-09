#!/usr/bin/env python3
"""Controlled drill: small-step LSM merge interrupted near completion.

Reproduces FB-20261209-SS-W03 against the bundled SQLite4 LSM binding and
verifies the acceptance properties:

  1. A reader that pinned a snapshot before the interrupted compaction keeps
     reading its own version, and every write acknowledged before the crash
     survives recovery.
  2. When a merge is killed near its end on a ~32 MiB database, the page
     rewrite performed by the post-reopen resume is strictly less than half
     of one complete (uninterrupted) merge.
  3. Synchronous small writes after recovery have P99 latency <= 45 ms.
  4. Reopening the recovered database repeatedly never re-runs the already
     completed merge (~0 merge pages on subsequent opens).

The crash is a real hard process termination (SIGKILL of a dedicated worker
subprocess) at a deterministic near-end progress point.  Write amplification
is measured with ``LSM.pages_written()`` (the LSM_INFO_NWRITE counter, which
counts persisted b-tree/segment pages; checkpoint meta pages and block
relocation copies are not counted).  The script writes ``drill_report.json``
and exits non-zero if any check fails.

Run:
    python drills/lsm_merge_recovery_drill.py --workdir "$TMPDIR/lsm-w03"
    python drills/lsm_merge_recovery_drill.py --workdir DIR --quick
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import lsm

MIB = 1024 * 1024
PAGE = 4096
P99_LIMIT_MS = 45.0
REWRITE_RATIO_LIMIT = 0.5
SHARDS = 8
VALUE_PAYLOAD = b"V" * 180


# ---------------------------------------------------------------------------
# Deterministic content oracle
# ---------------------------------------------------------------------------

def hist_key(shard: int, index: int) -> bytes:
    return b"hist-%02d-%08d" % (shard, index)


def hist_value(shard: int, index: int) -> bytes:
    return VALUE_PAYLOAD + b"-%02d-%08d" % (shard, index)


def new_key(index: int) -> bytes:
    return b"new-%06d" % index


def new_value(index: int) -> bytes:
    return b"newval-%06d-" % index + b"w" * 48


def expected_hist_digest(per_shard: int) -> str:
    h = hashlib.sha256()
    for s in range(SHARDS):
        for i in range(per_shard):
            h.update(hist_key(s, i))
            h.update(b"\x1f")
            h.update(hist_value(s, i))
            h.update(b"\n")
    return h.hexdigest()


def expected_combined_digest(per_shard: int, n_new: int) -> str:
    h = hashlib.sha256()
    for s in range(SHARDS):
        for i in range(per_shard):
            h.update(hist_key(s, i))
            h.update(b"\x1f")
            h.update(hist_value(s, i))
            h.update(b"\n")
    for i in range(n_new):
        h.update(new_key(i))
        h.update(b"\x1f")
        h.update(new_value(i))
        h.update(b"\n")
    return h.hexdigest()


def digest_cursor(cur) -> tuple[int, str]:
    h = hashlib.sha256()
    count = 0
    while cur.is_valid():
        h.update(cur.key())
        h.update(b"\x1f")
        h.update(cur.value())
        h.update(b"\n")
        count += 1
        try:
            cur.next()
        except StopIteration:
            break
    return count, h.hexdigest()


def digest_db(db: lsm.LSM) -> tuple[int, str]:
    with db.cursor() as cur:
        cur.first()
        return digest_cursor(cur)


# ---------------------------------------------------------------------------
# Configuration and construction
# ---------------------------------------------------------------------------

def config_kwargs(name: str) -> dict:
    if name == "ac0":
        # Deterministic topology: no inline merges while building and no
        # periodic autocheckpoint; merge-progress durability is the feature
        # under test.
        return dict(autowork=0, autocheckpoint=0, automerge=64)
    if name == "default":
        return dict()
    raise ValueError(name)


def remove_sidecars(db_path: Path) -> None:
    for suffix in ("-shm", "-log"):
        side = Path(str(db_path) + suffix)
        if side.exists():
            side.unlink()


def build_batch(db_path: Path, per_shard: int, cfg: str) -> None:
    if db_path.exists():
        db_path.unlink()
    remove_sidecars(db_path)
    db = lsm.LSM(str(db_path), **config_kwargs(cfg))
    try:
        for shard in range(SHARDS):
            with db.transaction():
                for index in range(per_shard):
                    db[hist_key(shard, index)] = hist_value(shard, index)
            # One immutable sorted segment per historical shard.
            db.flush()
        db.checkpoint(0)
    finally:
        db.close()


def drive_to_quiescence(db: lsm.LSM, chunk_kb: int,
                        max_steps: int = 20000,
                        stop_after_zero: int = 2) -> dict:
    """Run short work steps until no more pages are written.

    Merge output pages are counted by pages_written(); the post-merge block
    relocation (sortedMoveBlock) copies blocks through raw I/O and does not
    increment that counter, and its work() return is non-zero while it runs.
    """
    pages_start = db.pages_written()
    steps = 0
    zero_streak = 0
    last_return = 0
    while steps < max_steps:
        returned_kb = db.work(1, chunk_kb)
        last_return = returned_kb
        steps += 1
        if returned_kb == 0:
            zero_streak += 1
            if zero_streak >= stop_after_zero:
                break
        else:
            zero_streak = 0
    return {
        "steps": steps,
        "pages": int(db.pages_written() - pages_start),
        "pages_end": int(db.pages_written()),
        "last_return_kb": int(last_return),
        "zero_streak": zero_streak,
    }


def wait_for_file(path: Path, timeout: float = 60.0) -> dict | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            try:
                return json.loads(path.read_text())
            except Exception:
                time.sleep(0.02)
        time.sleep(0.02)
    return None


# ---------------------------------------------------------------------------
# Subprocess workers
# ---------------------------------------------------------------------------

def cmd_crash_worker(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--cfg", required=True)
    ap.add_argument("--chunk-kb", type=int, default=64)
    ap.add_argument("--full-pages", type=int, required=True)
    ap.add_argument("--frac", type=float, default=0.9)
    args = ap.parse_args(argv)

    state_path = Path(args.state)
    state_path.parent.mkdir(parents=True, exist_ok=True)

    def write_state(payload: dict) -> None:
        tmp = state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload))
        os.replace(tmp, state_path)

    db = lsm.LSM(args.db, **config_kwargs(args.cfg))
    target = int(args.frac * args.full_pages)
    state = {"target_pages": target, "steps": 0, "pages": 0}
    try:
        while True:
            returned = db.work(1, args.chunk_kb)
            state["steps"] += 1
            state["pages"] = db.pages_written()
            state["last_return_kb"] = returned
            write_state(state)
            if state["pages"] >= target:
                state["crash"] = "sigkill-near-end"
                write_state(state)
                os.sync()
                os.kill(os.getpid(), signal.SIGKILL)
                return 0  # pragma: no cover
            if returned == 0:
                state["crash"] = "idle-before-target"
                write_state(state)
                break
    finally:
        try:
            db.close()
        except Exception:
            pass
    return 1


def cmd_reader_worker(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--ready", required=True)
    ap.add_argument("--final", required=True)
    ap.add_argument("--stop", required=True)
    ap.add_argument("--cfg", required=True)
    args = ap.parse_args(argv)

    db = lsm.LSM(args.db, **config_kwargs(args.cfg))
    cursor = db.cursor()
    cursor.first()
    count, digest = digest_cursor(cursor)
    Path(args.ready).write_text(json.dumps({"count": count, "sha256": digest}))

    while not Path(args.stop).exists():
        time.sleep(0.02)

    cursor.first()
    count2, digest2 = digest_cursor(cursor)
    Path(args.final).write_text(json.dumps({"count": count2, "sha256": digest2}))
    cursor.close()
    db.close()
    return 0


def cmd_writer_worker(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--count-file", required=True)
    ap.add_argument("--done", required=True)
    ap.add_argument("--n", type=int, default=60)
    ap.add_argument("--cfg", required=True)
    args = ap.parse_args(argv)

    db = lsm.LSM(args.db, **config_kwargs(args.cfg))
    try:
        for index in range(args.n):
            db[new_key(index)] = new_value(index)
            tmp = Path(args.count_file + ".tmp")
            tmp.write_text(str(index + 1))
            os.replace(tmp, Path(args.count_file))
    finally:
        db.close()
    Path(args.done).write_text(str(args.n))
    return 0


# ---------------------------------------------------------------------------
# Scenario A
# ---------------------------------------------------------------------------

def run_scenario_a(workdir: Path, cfg: str, per_shard: int, chunk_kb: int,
                   crash_frac: float, checks: list, report: dict) -> None:
    cdir = workdir / ("A-" + cfg)
    cdir.mkdir(parents=True, exist_ok=True)
    build_path = cdir / "build.ldb"
    control_path = cdir / "control.ldb"
    crash_path = cdir / "crash.ldb"
    expected_sha = expected_hist_digest(per_shard)
    expected_keys = SHARDS * per_shard

    t0 = time.monotonic()
    build_batch(build_path, per_shard, cfg)
    build_bytes = build_path.stat().st_size
    check_db = lsm.LSM(str(build_path), **config_kwargs(cfg))
    try:
        build_count, build_sha = digest_db(check_db)
    finally:
        check_db.close()
    build_elapsed = time.monotonic() - t0
    report[cfg] = {"build_bytes": build_bytes, "build_keys": build_count,
                    "expected_sha256": expected_sha,
                    "build_elapsed_s": round(build_elapsed, 2)}
    min_build_bytes = per_shard * SHARDS * 150
    checks.append({
        "name": "build deterministic historical batch (%s)" % cfg,
        "ok": build_sha == expected_sha and build_bytes >= min_build_bytes,
        "detail": "bytes=%d (%.2f MiB) keys=%d sha=%s" % (
            build_bytes, build_bytes / MIB, build_count, build_sha[:12]),
    })

    # Uninterrupted control: cost of one complete merge from the same state.
    shutil.copyfile(build_path, control_path)
    cdb = lsm.LSM(str(control_path), **config_kwargs(cfg))
    try:
        control = drive_to_quiescence(cdb, chunk_kb)
        cdb.checkpoint(0)
        control_count, control_sha = digest_db(cdb)
    finally:
        cdb.close()
    full_pages = control["pages"]
    report[cfg]["control"] = control
    report[cfg]["control_merge_mib"] = round(full_pages * PAGE / MIB, 3)
    checks.append({
        "name": "control merge completes and content matches (%s)" % cfg,
        "ok": control_sha == expected_sha and control_count == expected_keys
              and full_pages > 0,
        "detail": "merge_pages=%d (%.2f MiB) steps=%d content=%s" % (
            full_pages, full_pages * PAGE / MIB, control["steps"],
            control_sha[:12]),
    })

    # Late crash worker.
    shutil.copyfile(build_path, crash_path)
    state_file = cdir / "crash_state.json"
    crash_log = cdir / "crash_worker.log"
    cmd = [sys.executable, "-B", str(Path(__file__).resolve()), "crash-worker",
           "--db", str(crash_path), "--state", str(state_file), "--cfg", cfg,
           "--chunk-kb", str(chunk_kb), "--full-pages", str(full_pages),
           "--frac", str(crash_frac)]
    with crash_log.open("wb") as logf:
        proc = subprocess.run(cmd, stdout=logf, stderr=subprocess.STDOUT)
    state = wait_for_file(state_file, timeout=10) or {}
    killed = proc.returncode == -9 and state.get("crash") == "sigkill-near-end"
    report[cfg]["crash"] = {"returncode": proc.returncode, **state}
    checks.append({
        "name": "maintenance worker SIGKILLed near merge end (%s)" % cfg,
        "ok": killed,
        "detail": "returncode=%s pages=%s target=%s steps=%s" % (
            proc.returncode, state.get("pages"), state.get("target_pages"),
            state.get("steps")),
    })

    # Recovery reopen: reads must work immediately, then measure the resume
    # rewrite needed to finish the interrupted merge.
    rdb = lsm.LSM(str(crash_path), **config_kwargs(cfg))
    try:
        immediate_count, immediate_sha = digest_db(rdb)
        recovery = drive_to_quiescence(rdb, chunk_kb)
        recovered_count, recovered_sha = digest_db(rdb)
        rdb.checkpoint(0)
    finally:
        rdb.close()
    rewrite_pages = recovery["pages"]
    ratio = rewrite_pages / float(full_pages) if full_pages else 1.0
    report[cfg]["recovery"] = {
        "rewrite_pages": rewrite_pages,
        "rewrite_mib": round(rewrite_pages * PAGE / MIB, 3),
        "ratio_to_full_merge": round(ratio, 4),
        "steps": recovery["steps"],
        "immediate_keys": immediate_count,
        "immediate_sha256": immediate_sha,
        "recovered_keys": recovered_count,
        "recovered_sha256": recovered_sha,
    }
    checks.append({
        "name": "reads work immediately after reopen (%s)" % cfg,
        "ok": immediate_sha == expected_sha and immediate_count == expected_keys,
        "detail": "keys=%d sha=%s" % (immediate_count, immediate_sha[:12]),
    })
    checks.append({
        "name": "recovery extra rewrite < half of one full merge (%s)" % cfg,
        "ok": ratio < REWRITE_RATIO_LIMIT and recovered_sha == expected_sha,
        "detail": "rewrite=%d pages (%.2f MiB) / full=%d pages (%.2f MiB) "
                  "ratio=%.3f limit=%.2f sha_match=%s" % (
                      rewrite_pages, rewrite_pages * PAGE / MIB,
                      full_pages, full_pages * PAGE / MIB, ratio,
                      REWRITE_RATIO_LIMIT, recovered_sha == expected_sha),
    })
    checks.append({
        "name": "recovered content intact after late crash (%s)" % cfg,
        "ok": recovered_sha == expected_sha and recovered_count == expected_keys,
        "detail": "keys=%d sha=%s" % (recovered_count, recovered_sha[:12]),
    })

    # Multiple reopens must not redo the completed merge.
    reopen_rows = []
    idem_ok = True
    for cycle in range(3):
        odb = lsm.LSM(str(crash_path), **config_kwargs(cfg))
        try:
            result = drive_to_quiescence(odb, chunk_kb)
            _, sha = digest_db(odb)
            odb.checkpoint(0)
        finally:
            odb.close()
        row = {"cycle": cycle + 1, "pages": result["pages"],
               "steps": result["steps"], "sha_match": sha == expected_sha}
        reopen_rows.append(row)
        if result["pages"] > 16 or sha != expected_sha:
            idem_ok = False
    report[cfg]["reopen_cycles"] = reopen_rows
    checks.append({
        "name": "three reopens do not redo completed compaction (%s)" % cfg,
        "ok": idem_ok,
        "detail": json.dumps(reopen_rows),
    })

    # Synchronous small-write P99 after recovery (service defaults).
    ldb = lsm.LSM(str(crash_path))
    try:
        for i in range(30):
            ldb[b"warm-%05d" % i] = b"x" * 64
        latencies = []
        n_write = 300
        for i in range(n_write):
            t_start = time.perf_counter_ns()
            ldb[new_key(100000 + i)] = b"z" * 64
            latencies.append((time.perf_counter_ns() - t_start) / 1e6)
    finally:
        ldb.close()
    ordered = sorted(latencies)
    p99 = ordered[int(0.99 * (n_write - 1))]
    p95 = ordered[int(0.95 * (n_write - 1))]
    p50 = ordered[n_write // 2]
    report[cfg]["write_latency_ms"] = {
        "n": n_write, "p50": round(p50, 4), "p95": round(p95, 4),
        "p99": round(p99, 4), "max": round(ordered[-1], 4)}
    checks.append({
        "name": "post-recovery sync small-write P99 <= 45 ms (%s)" % cfg,
        "ok": p99 <= P99_LIMIT_MS,
        "detail": "p50=%.3f p95=%.3f p99=%.3f max=%.3f ms over %d writes" % (
            p50, p95, p99, ordered[-1], n_write),
    })


# ---------------------------------------------------------------------------
# Scenario B: pinned old reader + concurrent confirmed writer + late crash
# ---------------------------------------------------------------------------

def run_scenario_b(workdir: Path, per_shard: int, chunk_kb: int,
                  full_pages: int, crash_frac: float, checks: list,
                  report: dict) -> None:
    bdir = workdir / "B-reader"
    bdir.mkdir(parents=True, exist_ok=True)
    db_path = bdir / "reader.ldb"
    cfg = "ac0"
    n_new = 60
    expected_hist = expected_hist_digest(per_shard)
    expected_combined = expected_combined_digest(per_shard, n_new)

    build_batch(db_path, per_shard, cfg)

    ready = bdir / "reader_ready.json"
    final = bdir / "reader_final.json"
    stop = bdir / "reader.stop"
    count_file = bdir / "writer.count"
    done_file = bdir / "writer.done"
    state_file = bdir / "crash_state.json"
    for p in (ready, final, stop, count_file, done_file, state_file):
        if p.exists():
            p.unlink()

    reader_cmd = [sys.executable, "-B", str(Path(__file__).resolve()), "reader-worker",
                  "--db", str(db_path), "--ready", str(ready), "--final", str(final),
                  "--stop", str(stop), "--cfg", cfg]
    reader_log = (bdir / "reader.log").open("wb")
    reader_proc = subprocess.Popen(reader_cmd, stdout=reader_log, stderr=subprocess.STDOUT)
    reader_ready = wait_for_file(ready, timeout=60)
    if reader_ready is None:
        reader_proc.kill()
        raise RuntimeError("reader worker did not become ready; see %s" % (bdir / "reader.log"))

    writer_cmd = [sys.executable, "-B", str(Path(__file__).resolve()), "writer-worker",
                  "--db", str(db_path), "--count-file", str(count_file),
                  "--done", str(done_file), "--n", str(n_new), "--cfg", cfg]
    writer_log = (bdir / "writer.log").open("wb")
    writer_proc = subprocess.Popen(writer_cmd, stdout=writer_log, stderr=subprocess.STDOUT)

    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            if int(count_file.read_text()) >= 12:
                break
        except Exception:
            pass
        time.sleep(0.02)

    crash_cmd = [sys.executable, "-B", str(Path(__file__).resolve()), "crash-worker",
                 "--db", str(db_path), "--state", str(state_file), "--cfg", cfg,
                 "--chunk-kb", str(chunk_kb), "--full-pages", str(full_pages),
                 "--frac", str(crash_frac)]
    crash_log = (bdir / "crash.log").open("wb")
    crash_proc = subprocess.run(crash_cmd, stdout=crash_log, stderr=subprocess.STDOUT)
    crash_state = wait_for_file(state_file, timeout=10) or {}

    try:
        writer_proc.wait(timeout=90)
    except subprocess.TimeoutExpired:
        writer_proc.kill()
    writer_count = int(count_file.read_text()) if count_file.exists() else 0
    writer_done = done_file.exists() and done_file.read_text().strip() == str(n_new)

    rdb = lsm.LSM(str(db_path), **config_kwargs(cfg))
    try:
        immediate_count, immediate_sha = digest_db(rdb)
        recovery = drive_to_quiescence(rdb, chunk_kb)
        combined_count, combined_sha = digest_db(rdb)
        rdb.checkpoint(0)
    finally:
        rdb.close()

    stop.write_text("stop")
    try:
        reader_proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        reader_proc.kill()
    reader_log.close()
    reader_final = wait_for_file(final, timeout=10) or {}

    reader_kept = (reader_ready.get("sha256") == reader_final.get("sha256")
                   == expected_hist
                   and reader_final.get("count") == SHARDS * per_shard)
    writes_kept = writer_done and writer_count == n_new
    combined_ok = (combined_sha == expected_combined
                   and combined_count == SHARDS * per_shard + n_new)
    # The writer had already acknowledged and closed before this reopen, so
    # the fresh connection must immediately see the historical batch plus the
    # confirmed new writes (the old reader above must not see those new keys).
    immediate_ok = (immediate_sha == expected_combined
                    and immediate_count == SHARDS * per_shard + n_new)

    report["scenario_b"] = {
        "reader_ready": reader_ready,
        "reader_final": reader_final,
        "reader_view_preserved": reader_kept,
        "writer_committed": writer_count,
        "writer_done": writer_done,
        "crash_returncode": crash_proc.returncode,
        "crash_state": crash_state,
        "recovery_pages": recovery["pages"],
        "immediate_count": immediate_count,
        "immediate_sha256": immediate_sha,
        "combined_count": combined_count,
        "combined_sha256": combined_sha,
        "expected_combined_sha256": expected_combined,
        "committed_writes_preserved": writes_kept and combined_ok,
        "immediate_read_ok": immediate_ok,
    }
    checks.append({
        "name": "pinned old reader keeps its own snapshot across crash/recovery (B)",
        "ok": reader_kept,
        "detail": "ready=%s final=%s expected=%s" % (
            str(reader_ready.get("sha256", ""))[:12],
            str(reader_final.get("sha256", ""))[:12], expected_hist[:12]),
    })
    checks.append({
        "name": "fresh reopen immediately sees batch plus confirmed writes (B)",
        "ok": immediate_ok,
        "detail": "keys=%d expected=%d sha_match=%s" % (
            immediate_count, SHARDS * per_shard + n_new,
            immediate_sha == expected_combined),
    })
    checks.append({
        "name": "all acknowledged writes survive and join the new view (B)",
        "ok": writes_kept and combined_ok,
        "detail": "writer_count=%s done=%s combined_keys=%d sha_match=%s" % (
            writer_count, writer_done, combined_count, combined_ok),
    })
    checks.append({
        "name": "scenario B late crash really SIGKILLed (B)",
        "ok": crash_proc.returncode == -9
              and crash_state.get("crash") == "sigkill-near-end",
        "detail": "returncode=%s state=%s" % (crash_proc.returncode, crash_state),
    })


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", default=os.environ.get("W03_DRILL_WORKDIR"))
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--chunk-kb", type=int, default=64)
    parser.add_argument("--crash-frac", type=float, default=0.9)
    parser.add_argument("--configs", default="ac0,default")
    parser.add_argument("--skip-reader-scenario", action="store_true")
    args = parser.parse_args(argv)

    if args.workdir is None:
        print("error: --workdir is required", file=sys.stderr)
        return 2
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)

    scale_mib = 8 if args.quick else 32
    per_shard = 3000 if args.quick else max(2000, int(scale_mib * MIB / SHARDS / 245))

    configs = [c.strip() for c in args.configs.split(",") if c.strip()]
    report: dict = {
        "drill": "lsm_merge_recovery_drill",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": sys.version.split()[0],
        "lsm_file": getattr(lsm, "__file__", None),
        "scale_mib_target": scale_mib,
        "per_shard_records": per_shard,
        "chunk_kb": args.chunk_kb,
        "crash_frac": args.crash_frac,
        "p99_limit_ms": P99_LIMIT_MS,
        "rewrite_ratio_limit": REWRITE_RATIO_LIMIT,
        "configs": {},
        "checks": [],
    }
    checks: list = report["checks"]

    print("== W03 LSM merge-recovery drill ==", flush=True)
    print("workdir=%s per_shard=%d configs=%s" % (workdir, per_shard, configs), flush=True)
    print("lsm=%s" % report["lsm_file"], flush=True)

    full_pages_ac0 = None
    for cfg in configs:
        print("\n--- scenario A config=%s ---" % cfg, flush=True)
        run_scenario_a(workdir, cfg, per_shard, args.chunk_kb, args.crash_frac,
                       checks, report["configs"])
        if cfg == "ac0":
            full_pages_ac0 = report["configs"][cfg]["control"]["pages"]

    if not args.skip_reader_scenario and full_pages_ac0:
        print("\n--- scenario B pinned reader + concurrent writer ---", flush=True)
        run_scenario_b(workdir, per_shard, args.chunk_kb, full_pages_ac0,
                      args.crash_frac, checks, report)

    passed = all(bool(c["ok"]) for c in checks)
    report["passed"] = passed
    report["n_checks"] = len(checks)
    report["n_passed"] = sum(1 for c in checks if c["ok"])

    report_path = workdir / "drill_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False))

    print("\n=== checks ===", flush=True)
    for check in checks:
        print("[%s] %s" % ("PASS" if check["ok"] else "FAIL", check["name"]), flush=True)
        print("       %s" % check["detail"], flush=True)
    print("\nReport: %s" % report_path, flush=True)
    print("DRILL %s: %d/%d checks green" % (
        "PASSED" if passed else "FAILED", report["n_passed"], report["n_checks"]),
          flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("crash-worker", "reader-worker", "writer-worker"):
        worker = {
            "crash-worker": cmd_crash_worker,
            "reader-worker": cmd_reader_worker,
            "writer-worker": cmd_writer_worker,
        }[sys.argv[1]]
        sys.exit(worker(sys.argv[2:]))
    sys.exit(main())
