"""End-to-end migration drill entry point.

Run inside the batch Linux fixture (which provides LAB_OLD_*/LAB_NEW_*):

    python3 /work/migration_lab/run_lab.py
    # or, from the repository root:
    python3 -m migration_lab.run

On a host with a writable local Redis binary it can also spawn its own two
real redis-server processes (TCP, then Unix-socket fallback).

Exit code 0 means every acceptance check passed; the full report is written
to ``migration_lab/evidence/latest-report.json`` and a per-run file.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from migration_lab import store as S  # noqa: E402
from migration_lab.endpoints import (EVIDENCE_DIR, RUNS_DIR, RunEnv,  # noqa: E402
                                     load_run_env)
from migration_lab.plan import build_plan  # noqa: E402
from migration_lab.coordinator import Reconciler  # noqa: E402
from migration_lab.verify import verify  # noqa: E402


def _spawn(command: list[str], log_path: Path, env: dict, cwd: Path,
           name: str) -> subprocess.Popen:
    log_handle = open(log_path, "wb")
    proc = subprocess.Popen(
        command, cwd=str(cwd), env=env, stdout=log_handle,
        stderr=subprocess.STDOUT, start_new_session=True,
    )
    print(f"[runner] spawned {name} pid={proc.pid} -> {log_path}", flush=True)
    return proc


def _wait_log_ready(log_path: Path, needle: str, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if log_path.exists() and needle in log_path.read_text(
                    encoding="utf-8", errors="replace"):
                return True
        except OSError:
            pass
        time.sleep(0.3)
    return False


def _terminate(proc: subprocess.Popen | None, name: str, timeout: float = 12.0):
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        proc.terminate()
    deadline = time.time() + timeout
    while time.time() < deadline and proc.poll() is None:
        time.sleep(0.2)
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
    print(f"[runner] stopped {name} rc={proc.returncode}", flush=True)


def _writable_run_dir(run_id: str) -> Path:
    """Prefer the shared worktree so evidence is visible on the host; fall
    back to the container/host temp dir if the mount is read-only."""
    preferred = RUNS_DIR / run_id
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        probe = preferred / ".write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return preferred
    except OSError:
        fallback = Path(os.environ.get("TMPDIR", "/tmp")) / f"miglab-{run_id}"
        fallback.mkdir(parents=True, exist_ok=True)
        print(f"[runner] worktree run dir not writable; using {fallback}", flush=True)
        return fallback


def _write_report(report) -> Path:
    payload = report.to_dict()
    try:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        run_path = EVIDENCE_DIR / f"report-{report.run_id}.json"
        run_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                             encoding="utf-8")
        (EVIDENCE_DIR / "latest-report.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return run_path
    except OSError as exc:
        path = report.run_dir / f"report-{report.run_id}.json" \
            if getattr(report, "run_dir", None) else Path(f"report-{report.run_id}.json")
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                        encoding="utf-8")
        print(f"[runner] evidence dir unwritable ({exc!r}); report at {path}",
              flush=True)
        return path


def _print_summary(report, report_path: Path) -> None:
    print("\n" + "=" * 78, flush=True)
    print(f"MIGRATION LAB REPORT run={report.run_id} "
          f"passed={report.passed} -> {report_path}", flush=True)
    print("=" * 78, flush=True)
    for check in report.checks:
        mark = "PASS" if check["ok"] else "FAIL"
        print(f"[{mark}] {check['id']} :: {check['name']}", flush=True)
        print(f"       {check['detail']}", flush=True)
    print("-" * 78, flush=True)
    print("Timeline anchors:", flush=True)
    for event in report.timeline:
        if event.get("event") in {
                "producer-start", "submit-ok", "submit-fail", "cutover",
                "fault-lost-reply", "victim-first-terminal",
                "retry-republish", "victim-retry-executed",
                "decision-claimed", "summary-dispatched",
                "summary-ok-output", "summary-error-output", "timeline-done"}:
            print(f"  {event.get('ts'):.3f} {event.get('event')} "
                  f"{json.dumps({k: v for k, v in event.items() if k not in ('ts','event')}, ensure_ascii=False)[:220]}",
                  flush=True)
    print("=" * 78, flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-backend Celery migration lab")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--timeout", type=float, default=150.0,
                        help="seconds to wait for the producer timeline")
    parser.add_argument("--worker-concurrency", type=int, default=6)
    parser.add_argument("--keep-redis", action="store_true",
                        help="do not stop locally spawned Redis (external endpoints unaffected)")
    parser.add_argument("--no-align-final", action="store_true")
    args = parser.parse_args(argv)

    run_id = args.run_id or ("lab-" + time.strftime("%Y%m%d-%H%M%S")
                             + "-" + __import__("uuid").uuid4().hex[:6])
    run_dir = _writable_run_dir(run_id)
    log_dir = run_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    # Resolve topology: fixture LAB_* endpoints or spawn a local pair.
    env = load_run_env(run_id=run_id, run_dir=run_dir)
    local_pair = None
    if not env.external:
        print("[runner] no LAB_*/MIGLAB_* endpoints; spawning local real Redis pair",
              flush=True)
        from migration_lab.redis_process import LocalRedisPair
        local_pair = LocalRedisPair(run_dir)
        old_ep, new_ep = local_pair.start()
        env = RunEnv(run_id=run_id, run_dir=run_dir, old=old_ep, new=new_ep,
                     broker=env.broker.__class__("broker", host=old_ep.host,
                                                 port=old_ep.port, db=12,
                                                 unix_socket=old_ep.unix_socket),
                     coord=env.coord.__class__("coord", host=new_ep.host,
                                                port=new_ep.port, db=12,
                                                unix_socket=new_ep.unix_socket),
                     external=False)

    # Export endpoint/env for every child process.
    child_env = os.environ.copy()
    child_env.update(env.as_child_env())
    child_env["PYTHONUNBUFFERED"] = "1"
    child_env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + child_env.get("PYTHONPATH", "")

    # Clean the dedicated exercise DBs so repeated runs are deterministic.
    for endpoint in (env.old, env.new, env.broker, env.coord):
        try:
            endpoint.client().flushdb()
        except Exception as exc:
            print(f"[runner] flushdb failed for {endpoint.name}: {exc!r}", flush=True)

    plan = build_plan(run_id)
    (run_dir / "plan.json").write_text(plan.to_json(), encoding="utf-8")

    processes: dict[str, subprocess.Popen] = {}
    log_paths = {
        "worker": log_dir / "worker.log",
        "reconciler": log_dir / "reconciler.log",
        "producer": log_dir / "producer.log",
    }
    report = None
    exit_code = 1
    try:
        worker_cmd = [
            sys.executable, "-m", "celery", "-A", "migration_lab.celery_app:app",
            "worker", "--pool=prefork", f"--concurrency={args.worker_concurrency}",
            "--loglevel=INFO", "--hostname=miglab-worker",
            "--without-gossip", "--without-mingle",
        ]
        processes["worker"] = _spawn(worker_cmd, log_paths["worker"],
                                     child_env, REPO_ROOT, "celery-worker")
        if not _wait_log_ready(log_paths["worker"], "ready.", 75.0):
            tail = ""
            if log_paths["worker"].exists():
                tail = "\n".join(log_paths["worker"].read_text(
                    encoding="utf-8", errors="replace").splitlines()[-40:])
            raise RuntimeError(f"Celery worker did not become ready; tail:\n{tail}")
        print("[runner] worker is ready", flush=True)

        processes["reconciler"] = _spawn(
            [sys.executable, "-m", "migration_lab.reconciler_main",
             "--run-id", run_id, "--max-seconds", str(int(args.timeout + 60))],
            log_paths["reconciler"], child_env, REPO_ROOT, "reconciler")
        time.sleep(0.5)

        processes["producer"] = _spawn(
            [sys.executable, "-m", "migration_lab.producer_main",
             "--run-id", run_id],
            log_paths["producer"], child_env, REPO_ROOT, "producer")

        coord = env.coord.client()
        timeline_key = S.timeline_done_key(run_id)
        deadline = time.time() + args.timeout
        while time.time() < deadline:
            if coord.exists(timeline_key):
                break
            if processes["producer"].poll() is not None:
                tail = log_paths["producer"].read_text(
                    encoding="utf-8", errors="replace")[-3000:] if log_paths["producer"].exists() else ""
                raise RuntimeError(f"producer exited early rc="
                                   f"{processes['producer'].returncode};\n{tail}")
            time.sleep(0.25)
        if not coord.exists(timeline_key):
            raise TimeoutError(f"timeline did not complete within {args.timeout}s")
        print("[runner] producer timeline done; settling for alignment", flush=True)
        time.sleep(2.0)

        align_stats = {"checked": 0, "identical": 0}
        if not args.no_align_final:
            align_stats = Reconciler(env).align_all()
            print(f"[runner] final alignment pass: {align_stats}", flush=True)
        time.sleep(0.5)

        report = verify(env, plan, align_stats, processes,
                       {k: str(v) for k, v in log_paths.items()})
        report.run_dir = run_dir
        report_path = _write_report(report)
        _print_summary(report, report_path)
        print("MIGLAB_REPORT_JSON=" + json.dumps(report.to_dict(), ensure_ascii=False),
              flush=True)
        exit_code = 0 if report.passed else 1
        print(f"[runner] REPORT_FILE={report_path}", flush=True)
    except Exception as exc:
        traceback.print_exc()
        from migration_lab.verify import Report
        report = Report(run_id)
        report.run_dir = run_dir
        report.check("runner.execution", "演练端到端执行无异常", False,
                     f"{type(exc).__name__}: {exc}")
        report.finished_at = time.time()
        report_path = _write_report(report)
        print(f"[runner] FATAL: {exc!r}; report={report_path}", flush=True)
        exit_code = 2
    finally:
        for name in ("producer", "reconciler", "worker"):
            _terminate(processes.get(name), name)
        try:
            env.coord.client().set(S.stop_key(run_id), "1", ex=60)
        except Exception:
            pass
        if local_pair is not None and not args.keep_redis:
            local_pair.stop()
        # Flush stdout so the fixture launcher captures everything.
        sys.stdout.flush()
        sys.stderr.flush()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
