#!/usr/bin/env python3
"""End-to-end acceptance harness for the online session-setting refresh.

Runs entirely inside the Linux lab fixture (strace + PostgreSQL available).

Steps:
  1. Start the HTTP service under `strace -ff -e trace=network,connect`.
  2. Sample pg_stat_activity in the background (per-generation backend counts,
     open transactions, total backends).
  3. Drive 32 concurrent readers with two lingering read transactions and two
     generation switches.
  4. Tear down and assert the acceptance contract.
"""
from __future__ import annotations

import csv
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ART = Path(os.environ.get("ARTIFACT_DIR", ROOT / "artifacts"))
ART.mkdir(parents=True, exist_ok=True)

POOL_SIZE = int(os.environ.get("POOL_SIZE", "8"))
MAX_OVERFLOW = int(os.environ.get("MAX_OVERFLOW", "8"))
REFRESH_OVERFLOW = int(os.environ.get("REFRESH_OVERFLOW", "4"))
POOL_CAP = POOL_SIZE + MAX_OVERFLOW
PEAK_LIMIT = POOL_CAP + REFRESH_OVERFLOW


def build_database_url() -> str:
    return (
        f"postgresql+psycopg://{os.environ['LAB_USER']}:{os.environ['LAB_PASSWORD']}"
        f"@{os.environ['LAB_OLD_HOST']}:{os.environ['LAB_OLD_PORT']}/{os.environ['LAB_DB']}"
    )


def start_service() -> tuple[subprocess.Popen, Path]:
    trace_dir = ART / "strace"
    trace_dir.mkdir(exist_ok=True)
    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    env = os.environ | {
        "DATABASE_URL": build_database_url(),
        "POOL_SIZE": str(POOL_SIZE),
        "MAX_OVERFLOW": str(MAX_OVERFLOW),
        "REFRESH_OVERFLOW": str(REFRESH_OVERFLOW),
        "HTTP_PORT": "8080",
        "PYTHONPATH": (
            f"{ROOT}{os.pathsep}{existing_pythonpath}"
            if existing_pythonpath
            else str(ROOT)
        ),
    }
    # -ff splits per thread; connect() captures new TCP backend establishment.
    argv = [
        "strace", "-ff", "-yy",
        "-e", "trace=network,connect",
        "-o", str(trace_dir / "trace"),
        sys.executable, "-m", "app.main",
    ]
    log = open(ART / "service.log", "w")
    proc = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
    return proc, trace_dir


def wait_health(timeout: float = 20.0) -> dict:
    import urllib.request

    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(
                "http://127.0.0.1:8080/health", timeout=2
            ) as resp:
                return json.loads(resp.read())
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(0.25)
    raise RuntimeError(f"service never became healthy: {last}")


def get_service_pid() -> int:
    import urllib.request

    with urllib.request.urlopen("http://127.0.0.1:8080/pid", timeout=5) as resp:
        return int(json.loads(resp.read())["pid"])


def start_sampler() -> tuple[subprocess.Popen, Path]:
    out = ART / "backend_samples.csv"
    out.unlink(missing_ok=True)
    proc = subprocess.Popen(
        ["bash", str(ROOT / "scripts/pg_backend_sampler.sh"), "0.1",
         "dynengine", str(out)],
        env=os.environ, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,  # own process group for clean teardown
    )
    # Confirm the sampler emits rows before load starts.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if out.exists() and out.read_text().count("\n") > 1:
            break
        time.sleep(0.1)
    return proc, out


def analyze(samples: Path, load_result: Path, expected_pid: int) -> dict:
    peak_total = 0
    peak_row = None
    per_gen_peak = {"gen1": 0, "gen2": 0, "gen3": 0}
    lingering_open = 0
    with open(samples) as fh:
        for row in csv.DictReader(fh):
            total = int(row["total"] or 0)
            if total > peak_total:
                peak_total, peak_row = total, row
            for key in per_gen_peak:
                per_gen_peak[key] = max(per_gen_peak[key], int(row[key] or 0))
            lingering_open = max(lingering_open, int(row["open_xacts"] or 0))

    data = json.loads(load_result.read_text())
    summary = data["summary"]

    # Compare the service's own Python PID before vs after the load/switches
    # (the harness PID is the strace wrapper, so it must not be used here).
    try:
        pid_after = get_service_pid()
        pid_unchanged = pid_after == expected_pid
    except Exception:  # noqa: BLE001
        pid_after, pid_unchanged = None, False

    # strace: count TCP connect() attempts to the PostgreSQL port. These map
    # 1:1 to new physical backends (pool growth or post-invalidation recreation).
    pg_port = os.environ.get("LAB_OLD_PORT", "5432")
    connect_events = 0
    trace_dir = ART / "strace"
    for trace in trace_dir.glob("trace.*"):
        for line in trace.read_text(errors="ignore").splitlines():
            if (
                "connect(" in line
                and "AF_INET" in line
                and f"htons({pg_port})" in line
            ):
                connect_events += 1

    checks = {
        "service_pid": pid_after,
        "service_pid_before": expected_pid,
        "service_pid_unchanged": pid_unchanged,
        "no_wrong_default": not summary["wrong_default"],
        "no_hard_errors": not summary["hard_errors"],
        "backpressure_retries": summary["backpressure_retries"],
        "old_sessions_drained": summary.get("old_sessions_drained", False),
        "two_switches_ok": [s.get("status") for s in summary["switches"]]
        == ["ok", "ok"],
        "peak_backends": peak_total,
        "peak_limit": PEAK_LIMIT,
        "peak_within_cap_plus_4": peak_total <= PEAK_LIMIT,
        "per_generation_peak": per_gen_peak,
        "max_open_old_xacts_observed": lingering_open,
        "strace_connect_events": connect_events,
        "read_tally": summary["by_generation"],
    }
    checks["accepted"] = all(
        (
            checks["service_pid_unchanged"],
            checks["no_wrong_default"],
            checks["no_hard_errors"],
            checks["old_sessions_drained"],
            checks["two_switches_ok"],
            checks["peak_within_cap_plus_4"],
        )
    )
    return checks


def main() -> int:
    proc, trace_dir = start_service()
    sampler = None
    try:
        wait_health()
        # The service's own Python PID (not the strace wrapper PID).
        expected_pid = get_service_pid()
        sampler, samples = start_sampler()
        time.sleep(0.5)

        load_out = ART / "load-result.json"
        driver = subprocess.run(
            [sys.executable, str(ROOT / "tests/load_driver.py"),
             "--base", "http://127.0.0.1:8080",
             "--duration", "2.0", "--out", str(load_out)],
            cwd=ROOT,
        )
        time.sleep(1.0)

        # Final server-side view: old sessions must have drained to zero.
        final = subprocess.run(
            ["bash", str(ROOT / "scripts/observe_pg.sh"), "dynengine"],
            env=os.environ, capture_output=True, text=True,
        )
        (ART / "final_pg_view.txt").write_text(final.stdout + final.stderr)

        checks = analyze(samples, load_out, expected_pid)
        checks["driver_exit_code"] = driver.returncode
        checks["accepted"] &= driver.returncode == 0
        (ART / "acceptance.json").write_text(json.dumps(checks, indent=2))
        print(json.dumps(checks, indent=2))
        return 0 if checks["accepted"] else 2
    finally:
        if sampler:
            os.killpg(os.getpgid(sampler.pid), signal.SIGTERM)
            try:
                sampler.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(sampler.pid), signal.SIGKILL)
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
