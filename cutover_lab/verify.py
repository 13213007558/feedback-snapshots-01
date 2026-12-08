"""End-to-end acceptance orchestration for the cursor handoff exercise.

Topologies
----------
* ``--mode solo`` (default): one Linux client container runs three real OS
  processes (writer / export-aggregator / verifier).  This is the fast,
  self-contained check used during development and as a fallback.
* ``--role auto`` under ``lab.py --peers 3``: LAB_PEER selects one of three
  independent client containers:
    peer 0 -> writer      (continuous writes + cutover migration)
    peer 1 -> export      (snapshot keepers, SQLAlchemy SS cursors, reload,
                           late-client resumes)
    peer 2 -> verifier    (sequence audits, invalid-token matrix, memory)

All coordination goes through JSON/flag files in the shared worktree
runtime directory (``/work/cutover_lab/.runtime/<LAB_EXPERIMENT>``).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .audit import audit_artifacts
from .config import LabConfig, load_config, WORKSPACE_DIR
from .negative import run_negative_suite
from .tokens import decode_token
from .views import binding_from_record, load_view_record, wait_for_file
from .workload import run_writer_cutover

PYTHON = sys.executable or "/opt/feedback-venv/bin/python"


# ---------------------------------------------------------------------------
# subprocess helpers
# ---------------------------------------------------------------------------

def _worker_cmd(cfg: LabConfig, *args: str) -> list[str]:
    return [PYTHON, "-m", "cutover_lab.worker", "--runtime", str(cfg.runtime_dir), *args]


def _run_worker(cfg: LabConfig, name: str, *args: str, timeout: float = 150.0) -> subprocess.CompletedProcess:
    log_path = cfg.runtime_dir / "logs" / f"worker-{name}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = _worker_cmd(cfg, *args)
    with log_path.open("w", encoding="utf-8") as log_f:
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(WORKSPACE_DIR),
                env=os.environ.copy(),
                stdout=log_f,
                stderr=subprocess.STDOUT,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            log_f.write(f"\nTIMEOUT after {timeout}s: {' '.join(cmd)}\n")
            proc = subprocess.CompletedProcess(cmd, 124, stdout="", stderr="timeout")
    return proc


def _spawn_keeper(cfg: LabConfig, name: str, *args: str) -> subprocess.Popen:
    log_path = cfg.runtime_dir / "logs" / f"keeper-{name}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_f = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        _worker_cmd(cfg, "keeper", *args),
        cwd=str(WORKSPACE_DIR),
        env=os.environ.copy(),
        stdout=log_f,
        stderr=subprocess.STDOUT,
    )
    proc._log_file = log_f  # type: ignore[attr-defined]
    return proc


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Role: writer (peer 0)
# ---------------------------------------------------------------------------

def role_writer(cfg: LabConfig) -> int:
    report = run_writer_cutover(cfg, log=print)
    return 0 if report.get("ok") else 1


# ---------------------------------------------------------------------------
# Role: export / aggregator (peer 1)
# ---------------------------------------------------------------------------

def role_export(cfg: LabConfig) -> int:
    cfg.ensure_dirs()
    reports_dir = cfg.runtime_dir / "reports"
    parts_dir = cfg.runtime_dir / "parts"
    tokens_dir = cfg.runtime_dir / "tokens"
    for directory in (reports_dir, parts_dir, tokens_dir, cfg.runtime_dir / "logs"):
        directory.mkdir(parents=True, exist_ok=True)

    if not wait_for_file(cfg.flag("boot.flag"), timeout=120):
        print("[export] FATAL boot.flag never appeared", flush=True)
        return 2
    print("[export] boot visible; starting snapshot keepers", flush=True)

    stop_flag = cfg.flag("stop-keepers.flag")
    if stop_flag.exists():
        stop_flag.unlink()

    keeper_old = _spawn_keeper(
        cfg,
        "old",
        "--dsn", "old",
        "--views", "V0,V1,V2",
        "--stagger", "6",
        "--stop-flag", str(stop_flag),
        "--max-seconds", "210",
    )
    keeper_new = _spawn_keeper(
        cfg,
        "new",
        "--dsn", "new",
        "--views", "V3",
        "--wait-flag", str(cfg.flag("cutover.flag")),
        "--wait-timeout", "120",
        "--stop-flag", str(stop_flag),
        "--max-seconds", "210",
    )
    job_status: dict[str, Any] = {}
    try:
        if not wait_for_file(cfg.view_file("V0"), timeout=40):
            print("[export] FATAL V0 view missing", flush=True)
            return 2
        if not wait_for_file(cfg.view_file("V1"), timeout=40):
            print("[export] FATAL V1 view missing", flush=True)
            return 2

        # V0: one long-lived SQLAlchemy server-side cursor that stays open
        # across the write cutover while throttled batches drain the view.
        v0_log = (cfg.runtime_dir / "logs" / "export-v0-live.log").open("w", encoding="utf-8")
        v0_proc = subprocess.Popen(
            _worker_cmd(
                cfg,
                "export",
                "--view", "V0",
                "--out", str(parts_dir / "v0_live.jsonl"),
                "--report", str(reports_dir / "v0_live.json"),
                "--heartbeat", str(cfg.runtime_dir / "v0_heartbeat.json"),
                "--batch", "256",
                "--throttle", "0.35",
            ),
            cwd=str(WORKSPACE_DIR),
            env=os.environ.copy(),
            stdout=v0_log,
            stderr=subprocess.STDOUT,
        )

        # V1: a full fast export of the earliest seeded view.
        proc = _run_worker(
            cfg, "v1",
            "export", "--view", "V1",
            "--out", str(parts_dir / "v1.jsonl"),
            "--tokens-out", str(tokens_dir / "v1_chain.jsonl"),
            "--token-out", str(tokens_dir / "v1_final.token"),
            "--report", str(reports_dir / "v1.json"),
            "--batch", "512",
        )
        job_status["v1"] = proc.returncode
        print(f"[export] V1 full export rc={proc.returncode}", flush=True)
        if proc.returncode != 0:
            print((cfg.runtime_dir / "logs" / "worker-v1.log").read_text(errors="replace")[-2000:])

        if not wait_for_file(cfg.view_file("V2"), timeout=40):
            print("[export] FATAL V2 view missing", flush=True)
            return 2

        # V2 part 1: the in-flight cursor reads its first segment, then the
        # aggregator process exits (graceful reload simulation).
        proc = _run_worker(
            cfg, "v2-part1",
            "export", "--view", "V2",
            "--out", str(parts_dir / "v2_part1.jsonl"),
            "--tokens-out", str(tokens_dir / "v2_chain.jsonl"),
            "--token-out", str(tokens_dir / "v2_mid.token"),
            "--report", str(reports_dir / "v2_part1.json"),
            "--max-rows", "4000",
            "--batch", "512",
        )
        job_status["v2_part1"] = proc.returncode
        print(f"[export] V2 part1 (pre-reload) rc={proc.returncode}", flush=True)

        # Align the reload continuation with the cutover barrier.
        if not wait_for_file(cfg.flag("cutover.flag"), timeout=120):
            print("[export] FATAL cutover flag missing", flush=True)
            return 2
        print("[export] cutover barrier observed; reloading old-view stream", flush=True)
        time.sleep(1.0)

        # V2 part 2: a brand-new process validates the signed position,
        # re-attaches V2's pinned snapshot and keyset-continues the remainder.
        proc = _run_worker(
            cfg, "v2-part2-reload",
            "export",
            "--resume-token", str(tokens_dir / "v2_mid.token"),
            "--target", "old",
            "--out", str(parts_dir / "v2_part2.jsonl"),
            "--tokens-out", str(tokens_dir / "v2_resume_chain.jsonl"),
            "--token-out", str(tokens_dir / "v2_final.token"),
            "--report", str(reports_dir / "v2_part2.json"),
            "--batch", "512",
        )
        job_status["v2_part2"] = proc.returncode
        print(f"[export] V2 part2 (post-reload resume) rc={proc.returncode}", flush=True)
        if proc.returncode != 0:
            print((cfg.runtime_dir / "logs" / "worker-v2-part2-reload.log").read_text(errors="replace")[-2000:])

        # A late external client replays an EARLIER token from the V2 chain.
        chain_file = tokens_dir / "v2_chain.jsonl"
        c1_token = tokens_dir / "v2_client_c1.token"
        if chain_file.is_file():
            chain_lines = [line for line in chain_file.read_text().splitlines() if line.strip()]
            if len(chain_lines) >= 3:
                third = json.loads(chain_lines[2])
                c1_token.write_text(third["token"], encoding="utf-8")
                proc = _run_worker(
                    cfg, "v2-client-c1",
                    "export",
                    "--resume-token", str(c1_token),
                    "--target", "old",
                    "--out", str(parts_dir / "v2_client_c1.jsonl"),
                    "--report", str(reports_dir / "v2_client_c1.json"),
                    "--batch", "512",
                )
                job_status["v2_client_c1"] = proc.returncode
                print(f"[export] V2 late client C1 suffix rc={proc.returncode}", flush=True)

        # V3: new-generation view on the NEW database after cutover.
        if not wait_for_file(cfg.view_file("V3"), timeout=60):
            print("[export] FATAL V3 view missing", flush=True)
            return 2
        proc = _run_worker(
            cfg, "v3",
            "export", "--view", "V3",
            "--out", str(parts_dir / "v3.jsonl"),
            "--tokens-out", str(tokens_dir / "v3_chain.jsonl"),
            "--token-out", str(tokens_dir / "v3_final.token"),
            "--report", str(reports_dir / "v3.json"),
            "--batch", "512",
        )
        job_status["v3"] = proc.returncode
        print(f"[export] V3 new-generation full export rc={proc.returncode}", flush=True)

        v3_chain = tokens_dir / "v3_chain.jsonl"
        v3_mid = tokens_dir / "v3_mid_resume.token"
        if v3_chain.is_file():
            lines = [line for line in v3_chain.read_text().splitlines() if line.strip()]
            if lines:
                mid = json.loads(lines[len(lines) // 2])
                v3_mid.write_text(mid["token"], encoding="utf-8")
                proc = _run_worker(
                    cfg, "v3-resume",
                    "export",
                    "--resume-token", str(v3_mid),
                    "--target", "new",
                    "--out", str(parts_dir / "v3_resume.jsonl"),
                    "--report", str(reports_dir / "v3_resume.json"),
                    "--batch", "512",
                )
                job_status["v3_resume"] = proc.returncode
                print(f"[export] V3 mid-token resume rc={proc.returncode}", flush=True)

        try:
            v0_rc = v0_proc.wait(timeout=120)
        except subprocess.TimeoutExpired:
            v0_proc.kill()
            v0_rc = 124
        v0_log.close()
        job_status["v0_live"] = v0_rc
        print(f"[export] V0 long-lived cursor drain rc={v0_rc}", flush=True)

        summary = {"ok": all(rc == 0 for rc in job_status.values()), "jobs": job_status, "ts": time.time()}
        _atomic_json(cfg.runtime_dir / "export_summary.json", summary)
        cfg.flag("export_done.flag").write_text(json.dumps(summary), encoding="utf-8")
        print(f"[export] export_done summary={json.dumps(summary)}", flush=True)

        # Keep the pinned snapshots alive until the verifier's oracle reads
        # and negative suite finish, then release the keepers.
        if not wait_for_file(cfg.flag("verdict.flag"), timeout=180):
            print("[export] WARNING verdict flag timeout; releasing keepers", flush=True)
        stop_flag.write_text("stop", encoding="utf-8")
        for name, proc in (("keeper-old", keeper_old), ("keeper-new", keeper_new)):
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
            log_file = getattr(proc, "_log_file", None)
            if log_file is not None:
                log_file.close()
            print(f"[export] {name} exited rc={proc.returncode}", flush=True)
        return 0 if summary["ok"] else 1
    finally:
        for proc in (keeper_old, keeper_new):
            if proc.poll() is None:
                proc.kill()


def _atomic_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Role: verifier (peer 2)
# ---------------------------------------------------------------------------

def _check(checks: list[dict[str, Any]], check_id: str, desc: str, ok: bool, detail: Any = "") -> bool:
    checks.append({"id": check_id, "desc": desc, "ok": bool(ok), "detail": detail})
    print(f"[verdict] {'PASS' if ok else 'FAIL'} {check_id}: {desc} {json.dumps(detail, ensure_ascii=False)[:500]}", flush=True)
    return bool(ok)


def role_verifier(cfg: LabConfig) -> int:
    cfg.ensure_dirs()
    if not wait_for_file(cfg.flag("export_done.flag"), timeout=200):
        print("[verifier] FATAL export_done never appeared", flush=True)
        return 2
    if not wait_for_file(cfg.runtime_dir / "writer_report.json", timeout=60):
        print("[verifier] FATAL writer_report missing", flush=True)
        return 2

    checks: list[dict[str, Any]] = []
    audits: list[dict[str, Any]] = []
    writer_report = _read_json(cfg.runtime_dir / "writer_report.json")
    export_summary = _read_json(cfg.runtime_dir / "export_summary.json")

    # --- writer / cutover checks -----------------------------------------
    _check(
        checks, "W1", "old-generation write phase had zero errors",
        writer_report["old_phase"]["error_count"] == 0,
        {"inserted": writer_report["old_phase"]["inserted_rows"], "deleted": writer_report["old_phase"]["deleted_rows"]},
    )
    _check(
        checks, "W2", "writes after cutover keep succeeding on NEW (>=500 rows, zero errors)",
        writer_report.get("post_cutover_writes_succeeded") is True
        and writer_report["new_phase"]["inserted_rows"] >= 500
        and writer_report["new_phase"]["error_count"] == 0,
        {"inserted": writer_report["new_phase"]["inserted_rows"], "batches": writer_report["new_phase"]["insert_batches"]},
    )
    migration = writer_report["migration"]
    _check(
        checks, "W3", "cutover migration copied a consistent matching view OLD->NEW",
        migration["old_fingerprint"] == migration["new_fingerprint"]
        and migration["copied_rows"] == migration["new_count"] == migration["old_count"],
        {"copied": migration["copied_rows"], "fp_match": migration["old_fingerprint"] == migration["new_fingerprint"]},
    )
    _check(
        checks, "W4", "all export jobs exited cleanly",
        export_summary.get("ok") is True, export_summary.get("jobs"),
    )

    # --- sequence audits against pinned oracle views ----------------------
    parts = cfg.runtime_dir / "parts"
    tokens = cfg.runtime_dir / "tokens"

    def binding_for(view_id: str):
        return binding_from_record(load_view_record(cfg, view_id))

    audit_specs = [
        ("A0", "V0 long-lived OLD cursor drained across cutover", "V0", [parts / "v0_live.jsonl"], None),
        ("A1", "V1 full early OLD view export", "V1", [parts / "v1.jsonl"], None),
        ("A2", "V2 logical stream = pre-reload segment + reload continuation", "V2",
         [parts / "v2_part1.jsonl", parts / "v2_part2.jsonl"], None),
        ("A4", "V3 full NEW-generation view export", "V3", [parts / "v3.jsonl"], None),
    ]
    for check_id, label, view_id, paths, boundary in audit_specs:
        if all(p.is_file() for p in paths):
            result = audit_artifacts(cfg, binding_for(view_id), paths, resume_after=boundary, label=label)
            audits.append(result)
            _check(
                checks, check_id, label, result["ok"],
                {k: result[k] for k in (
                    "oracle_rows", "artifact_rows", "duplicate_count", "mismatches",
                    "extra_oracle_rows", "extra_artifact_rows", "oracle_sha256", "artifact_sha256")},
            )
        else:
            _check(checks, check_id, label, False, {"missing": [str(p) for p in paths if not p.is_file()]})

    # V2 late-client suffix from an earlier chain token.
    c1_token_file = tokens / "v2_client_c1.token"
    if c1_token_file.is_file() and (parts / "v2_client_c1.jsonl").is_file():
        cont = decode_token(c1_token_file.read_text(encoding="utf-8").strip(), cfg.token_secret)
        boundary = cont.boundary()
        result = audit_artifacts(
            cfg, binding_for("V2"), [parts / "v2_client_c1.jsonl"],
            resume_after=boundary, label="V2 late client C1 suffix",
        )
        audits.append(result)
        _check(checks, "A3", "late client resume from earlier V2 position is exact suffix (zero dup/gap)",
               result["ok"], {"boundary": list(boundary) if boundary else None,
                               "rows": result["artifact_rows"], "dup": result["duplicate_count"]})
    else:
        _check(checks, "A3", "late client C1 artifacts present", False, "missing token or part")

    # V3 mid-token resume suffix.
    v3_mid = tokens / "v3_mid_resume.token"
    if v3_mid.is_file() and (parts / "v3_resume.jsonl").is_file():
        cont = decode_token(v3_mid.read_text(encoding="utf-8").strip(), cfg.token_secret)
        boundary = cont.boundary()
        result = audit_artifacts(
            cfg, binding_for("V3"), [parts / "v3_resume.jsonl"],
            resume_after=boundary, label="V3 mid-token resume suffix",
        )
        audits.append(result)
        _check(checks, "A5", "NEW-view mid-token resume is exact suffix",
               result["ok"], {"boundary": list(boundary) if boundary else None, "rows": result["artifact_rows"]})
    else:
        _check(checks, "A5", "V3 resume artifacts present", False, "missing")

    # Boundary continuity: part1's last key must equal the handed token.
    mid_token = tokens / "v2_mid.token"
    part1_report = cfg.runtime_dir / "reports" / "v2_part1.json"
    if mid_token.is_file() and part1_report.is_file():
        cont = decode_token(mid_token.read_text(encoding="utf-8").strip(), cfg.token_secret)
        report = _read_json(part1_report)
        continuity = cont.boundary() == tuple(report["last_key"]) and cont.rows_delivered == report["rows_written"]
        _check(checks, "B1", "reload token boundary equals last delivered V2 part1 key/count",
               continuity, {"token_boundary": list(cont.boundary() or []), "report_last": report["last_key"],
                            "token_rows": cont.rows_delivered, "report_rows": report["rows_written"]})
    else:
        _check(checks, "B1", "V2 mid token + part1 report present", False, "missing")

    # --- invalid token matrix + collision demo ----------------------------
    neg = run_negative_suite(cfg, collision_token_path=str(mid_token) if mid_token.is_file() else None, log=print)
    for case in neg["cases"]:
        _check(checks, "N-" + case["case"], f"invalid position classified: {case['case']}",
               case["pass"], {"expected": case["expected"], "actual": case["actual"]})
    collision = neg.get("collision_demo") or {}
    _check(
        checks, "N7",
        "same pagination tuple collides across DBs but old token is rejected on NEW",
        bool(collision.get("same_tuple_queried_on_new")) and collision.get("guard_rejects_old_token_on_new") is True,
        {k: collision.get(k) for k in ("boundary", "new_rows_after_boundary", "guard_reason", "new_count")},
    )

    # --- cursor name / generation isolation ------------------------------
    cursor_records: list[dict[str, Any]] = []
    for report_file in sorted((cfg.runtime_dir / "reports").glob("*.json")):
        try:
            report = _read_json(report_file)
        except Exception:  # noqa: BLE001
            continue
        for cursor in report.get("cursors", []):
            cursor_records.append({"report": report_file.stem, **cursor})
    names = [c["physical_cursor_name"] for c in cursor_records if c.get("physical_cursor_name")]
    unique_names = len(set(names)) == len(names)
    old_names = {c["physical_cursor_name"] for c in cursor_records if c.get("generation") == "old"}
    new_names = {c["physical_cursor_name"] for c in cursor_records if c.get("generation") == "new"}
    isolation = unique_names and not (old_names & new_names) and len(cursor_records) >= 6
    _check(
        checks, "C1",
        "every SQLAlchemy server cursor has a unique name; old/new generations never share a cursor",
        isolation,
        {"cursor_count": len(cursor_records), "unique_names": len(set(names)),
         "old_cursors": sorted(old_names), "new_cursors": sorted(new_names)},
    )
    ss_types = {c.get("driver_cursor_type") for c in cursor_records}
    _check(checks, "C2", "streaming actually used PostgreSQL server-side cursors (psycopg ServerCursor)",
           any("ServerCursor" in (t or "") for t in ss_types), {"driver_types": sorted(t for t in ss_types if t)})

    # --- per-stream memory bound (dedicated 100k-row stream) -------------
    mem_proc = _run_worker(cfg, "memprobe", "memprobe", "--rows", str(cfg.memprobe_rows), "--batch", "512", timeout=120)
    mem_report_path = cfg.runtime_dir / "memprobe_report.json"
    mem_ok = False
    mem_detail: dict[str, Any] = {}
    if mem_report_path.is_file():
        mem_report = _read_json(mem_report_path)
        mem_detail = mem_report.get("memory", {})
        mem_ok = mem_report.get("ok") is True and mem_detail.get("traced_peak_mib", 999) <= 12.0
    _check(checks, "M1", "single export stream extra memory <= 12 MiB (100k-row probe)",
           mem_ok and mem_proc.returncode == 0, mem_detail)

    # Also surface the per-flagship-stream memory numbers.
    stream_mem = []
    for report_file in sorted((cfg.runtime_dir / "reports").glob("*.json")):
        try:
            report = _read_json(report_file)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(report.get("memory"), dict):
            stream_mem.append({"report": report_file.stem, **report["memory"]})
    over = [m for m in stream_mem if m.get("traced_peak_mib", 0) > 12.0]
    _check(checks, "M2", "all scenario export streams stay under 12 MiB traced peak",
           not over and bool(stream_mem), {"streams": len(stream_mem),
                                           "max_peak_mib": max((m.get("traced_peak_mib", 0) for m in stream_mem), default=0)})

    verdict = {
        "ok": all(c["ok"] for c in checks),
        "ts": time.time(),
        "checks": checks,
        "audits": audits,
        "cursor_records": cursor_records,
        "stream_memory": stream_mem,
        "collision_demo": collision,
    }
    _atomic_json(cfg.runtime_dir / "verdict.json", verdict)
    cfg.flag("verdict.flag").write_text(
        json.dumps({"ok": verdict["ok"]}, ensure_ascii=False), encoding="utf-8"
    )

    print("\n================ CUTOVER ACCEPTANCE REPORT ================", flush=True)
    passed = sum(1 for c in checks if c["ok"])
    print(f"CHECKS {passed}/{len(checks)} passed", flush=True)
    for check in checks:
        print(f"  [{'PASS' if check['ok'] else 'FAIL'}] {check['id']} {check['desc']}", flush=True)
    print("===========================================================", flush=True)
    print("ACCEPTANCE_RESULT " + ("PASS" if verdict["ok"] else "FAIL"), flush=True)
    return 0 if verdict["ok"] else 1


# ---------------------------------------------------------------------------
# Solo multi-process topology (one container, three role processes)
# ---------------------------------------------------------------------------

def run_solo(cfg: LabConfig) -> int:
    cfg.ensure_dirs()
    logs_dir = cfg.runtime_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    roles = ("writer", "export", "verifier")
    procs: list[tuple[str, subprocess.Popen, Any]] = []
    for role in roles:
        log_f = (logs_dir / f"role-{role}.log").open("w", encoding="utf-8")
        proc = subprocess.Popen(
            [PYTHON, "-m", "cutover_lab.verify", "--role", role,
             "--runtime", str(cfg.runtime_dir)],
            cwd=str(WORKSPACE_DIR),
            env=os.environ.copy(),
            stdout=log_f,
            stderr=subprocess.STDOUT,
        )
        procs.append((role, proc, log_f))
        print(f"[solo] started role {role} pid={proc.pid}", flush=True)

    deadline = time.monotonic() + 225
    rc_by_role: dict[str, int] = {}
    for role, proc, log_f in procs:
        remaining = max(5.0, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = 124
        log_f.close()
        rc_by_role[role] = rc
        print(f"[solo] role {role} exit={rc}", flush=True)

    verdict_log = logs_dir / "role-verifier.log"
    if verdict_log.is_file():
        print(verdict_log.read_text(encoding="utf-8", errors="replace"))
    if rc_by_role.get("verifier") not in (0, None):
        for role in ("writer", "export"):
            log_path = logs_dir / f"role-{role}.log"
            if log_path.is_file():
                print(f"\n----- tail of role-{role} log -----", flush=True)
                print("\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-40:]), flush=True)
    _atomic_json(cfg.runtime_dir / "solo_roles.json", {"returncodes": rc_by_role, "ts": time.time()})
    return rc_by_role.get("verifier", 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cutover_lab.verify")
    parser.add_argument("--runtime", default=None)
    parser.add_argument("--mode", choices=["solo", "peers"], default="solo")
    parser.add_argument("--role", choices=["auto", "writer", "export", "verifier"], default=None)
    args = parser.parse_args(argv)

    cfg = load_config(args.runtime)

    if args.role == "auto":
        peer = int(os.environ.get("LAB_PEER", "0"))
        role_map = {0: role_writer, 1: role_export, 2: role_verifier}
        if peer not in role_map:
            print(f"[verify] LAB_PEER={peer} has no role (use --peers 3)", flush=True)
            return 2
        return role_map[peer](cfg)
    if args.role in ("writer", "export", "verifier"):
        return {"writer": role_writer, "export": role_export, "verifier": role_verifier}[args.role](cfg)
    if args.mode == "peers":
        # Convenience: behave like --role auto inside a peer container.
        return main(["--role", "auto", "--runtime", str(cfg.runtime_dir)])
    return run_solo(cfg)


if __name__ == "__main__":
    sys.exit(main())
