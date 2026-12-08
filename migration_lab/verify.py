"""Independent acceptance verification for the migration drill.

Every criterion in the task prompt is evaluated from external observations:
real Redis INFO/keys, process liveness, the shared output ledger and the
event timeline.  The verifier is read-only against Redis except for the
final alignment repair performed by the runner before invocation.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from migration_lab import store as S
from migration_lab.endpoints import RunEnv
from migration_lab.plan import Plan, summary_task_id

WINDOW_MAX_SPAN_S = 30.0
EXTRA_WAIT_LIMIT_MS = 500.0


class Report:
    def __init__(self, run_id: str):
        self.run_id = run_id
        self.checks: list[dict] = []
        self.timeline: list[dict] = []
        self.metrics: dict = {}
        self.endpoints: dict = {}
        self.processes: dict = {}
        self.align: dict = {}
        self.started_at = time.time()
        self.finished_at = None

    def check(self, cid: str, name: str, ok: bool, detail: str,
              **metrics) -> bool:
        self.checks.append({"id": cid, "name": name, "ok": bool(ok),
                            "detail": detail, "metrics": metrics})
        return bool(ok)

    @property
    def passed(self) -> bool:
        return all(check["ok"] for check in self.checks)

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "passed": self.passed,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round((self.finished_at or time.time()) - self.started_at, 2),
            "checks": self.checks,
            "timeline": self.timeline,
            "metrics": self.metrics,
            "endpoints": self.endpoints,
            "processes": self.processes,
            "align": self.align,
        }


def _load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def verify(env: RunEnv, plan: Plan, align_stats: dict,
           processes: dict, log_paths: dict) -> Report:
    report = Report(env.run_id)
    rid = env.run_id
    old = env.old.client()
    new = env.new.client()
    coord = env.coord.client()

    # 1. Two real, distinct Redis servers --------------------------------
    try:
        old_info = old.info()
        new_info = new.info()
        old_ping = old.ping()
        new_ping = new.ping()
        distinct = (
            env.old.describe() != env.new.describe()
            or old_info.get("process_id") != new_info.get("process_id")
            or old_info.get("run_id") != new_info.get("run_id")
        )
        report.endpoints = {
            "old": {**env.old.describe(), "redis_version": old_info.get("redis_version"),
                    "process_id": old_info.get("process_id"), "run_id": old_info.get("run_id"),
                    "ping": old_ping},
            "new": {**env.new.describe(), "redis_version": new_info.get("redis_version"),
                    "process_id": new_info.get("process_id"), "run_id": new_info.get("run_id"),
                    "ping": new_ping},
        }
        report.check(
            "infra.two-real-redis", "两个真实 Redis 实例在线且互不相同",
            old_ping and new_ping and distinct,
            f"old redis {old_info.get('redis_version')} pid={old_info.get('process_id')} "
            f"@ {env.old.host}:{env.old.port or env.old.unix_socket}; "
            f"new redis {new_info.get('redis_version')} pid={new_info.get('process_id')} "
            f"@ {env.new.host}:{env.new.port or env.new.unix_socket}",
            old_version=old_info.get("redis_version"),
            new_version=new_info.get("redis_version"),
        )
    except Exception as exc:  # pragma: no cover
        report.check("infra.two-real-redis", "两个真实 Redis 实例在线且互不相同",
                     False, f"Redis inspection failed: {exc!r}")

    # 2. Independent producer + worker (+ reconciler) processes -----------
    proc_status = {}
    for name, proc in processes.items():
        alive = proc.poll() is None
        proc_status[name] = {"pid": proc.pid, "alive": alive,
                             "returncode": proc.returncode}
    report.processes = proc_status
    worker_log = Path(log_paths.get("worker", ""))
    worker_ready = False
    worker_tail = ""
    if worker_log.exists():
        text = worker_log.read_text(encoding="utf-8", errors="replace")
        worker_ready = bool(re.search(r"celery@[^\s]*\s+ready\.|ready\.\s*$",
                                      text, re.MULTILINE)) or " ready." in text
        worker_tail = "\n".join(text.splitlines()[-15:])
    hb_prod = coord.get(S.heartbeat_key(rid, "producer"))
    hb_rec = coord.get(S.heartbeat_key(rid, "reconciler"))
    report.check(
        "processes.independent-producer-worker",
        "独立生产端与 worker 进程持续工作",
        proc_status.get("worker", {}).get("alive") and worker_ready
        and proc_status.get("producer", {}).get("alive")
        and hb_prod is not None and hb_rec is not None,
        f"worker pid={proc_status.get('worker', {}).get('pid')} "
        f"alive={proc_status.get('worker', {}).get('alive')} ready_log={worker_ready}; "
        f"producer pid={proc_status.get('producer', {}).get('pid')} "
        f"alive={proc_status.get('producer', {}).get('alive')}; "
        f"heartbeats producer={hb_prod is not None} reconciler={hb_rec is not None}",
        worker_log_tail=worker_tail[-1200:],
    )

    # 3. Exactly 256 real member subtasks ---------------------------------
    all_members = plan.all_members
    tids = [m.tid for m in all_members]
    report.metrics["member_count"] = len(all_members)
    report.check(
        "plan.256-members", "256 个子任务（成功组 160 + 失败组 96）且成员 id 唯一",
        len(all_members) == 256 and len(set(tids)) == 256
        and len(plan.ok.members) == 160 and len(plan.fail.members) == 96,
        f"total={len(all_members)} unique={len(set(tids))} "
        f"ok={len(plan.ok.members)} fail={len(plan.fail.members)}",
    )

    # 4. Writes really straddled the cutover on both generations ----------
    counts = coord.hgetall(S.route_counts_key(rid)) or {}
    route_old = int(counts.get(b"old") or counts.get("old") or 0)
    route_new = int(counts.get(b"new") or counts.get("new") or 0)
    report.metrics["route_counts"] = {"old": route_old, "new": route_new}
    report.check(
        "migration.both-generations-written",
        "切换窗口内旧端与新端都有真实终态写入（写操作不中断）",
        route_old >= 1 and route_new >= 1,
        f"routed receipts old={route_old} new={route_new} "
        f"(gate flipped after {32} old routes; victim pinned old, bad member pinned new)",
        route_old=route_old, route_new=route_new,
    )

    # 5. Combined window: last completion + lost-reply retry + failure -----
    events = S.read_events(coord, rid)
    report.timeline = events
    by_name: dict[str, list[dict]] = {}
    for event in events:
        by_name.setdefault(event.get("event", ""), []).append(event)

    def event_ts(name, **match):
        for event in by_name.get(name, []):
            if all(event.get(k) == v for k, v in match.items()):
                return float(event.get("ts") or 0)
        return None

    victim = plan.ok.members[-1]
    bad = next(m for m in plan.fail.members if m.fail)
    victim_stored_hash = coord.hgetall(S.member_hash_key(rid, victim.tid)) or {}
    victim_stored_at = None
    raw_vsa = victim_stored_hash.get(b"stored_at") or victim_stored_hash.get("stored_at")
    if raw_vsa:
        victim_stored_at = float(raw_vsa)
    bad_hash = coord.hgetall(S.member_hash_key(rid, bad.tid)) or {}
    bad_stored_at = None
    raw_bsa = bad_hash.get(b"stored_at") or bad_hash.get("stored_at")
    if raw_bsa:
        bad_stored_at = float(raw_bsa)

    lost_ts = event_ts("fault-lost-reply", tid=victim.tid)
    retry_ts = event_ts("retry-republish", tid=victim.tid)
    cutover_ts = event_ts("cutover")
    retry_exec_events = [e for e in by_name.get("member-exec", [])
                         if e.get("tid") == victim.tid and int(e.get("attempt") or 0) >= 2]
    retry_exec_ts = float(retry_exec_events[0]["ts"]) if retry_exec_events else None

    anchors = {
        "last_success_member_terminal": victim_stored_at,
        "old_reply_lost": lost_ts,
        "retry_republished": retry_ts,
        "retry_executed": retry_exec_ts,
        "failure_group_report": bad_stored_at,
        "cutover": cutover_ts,
    }
    present = {k: v for k, v in anchors.items() if v is not None}
    span = (max(present.values()) - min(present.values())) if len(present) >= 2 else None
    report.metrics["window_anchors"] = anchors
    report.metrics["window_span_s"] = round(span, 3) if span is not None else None
    window_ok = (
        victim_stored_at is not None and lost_ts is not None
        and retry_ts is not None and bad_stored_at is not None
        and span is not None and span <= WINDOW_MAX_SPAN_S
        and retry_ts >= (lost_ts or 0) - 1.0
    )
    report.check(
        "window.combined-scenario",
        "同一窗口内：最后子任务完成、旧端回复丢失后重试、另一组失败上报",
        window_ok,
        f"anchors={ {k: (round(v, 3) if v else None) for k, v in anchors.items()} } "
        f"span={span:.3f}s (limit {WINDOW_MAX_SPAN_S}s); "
        f"retry after lost reply: {retry_ts is not None and lost_ts is not None and retry_ts >= lost_ts - 1}",
        window_span_s=round(span, 3) if span is not None else None,
    )

    # 6. Execution accounting: every member ran; victim ran twice ---------
    execs = coord.hgetall(S.execs_hash_key(rid)) or {}
    exec_map = { (k.decode() if isinstance(k, bytes) else k):
                 int(v) for k, v in execs.items() }
    victim_runs = exec_map.get(victim.tid, 0)
    members_with_exec = sum(1 for tid in tids if exec_map.get(tid, 0) >= 1)
    total_executions = sum(exec_map.values())
    report.metrics["execution"] = {
        "distinct_members_executed": members_with_exec,
        "victim_executions": victim_runs,
        "total_executions": total_executions,
    }
    report.check(
        "execution.256-members-and-victim-retry",
        "256 个成员都被真实 worker 执行；受害成员因重试执行 2 次",
        members_with_exec == 256 and victim_runs == 2 and total_executions == 257,
        f"distinct={members_with_exec}/256 victim_runs={victim_runs} "
        f"total_executions={total_executions} (256 + 1 retry)",
    )

    # 7. Success group: exactly one complete summary ----------------------
    ok_gid = plan.ok.gid
    fail_gid = plan.fail.gid
    ok_decision_raw = coord.get(S.decision_key(rid, ok_gid))
    ok_decision = json.loads(ok_decision_raw) if ok_decision_raw else None
    ok_runs = int(coord.get(S.summary_runs_key(rid, ok_gid)) or 0)
    ok_guard = coord.get(S.summary_exec_guard_key(rid, ok_gid))
    dispatched_events = [e for e in by_name.get("summary-dispatched", [])
                         if e.get("gid") == ok_gid]
    ok_outputs_redis = []
    for item in coord.lrange(S.outputs_key(rid), 0, -1) or []:
        ok_outputs_redis.append(json.loads(item))
    jsonl_rows = _load_jsonl(env.run_dir / "summaries.jsonl")
    ok_jsonl = [r for r in jsonl_rows if r.get("gid") == ok_gid]
    fail_jsonl = [r for r in jsonl_rows if r.get("gid") == fail_gid]

    ok_summary_tid = summary_task_id(ok_gid)
    ok_sum_old = S.parse_meta(old.get(S.meta_key(ok_summary_tid)))
    ok_sum_new = S.parse_meta(new.get(S.meta_key(ok_summary_tid)))

    expected_total = plan.ok.expected_total
    ok_values_match = bool(ok_decision and ok_decision.get("status") == "ok"
                           and ok_decision.get("total") == expected_total
                           and len(ok_decision.get("values", [])) == 160
                           and ok_decision["values"] == list(range(160)))
    ok_summary_result = ((ok_sum_new or ok_sum_old or {}).get("result") or {})
    summary_task_ok = (
        (ok_sum_new or {}).get("status") == "SUCCESS"
        and (ok_sum_old or {}).get("status") == "SUCCESS"
        and isinstance(ok_summary_result, dict)
        and ok_summary_result.get("total") == expected_total
        and ok_summary_result.get("count") == 160
    )
    ok_once = (ok_runs == 1 and ok_guard is not None
               and len(dispatched_events) == 1
               and len([r for r in ok_outputs_redis if r.get("gid") == ok_gid
                        and r.get("status") == "ok"]) == 1
               and len([r for r in ok_jsonl if r.get("status") == "ok"]) == 1)
    extra_wait_ok = None
    if ok_decision and ok_decision.get("last_terminal_at") and ok_decision.get("decided_at"):
        extra_wait_ok = (ok_decision["decided_at"] - ok_decision["last_terminal_at"]) * 1000
    report.metrics["ok_extra_wait_ms"] = round(extra_wait_ok, 2) if extra_wait_ok is not None else None
    report.check(
        "ok.summary-exactly-once-complete",
        "成功组只产生一次完整汇总且数值与 160 个真实回执一致",
        ok_values_match and summary_task_ok and ok_once
        and (extra_wait_ok is not None and extra_wait_ok < EXTRA_WAIT_LIMIT_MS),
        f"decision_status={(ok_decision or {}).get('status')} "
        f"total={(ok_decision or {}).get('total')} expected={expected_total}; "
        f"summary_task states old={(ok_sum_old or {}).get('status')} "
        f"new={(ok_sum_new or {}).get('status')} result_total={ok_summary_result.get('total') if isinstance(ok_summary_result, dict) else None}; "
        f"runs={ok_runs} dispatch_events={len(dispatched_events)} "
        f"redis_outputs_ok={len([r for r in ok_outputs_redis if r.get('gid') == ok_gid and r.get('status') == 'ok'])} "
        f"jsonl_ok={len([r for r in ok_jsonl if r.get('status') == 'ok'])} "
        f"extra_wait_ms={report.metrics['ok_extra_wait_ms']} (limit {EXTRA_WAIT_LIMIT_MS})",
        ok_runs=ok_runs, extra_wait_ms=report.metrics["ok_extra_wait_ms"],
    )

    # 8. Success receipts independently re-checked against real keys ------
    receipt_mismatches = []
    for member in plan.ok.members:
        mo = S.parse_meta(old.get(S.meta_key(member.tid)))
        mn = S.parse_meta(new.get(S.meta_key(member.tid)))
        meta = mn or mo
        if not meta or meta.get("status") != "SUCCESS" or S.decode_stored_value(meta) != member.value:
            receipt_mismatches.append(member.tid)
    report.check(
        "ok.receipts-match-manifest",
        "成功组每个成员的两端真实结果键与清单成员/状态/值核对一致",
        not receipt_mismatches,
        f"checked=160 mismatches={len(receipt_mismatches)} "
        f"{receipt_mismatches[:5]}",
        mismatches=len(receipt_mismatches),
    )

    # 9. Failure group: corresponding error, no success output -------------
    fail_decision_raw = coord.get(S.decision_key(rid, fail_gid))
    fail_decision = json.loads(fail_decision_raw) if fail_decision_raw else None
    fail_runs = int(coord.get(S.summary_runs_key(rid, fail_gid)) or 0)
    fail_summary_tid = summary_task_id(fail_gid)
    fail_sum_old = S.parse_meta(old.get(S.meta_key(fail_summary_tid)))
    fail_sum_new = S.parse_meta(new.get(S.meta_key(fail_summary_tid)))
    fail_err = (fail_decision or {}).get("error") or {}
    fail_meta_error = S.extract_error(fail_sum_new or fail_sum_old)
    error_text_ok = (
        fail_decision and fail_decision.get("status") == "error"
        and fail_err.get("tid") == bad.tid
        and fail_err.get("exc_type") == "ValueError"
        and "MIGLAB_INJECTED_FAILURE" in str(fail_err.get("exc_message", ""))
        and bad.tid in str(fail_err.get("exc_message", ""))
    )
    fail_summary_failure = (
        (fail_sum_new or {}).get("status") == "FAILURE"
        and (fail_sum_old or {}).get("status") == "FAILURE"
        and "MIGLAB_INJECTED_FAILURE" in str(fail_meta_error.get("exc_message", ""))
        and bad.tid in str(fail_meta_error.get("exc_message", ""))
    )
    fail_no_success = (
        len([r for r in fail_jsonl if r.get("status") == "ok"]) == 0
        and len([r for r in ok_outputs_redis if r.get("gid") == fail_gid and r.get("status") == "ok"]) == 0
        and (fail_sum_new or {}).get("status") != "SUCCESS"
        and (fail_sum_old or {}).get("status") != "SUCCESS"
    )
    fail_once = fail_runs == 1
    extra_wait_fail = None
    if fail_decision and fail_decision.get("last_terminal_at") and fail_decision.get("decided_at"):
        extra_wait_fail = (fail_decision["decided_at"] - fail_decision["last_terminal_at"]) * 1000
    report.metrics["fail_extra_wait_ms"] = round(extra_wait_fail, 2) if extra_wait_fail is not None else None
    report.check(
        "fail.error-and-no-success-output",
        "失败组显示对应错误（ValueError + 注入标记 + 成员 id）且没有任何成功汇总输出",
        error_text_ok and fail_summary_failure and fail_no_success and fail_once
        and (extra_wait_fail is None or extra_wait_fail < EXTRA_WAIT_LIMIT_MS),
        f"decision_error={fail_err.get('exc_type')}:{str(fail_err.get('exc_message',''))[:120]}; "
        f"summary_meta states old={(fail_sum_old or {}).get('status')} "
        f"new={(fail_sum_new or {}).get('status')} err={str(fail_meta_error.get('exc_message',''))[:120]}; "
        f"jsonl_rows_for_fail={len(fail_jsonl)} ok_rows=0; runs={fail_runs}",
        fail_runs=fail_runs,
        fail_extra_wait_ms=report.metrics["fail_extra_wait_ms"],
    )

    # 10. Alignment: all 256 actual result keys + terminal states on both ---
    aligned = 0
    byte_equal = 0
    state_mismatch = []
    missing_keys = []
    for member in all_members:
        key = S.meta_key(member.tid)
        ro = old.get(key)
        rn = new.get(key)
        if ro is None or rn is None:
            missing_keys.append(member.tid)
            continue
        if ro == rn:
            byte_equal += 1
        mo = S.parse_meta(ro)
        mn = S.parse_meta(rn)
        expected_state = "FAILURE" if member.fail else "SUCCESS"
        if (mo or {}).get("status") == expected_state and (mn or {}).get("status") == expected_state:
            aligned += 1
        else:
            state_mismatch.append((member.tid, (mo or {}).get("status"), (mn or {}).get("status")))
    # summary keys aligned too
    summary_aligned = True
    for gid in (ok_gid, fail_gid):
        key = S.meta_key(summary_task_id(gid))
        if old.get(key) != new.get(key) or old.get(key) is None:
            summary_aligned = False
    report.align = align_stats
    report.metrics["alignment"] = {
        "members_aligned": aligned, "members_byte_equal": byte_equal,
        "missing": len(missing_keys), "state_mismatches": len(state_mismatch),
        "summary_keys_aligned": summary_aligned,
    }
    report.check(
        "alignment.256-keys-and-terminal-states",
        "256 个子任务在两端 Redis 的实际结果键与终态完全对齐",
        aligned == 256 and byte_equal == 256 and not missing_keys
        and not state_mismatch and summary_aligned,
        f"aligned={aligned}/256 byte_equal={byte_equal}/256 "
        f"missing={len(missing_keys)} state_mismatches={state_mismatch[:5]} "
        f"summary_keys_aligned={summary_aligned}; aligner_stats={align_stats}",
        aligned=aligned, byte_equal=byte_equal,
    )

    # 11. Performance: extra aggregation wait under 500 ms -------------------
    waits = [w for w in (report.metrics.get("ok_extra_wait_ms"),
                         report.metrics.get("fail_extra_wait_ms")) if w is not None]
    max_wait = max(waits) if waits else None
    metrics_hash = coord.hgetall(S.metrics_key(rid)) or {}
    scan_max = metrics_hash.get(b"scan_ms_max") or metrics_hash.get("scan_ms_max")
    report.metrics["reconcile_scan_ms_max"] = float(scan_max) if scan_max else None
    report.check(
        "perf.extra-aggregation-wait-under-500ms",
        "跨端核对带来的额外汇总等待低于 500 毫秒",
        max_wait is not None and max_wait < EXTRA_WAIT_LIMIT_MS,
        f"extra_wait_ms ok={report.metrics.get('ok_extra_wait_ms')} "
        f"fail={report.metrics.get('fail_extra_wait_ms')} max={max_wait} "
        f"limit={EXTRA_WAIT_LIMIT_MS}; reconcile scan max="
        f"{report.metrics.get('reconcile_scan_ms_max')}ms (256-key pipeline)",
        max_extra_wait_ms=max_wait,
        scan_ms_max=report.metrics.get("reconcile_scan_ms_max"),
    )

    report.finished_at = time.time()
    return report
