"""Acceptance evaluator for a T27 drill run.

Used both by ``drill.py`` at the end of a live run and by an independent
reviewer via ``python -m cutover_t27.verify <run_dir>``. Every clause from the
task prompt is mapped to a check over the archived evidence.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def check(cid: str, title: str, ok: bool, detail: str, core: bool = True) -> dict:
    return {"id": cid, "title": title, "pass": bool(ok),
            "core": core, "detail": detail}


def evaluate_report(report: dict[str, Any],
                    deliveries: list[dict[str, Any]] | None = None) -> list[dict]:
    deliveries = deliveries if deliveries is not None else report.get(
        "_deliveries", [])
    checks: list[dict] = []
    counts = report.get("counts", {})
    cfg_expected = set(report.get("expected_success_biz", []))
    poison = set(report.get("poison_biz", []))
    effects = report.get("effects", [])
    effect_counter = Counter(e["biz_id"] for e in effects)
    jobs = report.get("ledger_jobs", {})

    # 1. Two distinct Redis endpoints both participated.
    ep = report.get("endpoints", {})
    checks.append(check(
        "two-redis-endpoints",
        "两个独立 Redis 同时参与收件",
        bool(ep.get("distinct")) and bool(ep.get("old")) and bool(ep.get("new")),
        f"old={ep.get('old')} new={ep.get('new')}"))

    # 2. Normal submissions: every dual-side publish call ultimately ok.
    pub_fail = counts.get("publish_failures", 1)
    pub_calls = counts.get("publish_side_calls", 0)
    checks.append(check(
        "zero-publish-failures",
        "正常提交零失败（双端发布全部受理）",
        pub_fail == 0 and pub_calls > 0,
        f"side_calls={pub_calls} failures={pub_fail} "
        f"attempts={counts.get('publish_attempts')}"))

    # 3. The job table has exactly one effect row per business number that
    #    should succeed, and no extra/duplicate rows.
    effect_biz = set(effect_counter)
    exactly_once = (effect_biz == cfg_expected
                    and all(n == 1 for n in effect_counter.values())
                    and len(effects) == len(cfg_expected))
    multi = {b: n for b, n in effect_counter.items() if n > 1}
    checks.append(check(
        "business-exactly-once",
        "作业表每个最终业务号恰好一笔（不多不少）",
        exactly_once and not multi,
        f"expected={len(cfg_expected)} effect_rows={len(effects)} "
        f"distinct={len(effect_biz)} duplicates={multi}"))

    # 4. Completed work never re-takes effect: duplicate commits lost the
    #    atomic CAS and were recorded as already-committed.
    already_rows = [d for d in deliveries
                    if str(d.get("outcome", "")).startswith("commit-already")]
    x_biz = {b for b in cfg_expected if "-X-" in b}
    x_already = {d.get("biz_id") for d in already_rows
                  if d.get("biz_id") in x_biz}
    checks.append(check(
        "completed-not-reapplied",
        "已完成任务的重复投递被幂等屏障抑制",
        len(already_rows) >= len(cfg_expected) and x_biz <= x_already,
        f"commit-already deliveries={len(already_rows)} "
        f"crosslease={len(x_biz)} crosslease-with-suppressed-dup="
        f"{len(x_biz & x_already)}"))

    # 5. Genuine failures are retried through Kombu requeue and then succeed.
    r_biz = {b for b in cfg_expected if "-R-" in b}
    retry_requeue = [d for d in deliveries
                     if d.get("outcome") == "retry-requeue"
                     and d.get("biz_id") in r_biz]
    retry_then_commit = [
        d for d in deliveries
        if d.get("biz_id") in r_biz
        and str(d.get("outcome", "")).startswith("commit-")
        and int(d.get("attempt") or 0) >= 2]
    r_retry_biz = {d.get("biz_id") for d in retry_requeue}
    r_commit_biz = {d.get("biz_id") for d in retry_then_commit}
    checks.append(check(
        "real-failure-retry",
        "真实失败经 reject/requeue 重试后成功",
        r_biz <= r_retry_biz and r_biz <= r_commit_biz and not (r_biz & poison),
        f"retry jobs={len(r_biz)} first-failure-requeued="
        f"{len(r_biz & r_retry_biz)} retried-to-commit="
        f"{len(r_biz & r_commit_biz)} requeue_rows={len(retry_requeue)}"))

    # 6. Persistent poison jobs exhaust the retry budget and are recorded
    #    failed without producing a business effect.
    poison_ok = True
    poison_detail = []
    for biz in sorted(poison):
        job = jobs.get(biz, {})
        has_effect = biz in effect_counter
        attempts = max(
            (int(d.get("attempt") or 0) for d in deliveries
             if d.get("biz_id") == biz), default=0)
        ok = job.get("state") == "failed" and not has_effect and attempts >= 3
        poison_ok = poison_ok and ok
        poison_detail.append(f"{biz}:state={job.get('state')},"
                             f"attempts={attempts},effect={has_effect}")
    checks.append(check(
        "poison-exhausted",
        "持续失败任务耗尽重试后入账失败且不产生业务效果",
        poison_ok and bool(poison),
        "; ".join(poison_detail) or "no poison jobs"))

    # 7. Lease lineage is deterministic on every restored copy and the sweep /
    #    reject reasons are observed on both Redis sides.
    leased = [d for d in deliveries if d.get("lease")]
    bad_lineage = [d for d in leased
                   if not (d["lease"].get("reason")
                           and d["lease"].get("generation")
                           and d["lease"].get("owner")
                           and d["lease"].get("tag"))]
    reasons = set(counts.get("lease_reasons", {}).keys())
    side_lease = {s: {d.get("lease", {}).get("reason")
                       for d in leased if d.get("side") == s}
                  for s in ("old", "new")}
    checks.append(check(
        "lease-ownership-lineage",
        "超租期回到队列的任务带确定归属代次（generation/owner/reason）",
        bool(leased) and not bad_lineage
        and "visibility_timeout" in reasons and "reject" in reasons
        and "visibility_timeout" in side_lease["old"],
        f"leased_deliveries={len(leased)} bad={len(bad_lineage)} "
        f"reasons={dict(Counter(d['lease'].get('reason') for d in leased))} "
        f"old_side_reasons={sorted(r for r in side_lease['old'] if r)}"))

    # 8. Shutdown/restart restore on the old side returns the claimed marker
    #    copies with the shutdown lease lineage.
    marker = report.get("marker", {}) or {}
    marker_reasons = set(marker.get("restore_reasons", []))
    marker_items = marker.get("items", [])
    marker_ok = (marker.get("queue_length") == 3
                 and marker_reasons == {"shutdown"}
                 and all((it.get("lease") or {}).get("reason") == "shutdown"
                         for it in marker_items))
    checks.append(check(
        "old-side-shutdown-return",
        "旧端恢复/退出时把原领取消息退回专用队列（shutdown 围栏）",
        marker_ok,
        f"queue_length={marker.get('queue_length')} "
        f"reasons={marker_reasons} items={len(marker_items)}"))

    # 9. Post-fault queue depth stabilizes within the SLA (2s).
    rec = report.get("recovery", {}) or {}
    drain_s = rec.get("burst_drain_seconds")
    sla = rec.get("sla_seconds", 2.0)
    checks.append(check(
        "queue-depth-sla-2s",
        "故障解除后 2 秒内恢复平稳队列深度",
        bool(rec.get("settled")) and drain_s is not None and drain_s <= sla,
        f"burst_drain_seconds={drain_s} sla={sla} "
        f"after_fault_seconds={rec.get('recovery_after_fault_seconds')} "
        f"final_depths={rec.get('final_depths')}"))

    # 10. Final broker state: main queues empty and no retained unacked tags
    #     in the run namespace on either side.
    fs = report.get("final_stability", {}) or {}
    stable_final = all(
        (fs.get(side, {}) or {}).get("ready_depth") == 0
        and (fs.get(side, {}) or {}).get("unacked_count") == 0
        for side in ("old", "new")) and bool(fs)
    checks.append(check(
        "final-queues-drained",
        "两端主队列与未确认表最终清空，无遗留归属不明任务",
        stable_final,
        json.dumps(fs, ensure_ascii=False)))

    # 11. The run executed against the patched workspace Kombu.
    kf = report.get("kombu_file", "")
    kv = report.get("kombu_version", "")
    checks.append(check(
        "patched-kombu-used",
        "演练使用工作区中修补后的 Kombu",
        "kombu/__init__.py" in kf and ("workspace" in kf or "/work/" in kf),
        f"kombu {kv} from {kf}", core=False))

    return checks


def verify_run_dir(run_dir: Path) -> int:
    run_dir = Path(run_dir)
    report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    deliveries = _load_jsonl(run_dir / "deliveries.jsonl")
    checks = evaluate_report(report, deliveries)
    print(f"===== T27 VERIFY {run_dir} =====", flush=True)
    for check in checks:
        mark = "PASS" if check["pass"] else "FAIL"
        print(f"[{mark}] {check['id']}: {check['title']} -- {check['detail']}",
              flush=True)
    failed = [c for c in checks if not c["pass"] and c["core"]]
    print(f"core_checks={len([c for c in checks if c['core']])} "
          f"passed={len([c for c in checks if c['pass']])} "
          f"failed_core={len(failed)}", flush=True)
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    if len(sys.argv) != 2:
        print("usage: python -m cutover_t27.verify <run_dir>", file=sys.stderr)
        return 2
    return verify_run_dir(Path(sys.argv[1]))


if __name__ == "__main__":
    raise SystemExit(main())
