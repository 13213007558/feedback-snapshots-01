#!/usr/bin/env python3
"""End-to-end acceptance demonstration for signed plugin-manifest gating.

Scenario (see the task prompt, UID 57241):

1. An administrator signs a Python plugin manifest before any process is
   allowed to enable its entry points.
2. A temporary distribution registers two initial entry points
   (``alpha`` and ``beta``) in group ``demo.plugins``.
3. A release update repoints ONLY ``alpha`` to a new module; the distribution
   name and both entry-point display names stay unchanged.
4. A later enablement process re-discovers the actually registered metadata,
   reconciles it item by item against the signed plan, and records a
   traceable distinction:
     - ``OLD_PLAN_STILL_VALID``  -> the unchanged entry's signed fingerprint
       still matches the live registration, so the old proof keeps working;
     - ``NEEDS_RE_REVIEW``       -> the repointed entry's fingerprint changed,
       so the old plan no longer authorizes it.
5. The gate really imports enabled modules via ``EntryPoint.load()`` and shows
   the loaded module file plus the local marker returned by the test modules.
   The drifted entry is probe-loaded only as explicit unauthorized diagnostic
   evidence, then properly enabled after the administrator re-signs plan v2.

Run:

    .venv/bin/python demo_plugin_gate.py
    .venv/bin/python demo_plugin_gate.py --output-dir /tmp/plugin-gate-out
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(line_buffering=True)  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass

from plugin_gate import (  # noqa: E402
    ALPHA_V2_MARKER,
    BETA_MARKER,
    DEFAULT_GROUP,
    DIST_NAME,
    DIST_VERSION,
    AuditLog,
    ManifestLine,
    apply_alpha_pointer_update,
    build_manifest,
    build_receipt,
    build_initial_distribution,
    decode_key,
    discover_registered,
    encode_key,
    new_admin_key,
    review_receipt,
    verify_receipt,
)
from plugin_gate.audit import utc_now_iso  # noqa: E402
from plugin_gate.model import short_fp  # noqa: E402
from plugin_gate.report import render_review_text  # noqa: E402

DEMO_OUTPUT_DIR = ROOT / "plugin_gate_demo_output"


def banner(title: str) -> None:
    print("\n" + "#" * 86)
    print(f"# {title}")
    print("#" * 86)


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
                    encoding="utf-8")


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def run_worker_subprocess(worker_args: list[str]) -> None:
    command = [sys.executable, str(ROOT / "demo_plugin_gate.py"), "worker", *worker_args]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    print(f"\n$ {' '.join(command)}")
    completed = subprocess.run(command, env=env, check=False)
    if completed.returncode != 0:
        raise RuntimeError(f"worker failed with exit code {completed.returncode}: {worker_args}")


def build_worker_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run one plan review/enablement worker.")
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--site", required=True, type=Path)
    parser.add_argument("--group", default=DEFAULT_GROUP)
    parser.add_argument("--audit", type=Path, default=None)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--label", default="worker-review")
    parser.add_argument("--probe-drift", action="store_true")
    return parser


def cmd_worker(args: argparse.Namespace) -> int:
    key_document = load_json(args.key)
    admin_key = decode_key(key_document)
    receipt = load_json(args.plan)
    audit = AuditLog(args.audit) if args.audit is not None else None

    report = review_receipt(
        receipt,
        admin_key,
        group=args.group,
        paths=[args.site],
        audit=audit,
        label=args.label,
        enable_matches=True,
        probe_drift=args.probe_drift,
    )
    args.report.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.report, report.to_dict())
    print(render_review_text(report))
    print(f"\n[worker] structured report written to {args.report}")
    return 0


def build_all_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Demonstrate signed manifest gating with a temporary distribution."
    )
    parser.add_argument("--output-dir", type=Path, default=DEMO_OUTPUT_DIR)
    parser.add_argument("--temp-root", type=Path, default=None,
                        help="Parent directory for the temporary distribution (default: system temp).")
    return parser


def _review_by_name(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {review["name"]: review for review in report["reviews"]}


def cmd_all(args: argparse.Namespace) -> int:
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    audit_path = output / "audit.jsonl"
    # Each end-to-end run produces one coherent trace; worker processes append
    # to the same file during this run.
    audit_path.write_text("", encoding="utf-8")
    audit = AuditLog(audit_path)
    audit.event(
        "demo_started",
        python=sys.version.split()[0],
        executable=sys.executable,
        cwd=str(Path.cwd()),
        output_dir=str(output),
    )

    checks: list[tuple[bool, str]] = []

    def check(condition: bool, description: str) -> None:
        checks.append((bool(condition), description))
        print(f"  [{'PASS' if condition else 'FAIL'}] {description}")

    # ------------------------------------------------------------------ #
    # Stage 1: temporary distribution with two initial entry points
    # ------------------------------------------------------------------ #
    banner("阶段 1/6  构造临时分发：两条初始入口（alpha、beta）")
    if args.temp_root is not None:
        args.temp_root.mkdir(parents=True, exist_ok=True)
        temp_root = str(args.temp_root)
    else:
        temp_root = None
    work_dir = Path(tempfile.mkdtemp(prefix="plugin-gate-temp-dist-", dir=temp_root))
    site = work_dir / "site"
    package = "demoplugins"
    fixture = build_initial_distribution(site, package=package)
    print(f"临时工作目录 / temp workdir : {work_dir}")
    print(f"临时分发 site-packages       : {site}")
    print(f"dist-info                    : {fixture.dist_info}")
    print("初始 entry_points.txt:")
    print(fixture.entry_points_text().rstrip())
    audit.event(
        "fixture_built",
        workdir=str(work_dir),
        site=str(site),
        package=package,
        dist_info=str(fixture.dist_info),
        distribution=DIST_NAME,
        version=DIST_VERSION,
        entry_points_v1=fixture.entry_points_text(),
    )

    # ------------------------------------------------------------------ #
    # Stage 2: administrator signs the first manifest (plan v1)
    # ------------------------------------------------------------------ #
    banner("阶段 2/6  管理员先签收插件清单 -> 带逐项登记证明的计划 plan-v1")
    initial_discovered = discover_registered(DEFAULT_GROUP, [site])
    records_v1 = {item.record.name: item.record for item in initial_discovered}
    print("签收时实际登记的条目（重新发现，而非照抄清单）:")
    for name in sorted(records_v1):
        record = records_v1[name]
        print(f"  - {name}: {record.value!r}  fp={short_fp(record.fingerprint(), 24)}")
    check(set(records_v1) == {"alpha", "beta"}, "初始分发恰好登记 alpha、beta 两条入口")

    manifest_v1 = build_manifest(
        manifest_id="manifest-57241-v1",
        title="Python 插件清单（首次管理员签收）",
        group=DEFAULT_GROUP,
        lines=[
            ManifestLine("alpha", DIST_NAME, f"{package}.alpha:activate"),
            ManifestLine("beta", DIST_NAME, f"{package}.beta:activate"),
        ],
    )
    write_json(output / "manifest-v1.json", manifest_v1)

    admin_key = new_admin_key()
    key_document = encode_key(admin_key)
    key_path = output / "admin-key.json"
    write_json(key_path, key_document)
    key_path.chmod(0o600)

    receipt_v1 = build_receipt(
        plan_id="plan-57241-v1",
        manifest=manifest_v1,
        approver="admin@plugin-gate.local",
        signed_at=utc_now_iso(),
        key=admin_key,
        key_id=key_document["key_id"],
        records_by_name=records_v1,
    )
    write_json(output / "plan-v1.json", receipt_v1)
    check(verify_receipt(receipt_v1, admin_key), "plan-v1 回执 HMAC 签名可验证")
    audit.event(
        "plan_signed",
        plan_id=receipt_v1["plan_id"],
        manifest_id=manifest_v1["manifest_id"],
        manifest_sha256=receipt_v1["manifest_sha256"],
        approver=receipt_v1["approver"],
        key_id=receipt_v1["key_id"],
        entries=[
            {
                "name": entry["name"],
                "distribution": entry["distribution"],
                "target": entry["target"],
                "fingerprint": entry["fingerprint"],
            }
            for entry in receipt_v1["entries"]
        ],
    )
    print(f"已写入签收回执: {output / 'plan-v1.json'}")
    print(f"plan_id={receipt_v1['plan_id']} approver={receipt_v1['approver']}")

    # ------------------------------------------------------------------ #
    # Stage 3: release update - repoint only alpha
    # ------------------------------------------------------------------ #
    banner("阶段 3/6  发布更新：只改 alpha 一项指向（分发包名与两个显示名均保留）")
    update = apply_alpha_pointer_update(fixture)
    write_json(output / "update-alpha-pointer.json", update)
    print(update["diff"].rstrip())
    audit.event(
        "release_pointer_updated",
        changed_entry=update["changed_entry"],
        old_target=update["old_target"],
        new_target=update["new_target"],
        diff=update["diff"],
        distribution_kept=DIST_NAME,
        entry_names_kept=["alpha", "beta"],
        version_kept=DIST_VERSION,
    )
    check(update["old_target"] != update["new_target"], "alpha 指向确实发生变化")
    check("beta = demoplugins.beta:activate" in update["new_text"], "beta 行文本保持不变")
    check((site / package / "alpha_v2.py").exists(), "新指向模块 alpha_v2.py 已就位")

    # ------------------------------------------------------------------ #
    # Stage 4: the later process reviews the OLD plan against new discovery
    # ------------------------------------------------------------------ #
    banner("阶段 4/6  进程晚些启用：用旧计划复核“当前实际登记”（独立子进程，绕过发现缓存）")
    review_old_path = output / "review-old-plan.json"
    run_worker_subprocess(
        [
            "--plan", str(output / "plan-v1.json"),
            "--key", str(key_path),
            "--site", str(site),
            "--group", DEFAULT_GROUP,
            "--audit", str(audit_path),
            "--report", str(review_old_path),
            "--label", "old-plan-vs-updated-registry",
            "--probe-drift",
        ]
    )
    review_old = load_json(review_old_path)
    old_reviews = _review_by_name(review_old)

    alpha_old = old_reviews["alpha"]
    beta_old = old_reviews["beta"]
    check(review_old["receipt_valid"] is True, "旧计划回执签名仍有效（计划本身未被篡改）")
    check(beta_old["verdict"] == "OLD_PLAN_STILL_VALID", "未改条目 beta 判定为旧计划仍可用")
    check(alpha_old["verdict"] == "NEEDS_RE_REVIEW", "被改指向的 alpha 判定为需要重新审阅")
    check(beta_old["proof_continues"] is True, "beta 的逐项指纹证明延续匹配")
    check(alpha_old["authorized_load"] is None, "alpha 在旧计划下不被授权加载")
    check(
        beta_old["authorized_load"] is not None
        and beta_old["authorized_load"]["marker"] == BETA_MARKER,
        "beta 经 EntryPoint.load 真正加载并返回本地标记 beta-v1",
    )
    beta_load = beta_old["authorized_load"]
    check(
        beta_load["module_file"] is not None and beta_load["module_file"].endswith("beta.py"),
        f"beta 实际加载模块文件可查: {beta_load['module_file']}",
    )
    check(
        beta_load["in_sys_modules"] is True,
        "beta 模块确实进入 sys.modules（真实导入而非名称匹配）",
    )
    check(
        alpha_old["diagnostic_probe"] is not None
        and alpha_old["diagnostic_probe"]["marker"] == ALPHA_V2_MARKER
        and alpha_old["diagnostic_probe"]["authorized"] is False,
        "alpha 新指向以“未授权诊断探针”真实加载 alpha_v2 并返回 alpha-v2 标记",
    )
    alpha_probe = alpha_old["diagnostic_probe"] or {}
    check(
        str(alpha_probe.get("module_file", "")).endswith("alpha_v2.py"),
        f"alpha 新指向解析到新模块文件: {alpha_probe.get('module_file')}",
    )

    # ------------------------------------------------------------------ #
    # Stage 5: administrator re-reviews and signs plan v2
    # ------------------------------------------------------------------ #
    banner("阶段 5/6  管理员按新发现重新审阅并签收 plan-v2（beta 的证明指纹不变）")
    current_discovered = discover_registered(DEFAULT_GROUP, [site])
    records_v2 = {item.record.name: item.record for item in current_discovered}
    manifest_v2 = build_manifest(
        manifest_id="manifest-57241-v2",
        title="Python 插件清单（指向更新后重新签收）",
        group=DEFAULT_GROUP,
        lines=[
            ManifestLine("alpha", DIST_NAME, records_v2["alpha"].value),
            ManifestLine("beta", DIST_NAME, records_v2["beta"].value),
        ],
    )
    write_json(output / "manifest-v2.json", manifest_v2)
    receipt_v2 = build_receipt(
        plan_id="plan-57241-v2",
        manifest=manifest_v2,
        approver="admin@plugin-gate.local",
        signed_at=utc_now_iso(),
        key=admin_key,
        key_id=key_document["key_id"],
        records_by_name=records_v2,
    )
    write_json(output / "plan-v2.json", receipt_v2)
    check(verify_receipt(receipt_v2, admin_key), "plan-v2 回执 HMAC 签名可验证")
    audit.event(
        "plan_signed",
        plan_id=receipt_v2["plan_id"],
        manifest_id=manifest_v2["manifest_id"],
        manifest_sha256=receipt_v2["manifest_sha256"],
        approver=receipt_v2["approver"],
        key_id=receipt_v2["key_id"],
        reason="alpha pointer drift re-review",
        entries=[
            {
                "name": entry["name"],
                "distribution": entry["distribution"],
                "target": entry["target"],
                "fingerprint": entry["fingerprint"],
            }
            for entry in receipt_v2["entries"]
        ],
    )

    beta_fp_v1 = next(e["fingerprint"] for e in receipt_v1["entries"] if e["name"] == "beta")
    beta_fp_v2 = next(e["fingerprint"] for e in receipt_v2["entries"] if e["name"] == "beta")
    beta_fp_live = records_v2["beta"].fingerprint()
    alpha_fp_v1 = next(e["fingerprint"] for e in receipt_v1["entries"] if e["name"] == "alpha")
    alpha_fp_v2 = next(e["fingerprint"] for e in receipt_v2["entries"] if e["name"] == "alpha")
    check(beta_fp_v1 == beta_fp_v2 == beta_fp_live,
          "未改条目 beta 的证明指纹在 plan-v1、更新后实登记、plan-v2 三处完全相同")
    check(alpha_fp_v1 != alpha_fp_v2, "alpha 重新签收绑定了新的登记指纹")
    print(f"  beta 证明指纹（三项一致）: {short_fp(beta_fp_v1, 32)}")
    print(f"  alpha 指纹 {short_fp(alpha_fp_v1, 16)} -> {short_fp(alpha_fp_v2, 16)}")

    # ------------------------------------------------------------------ #
    # Stage 6: enable under the new plan; both modules really load
    # ------------------------------------------------------------------ #
    banner("阶段 6/6  新计划下启用入口：逐项复核并真实加载对应模块")
    review_new_path = output / "review-new-plan.json"
    run_worker_subprocess(
        [
            "--plan", str(output / "plan-v2.json"),
            "--key", str(key_path),
            "--site", str(site),
            "--group", DEFAULT_GROUP,
            "--audit", str(audit_path),
            "--report", str(review_new_path),
            "--label", "re-signed-plan-v2-enablement",
        ]
    )
    review_new = load_json(review_new_path)
    new_reviews = _review_by_name(review_new)
    alpha_new = new_reviews["alpha"]
    beta_new = new_reviews["beta"]
    check(alpha_new["verdict"] == "OLD_PLAN_STILL_VALID", "plan-v2 下 alpha 新指向复核匹配")
    check(beta_new["verdict"] == "OLD_PLAN_STILL_VALID", "plan-v2 下 beta 仍复核匹配")
    alpha_load = alpha_new["authorized_load"]
    beta_load_new = beta_new["authorized_load"]
    check(
        alpha_load is not None and alpha_load["marker"] == ALPHA_V2_MARKER
        and str(alpha_load["module_file"]).endswith("alpha_v2.py"),
        "alpha 按新签收真正加载 alpha_v2 模块并返回 local-marker-alpha-v2",
    )
    check(
        beta_load_new is not None and beta_load_new["marker"] == BETA_MARKER
        and str(beta_load_new["module_file"]).endswith("beta.py"),
        "beta 继续从原 beta.py 加载并返回 local-marker-beta-v1",
    )

    # Preserve the final simulated distribution as inspectable evidence.
    fixture_copy = output / "fixture-site"
    if fixture_copy.exists():
        shutil.rmtree(fixture_copy)
    shutil.copytree(site, fixture_copy)
    fixture_tree = "\n".join(
        str(path.relative_to(fixture_copy))
        for path in sorted(fixture_copy.rglob("*"))
        if path.is_file()
    )

    # ------------------------------------------------------------------ #
    # Structured comparison artifact
    # ------------------------------------------------------------------ #
    comparison = {
        "schema": "plugin-gate/comparison-v1",
        "question_uid": "57241",
        "group": DEFAULT_GROUP,
        "distribution": {
            "name": DIST_NAME,
            "version": DIST_VERSION,
            "display_name_kept": True,
        },
        "initial_entries": ["alpha", "beta"],
        "updated_only": {
            "entry": update["changed_entry"],
            "display_name_kept": True,
            "distribution_kept": DIST_NAME,
            "old_target": update["old_target"],
            "new_target": update["new_target"],
        },
        "traceable_verdicts": {
            "OLD_PLAN_STILL_VALID": "旧签收的逐项指纹与当前实登记一致，旧计划证明继续有效",
            "NEEDS_RE_REVIEW": "稳定显示坐标未变但指纹不一致，旧计划对该项失效，需重新审阅签收",
        },
        "entries": [],
    }
    for name in ("alpha", "beta"):
        v1_entry = next(e for e in receipt_v1["entries"] if e["name"] == name)
        v2_entry = next(e for e in receipt_v2["entries"] if e["name"] == name)
        live_after = next(e for e in review_old["live_entries"] if e["name"] == name)
        comparison["entries"].append(
            {
                "name": name,
                "distribution": DIST_NAME,
                "plan_v1": {
                    "plan_id": receipt_v1["plan_id"],
                    "target": v1_entry["target"],
                    "fingerprint": v1_entry["fingerprint"],
                },
                "live_after_update": {
                    "target": live_after["value"],
                    "version": live_after["distribution_version"],
                    "fingerprint": live_after["fingerprint"],
                    "metadata_path": live_after["metadata_path"],
                    "module": live_after["module"],
                },
                "old_plan_review": {
                    "verdict": old_reviews[name]["verdict"],
                    "reason": old_reviews[name]["reason"],
                    "authorized_load": old_reviews[name]["authorized_load"],
                    "diagnostic_probe": old_reviews[name]["diagnostic_probe"],
                },
                "plan_v2": {
                    "plan_id": receipt_v2["plan_id"],
                    "target": v2_entry["target"],
                    "fingerprint": v2_entry["fingerprint"],
                },
                "new_plan_review": {
                    "verdict": new_reviews[name]["verdict"],
                    "authorized_load": new_reviews[name]["authorized_load"],
                },
                "proof_continuity": {
                    "unchanged_entry_can_rely_on": (
                        "plan-v1 receipt entry fingerprint (HMAC-signed by admin) "
                        "== recomputed live registration fingerprint == plan-v2 fingerprint"
                    ) if name == "beta" else None,
                    "fingerprint_unchanged_across_update": (
                        v1_entry["fingerprint"] == live_after["fingerprint"] == v2_entry["fingerprint"]
                    ),
                },
            }
        )
    write_json(output / "comparison.json", comparison)

    events = audit.read_events()
    audit_kinds = {event["event"] for event in events}
    check({"plan_signed", "release_pointer_updated", "review_started", "entry_reviewed",
           "entry_enabled", "drift_probe_loaded", "review_finished"} <= audit_kinds,
          f"审计 JSONL 包含完整追查事件链（{len(events)} 条事件）")

    failures = [description for ok, description in checks if not ok]
    report_md = build_report_markdown(
        output=output,
        work_dir=work_dir,
        site=site,
        update=update,
        manifest_v1=manifest_v1,
        receipt_v1=receipt_v1,
        review_old=review_old,
        manifest_v2=manifest_v2,
        receipt_v2=receipt_v2,
        review_new=review_new,
        comparison=comparison,
        audit_events=events,
        checks=checks,
        fixture_tree=fixture_tree,
    )
    (output / "report.md").write_text(report_md, encoding="utf-8")

    banner("交付结论 / Conclusion")
    print(f"产物目录 / artifacts: {output}")
    print(f"  - report.md              完整中文证据报告")
    print(f"  - comparison.json        旧计划 vs 新发现逐项对账")
    print(f"  - plan-v1.json / plan-v2.json  管理员两次签收的带证明回执")
    print(f"  - review-old-plan.json / review-new-plan.json  两次复核结构化结果")
    print(f"  - audit.jsonl            追加式追查事件链（{len(events)} 条）")
    print(f"  - update-alpha-pointer.json  alpha 单项指向更新与 diff")
    print(f"  - fixture-site/          最终临时分发的可检查副本")
    print("\n关键区别:")
    print("  beta  -> OLD_PLAN_STILL_VALID：依据 plan-v1 中管理员 HMAC 签收的逐项登记指纹，")
    print("          该指纹与更新后的实际登记、plan-v2 记录三处一致，故旧证明可继续支撑启用。")
    print("  alpha -> NEEDS_RE_REVIEW：名称保留但入口文本指向由 alpha:activate 改为")
    print("          alpha_v2:activate，指纹变化；旧计划拒绝授权，重新签收 plan-v2 后才真正")
    print(f"          加载 {ALPHA_V2_MARKER}（{package}/alpha_v2.py）。")

    audit.event("demo_completed", passed=not failures, check_count=len(checks),
                failures=failures, output_dir=str(output))
    if failures:
        print(f"\nDEMO_FAILED: {len(failures)} 项自检未通过:")
        for description in failures:
            print(f"  - {description}")
        return 1
    print("\nDEMO_OK: 全部场景自检通过；未改条目凭指纹证明延续，改项经重新审阅后真实加载。")
    return 0


def _md_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell).replace("\n", "<br>") for cell in row) + " |")
    return "\n".join(lines)


def build_report_markdown(**ctx: Any) -> str:
    receipt_v1 = ctx["receipt_v1"]
    receipt_v2 = ctx["receipt_v2"]
    review_old = ctx["review_old"]
    review_new = ctx["review_new"]
    comparison = ctx["comparison"]
    update = ctx["update"]
    audit_events = ctx["audit_events"]
    checks = ctx["checks"]
    output: Path = ctx["output"]
    site: Path = ctx["site"]

    old_by_name = _review_by_name(review_old)
    new_by_name = _review_by_name(review_new)

    fp_rows = []
    for entry in receipt_v1["entries"]:
        name = entry["name"]
        live = next(e for e in review_old["live_entries"] if e["name"] == name)
        v2 = next(e for e in receipt_v2["entries"] if e["name"] == name)
        fp_rows.append([
            name,
            entry["distribution"],
            entry["target"],
            f"`{short_fp(entry['fingerprint'], 20)}`",
            f"`{short_fp(live['fingerprint'], 20)}`",
            f"`{short_fp(v2['fingerprint'], 20)}`",
            "一致" if entry["fingerprint"] == live["fingerprint"] == v2["fingerprint"] else "不一致",
        ])

    review_rows = []
    for name in ("alpha", "beta"):
        old = old_by_name[name]
        load = old.get("authorized_load") or old.get("diagnostic_probe") or {}
        review_rows.append([
            name,
            f"`{old['plan_target']}`",
            f"`{old['live_target']}`",
            f"`{old['verdict']}`",
            "授权加载: " + (f"`{load.get('module_file')}` → `{load.get('marker')}`"
                           if old.get("authorized_load") else "无（旧计划拒绝）"),
            "诊断探针: " + (f"`{old['diagnostic_probe']['module_file']}` → "
                           f"`{old['diagnostic_probe']['marker']}`"
                           if old.get("diagnostic_probe") else "-"),
        ])

    new_rows = []
    for name in ("alpha", "beta"):
        new = new_by_name[name]
        load = new.get("authorized_load") or {}
        new_rows.append([
            name,
            f"`{new['verdict']}`",
            f"`{load.get('module_file')}`",
            f"`{load.get('marker')}`",
            "是" if load.get("in_sys_modules") else "否",
        ])

    check_lines = "\n".join(
        f"- [{'x' if ok else ' '}] {desc}" for ok, desc in checks
    )
    event_lines = "\n".join(
        f"{event.get('seq', '?'):>2}. `{str(event.get('ts', ''))[11:19]}` "
        f"`{event.get('event')}`"
        + (f" — {event.get('name')} / {event.get('verdict')}" if event.get("verdict") else "")
        + (f" — marker={event.get('marker')}" if event.get("marker") else "")
        + (f" — {event.get('label')}" if event.get("label") and event.get("event") in {
            "review_started", "review_finished"} else "")
        for event in audit_events
    )
    fixture_tree = ctx.get("fixture_tree", "")

    return f"""# 插件清单签收与入口复核演示报告（UID 57241）

## 1. 结论摘要

管理员先签收插件清单（`plan-v1`，HMAC-SHA256 回执，内含每条入口在签收时刻的
**实际登记指纹**）；启用进程在发布更新之后才运行，重新发现注册表并逐项对账。

本次用一个临时分发 `{DIST_NAME} {DIST_VERSION}` 在组 `{DEFAULT_GROUP}` 下模拟两条入口
`alpha`、`beta`；发布更新**只把 alpha 的指向**从 `demoplugins.alpha:activate` 改为
`demoplugins.alpha_v2:activate`，分发包名与两个入口显示名保持不变。

- **beta（未改条目）→ `OLD_PLAN_STILL_VALID`（旧计划尚可用）**：plan-v1 签收时绑定的
  逐项指纹 = 更新后实时发现的指纹 = plan-v2 中记录的同一指纹；回执签名有效。
  因此 beta 可以继续依据 **plan-v1 回执中该条目的登记指纹证明（及管理员 HMAC 签收、
  审计链）** 被授权启用，且 `EntryPoint.load()` 真实加载 `beta.py` 并返回
  `{BETA_MARKER}`。
- **alpha（改向条目）→ `NEEDS_RE_REVIEW`（需要重新审阅）**：稳定坐标
  （分发包 `{DIST_NAME}` / 组 `{DEFAULT_GROUP}` / 显示名 `alpha`）未变，但入口文本与
  指纹改变。旧计划对 alpha 不再授权，门禁不加载它；诊断探针确认新指向真实解析到
  `alpha_v2.py` 并返回 `{ALPHA_V2_MARKER}`。管理员重新审阅并签收 `plan-v2` 后，
  alpha 才在新回执下被授权真实加载。

判定码写入 `comparison.json`、`review-*.json` 与 `audit.jsonl`，事后可逐条追查。

## 2. 临时分发与更新 diff

临时 site 目录：`{site}`（运行结束后最终副本保存在 `{output / 'fixture-site'}`）。

更新 `entry_points.txt` 的唯一差异：

```diff
{update['diff'].rstrip()}
```

更新后分发仍声明 `Name: {DIST_NAME}`、`Version: {DIST_VERSION}`，入口名仍为 `alpha`、`beta`。
所有测试模块只定义 `MARKER` 常量与 `activate()`，返回本地标记，无其他行为。

工作区中保留的最终分发副本 `{output / 'fixture-site'}` 文件清单：

```text
{fixture_tree}
```

## 3. 指纹对账：旧计划证明 vs 新发现

指纹输入为 `(schema, distribution, distribution_version, group, entry_name, entry_value)`
的规范化 JSON 的 SHA-256，带 `sha256:` 前缀。

{_md_table(["入口", "分发包", "plan-v1 指向", "plan-v1 指纹", "更新后实登记指纹", "plan-v2 指纹", "三处是否一致"], fp_rows)}

## 4. 旧计划（plan-v1）复核结果（更新后、晚启动的进程）

{_md_table(["入口", "旧计划指向", "实时指向", "判定", "授权实际加载", "未授权诊断探针"], review_rows)}

关键加载证据（来自 `review-old-plan.json`）：

- beta 授权加载：`module_file={old_by_name['beta']['authorized_load']['module_file']}`，
  marker=`{old_by_name['beta']['authorized_load']['marker']}`，
  `in_sys.modules={old_by_name['beta']['authorized_load']['in_sys_modules']}`。
- alpha 旧计划下 `authorized_load=null`（门禁拒绝）；诊断探针：
  `module_file={alpha_probe_file(old_by_name)}`，
  marker=`{alpha_probe_marker(old_by_name)}`，`authorized=false`。

## 5. 重新签收 plan-v2 后的启用结果

{_md_table(["入口", "判定", "实际加载模块文件", "返回本地标记", "进入 sys.modules"], new_rows)}

- alpha 在 plan-v2 下授权加载
  `{new_by_name['alpha']['authorized_load']['module_file']}` →
  `{new_by_name['alpha']['authorized_load']['marker']}`。
- beta 继续加载
  `{new_by_name['beta']['authorized_load']['module_file']}` →
  `{new_by_name['beta']['authorized_load']['marker']}`，所依据的证明与第 3 节相同。

## 6. 未改条目继续依据的证明

beta 的继续启用不依赖“名字没变”这一表面条件，而是依赖可验证的逐项证据链：

1. 管理员签收的 `plan-v1.json` 中 beta 行含有 `fingerprint` 与签收时刻的完整
   `registered` 快照（版本、入口文本、dist-info 路径）；
2. 整个回执由本地管理员密钥做 HMAC-SHA256 签名（`signature` 字段），启用进程先验签；
3. 启用时重新扫描实际登记（先清 `importlib` 与 `importlib_metadata` 发现缓存），
   用相同输入重算指纹并逐字段比对；
4. 指纹相等 → `OLD_PLAN_STILL_VALID` → 才调用 `ep.load()` 真实导入并记录模块文件与标记；
5. 全程事件写入 `audit.jsonl`，plan-v2 中 beta 指纹与 plan-v1 完全相同，证明该条目
   跨越发布更新持续有效。

## 7. 自检清单

{check_lines}

## 8. 追查事件链（`audit.jsonl`，共 {len(audit_events)} 条；完整 JSON 载荷见该文件）

{event_lines}

## 9. 复现方式

```sh
.venv/bin/python demo_plugin_gate.py
# 或指定产物目录 / 临时目录
.venv/bin/python demo_plugin_gate.py --output-dir /tmp/plugin-gate-out --temp-root /tmp
# 自动化测试
.venv/bin/pytest tests/test_plugin_gate_review.py -q
```

独立 worker 也可单独运行（即“晚一些才启动的启用进程”；把 `<site>` 换成本次临时
分发的 site 目录，独立审计文件避免与整跑记录混淆）：

```sh
.venv/bin/python demo_plugin_gate.py worker --plan plugin_gate_demo_output/plan-v1.json --key plugin_gate_demo_output/admin-key.json --site <site> --group demo.plugins --audit /tmp/plugin-gate-manual-audit.jsonl --report /tmp/plugin-gate-manual-review.json --label manual --probe-drift
```
"""


def alpha_probe_file(old_by_name: dict[str, dict[str, Any]]) -> str:
    probe = old_by_name["alpha"].get("diagnostic_probe") or {}
    return str(probe.get("module_file"))


def alpha_probe_marker(old_by_name: dict[str, dict[str, Any]]) -> str:
    probe = old_by_name["alpha"].get("diagnostic_probe") or {}
    return str(probe.get("marker"))


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "worker":
        return cmd_worker(build_worker_parser().parse_args(arguments[1:]))
    return cmd_all(build_all_parser().parse_args(arguments))


if __name__ == "__main__":
    raise SystemExit(main())
