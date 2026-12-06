"""End-to-end auditable drill orchestrator.

Phases
------
0. Build the sqlite-utils-managed legacy database (records + _ai/_ad/_au triggers
   on the old column authorization).
A. Rehearsal A: inject failure after staging rebuild + partial trigger
   registration; reopen with a second connection and prove the original search
   entry (old FTS + old triggers) still matches and stays in sync.
B. Rehearsal B: inject failure mid-cutover inside the switch transaction; prove
   ROLLBACK restores the old index and triggers.
C. Normal migration: full staging build, verified atomic cutover, catalog audit.
D. Negative control on a separate database: FTS-definition-only switch must break
   all writes and fail the trigger-scope audit.
E. Independent verifier runs as a separate process with a fresh connection.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

from .authorization import catalog_snapshot, load_manifest
from .checks import backup_database, match_ids
from .migration import (
    FAULT_BUILD_PARTIAL,
    FAULT_CUTOVER_MIDWAY,
    MigrationFault,
    MigrationRunner,
    load_ledger,
)
from .negative_control import run_negative_control
from .seed import build_legacy_database

ROOT = Path(__file__).resolve().parent.parent


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(f"  wrote {path.relative_to(ROOT)}")


def banner(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def drill_build_phase_failure(db_path: Path, manifest: dict[str, Any], reports: Path) -> tuple[bool, dict[str, Any]]:
    banner("演练 A：重建完成、触发器尚未全注册时注入失败")
    runner = MigrationRunner(db_path, manifest, run_label="drill-A-build-partial",
                            backup_dir=ROOT / "work" / "backups")
    report: dict[str, Any] = {"scenario": "A_build_after_rebuild_triggers_partial", "run_id": runner.run_id}
    try:
        runner.run(fault=FAULT_BUILD_PARTIAL)
        report["unexpected_success"] = True
        print("  ERROR: injected fault did not stop the run")
    except MigrationFault as exc:
        report["fault_type"] = type(exc).__name__
        report["fault_message"] = str(exc)
        print(f"  expected fault captured: {exc}")
    except Exception as exc:  # noqa: BLE001
        report["unexpected_error"] = f"{type(exc).__name__}: {exc}"
        print(f"  UNEXPECTED error: {exc}")
    finally:
        runner.close()

    print("  用第二连接重新打开数据库，核对原搜索入口 ...")
    canonical_names = {"articles_ai", "articles_ad", "articles_au"}
    staging_prefix = f"{manifest['fts_entry']}_new"
    conn = sqlite3.connect(str(db_path))
    try:
        snapshot = catalog_snapshot(conn, manifest)
        all_trigger_names = snapshot["trigger_names"]
        staging_trigger_names = sorted(
            name for name in all_trigger_names if name.startswith(staging_prefix)
        )
        canonical_trigger_sql = {
            trigger["name"]: trigger["sql"]
            for trigger in snapshot["triggers"]
            if trigger["name"] in canonical_names
        }
        recheck: dict[str, Any] = {
            "canonical_fts_columns": snapshot["fts_columns"],
            "canonical_fts_sql": snapshot["fts_sql"],
            "canonical_historical_triggers_present": sorted(
                canonical_names & set(all_trigger_names)
            ),
            "canonical_trigger_sql_mentions_legacy": {
                name: ("legacy_keywords" in (sql or ""))
                for name, sql in canonical_trigger_sql.items()
            },
            "partial_staging_triggers_registered": staging_trigger_names,
            "staging_leftovers": snapshot["staging_leftovers"],
        }
        recheck["old_index_match_oldkeyword"] = match_ids(conn, "articles_fts", "oldkeyword")[0]
        recheck["old_index_match_governance_before_auth_switch"] = match_ids(conn, "articles_fts", "governance")[0]

        conn.execute("UPDATE articles SET body = body || ' drillabuildmarker' WHERE id = 5")
        conn.commit()
        recheck["update_id5_marker_hits_via_old_trigger"] = match_ids(conn, "articles_fts", "drillabuildmarker")[0]

        insert_cursor = conn.execute(
            "INSERT INTO articles (title, body, tags, legacy_keywords) VALUES (?, ?, ?, ?)",
            ("Drill A Temp Row", "drillainsertmarker temporary row", "drill-a", "lk"),
        )
        temp_id = int(insert_cursor.lastrowid)
        conn.commit()
        recheck["insert_temp_id"] = temp_id
        recheck["insert_marker_hits_via_old_trigger"] = match_ids(conn, "articles_fts", "drillainsertmarker")[0]

        conn.execute("DELETE FROM articles WHERE id = ?", (temp_id,))
        conn.commit()
        recheck["delete_temp_marker_hits_after_delete"] = match_ids(conn, "articles_fts", "drillainsertmarker")[0]

        conn.execute(
            "UPDATE articles SET legacy_keywords = legacy_keywords || ' drilllegacywrite' WHERE id = 3"
        )
        conn.commit()
        recheck["old_trigger_still_syncs_deauthorized_column"] = match_ids(
            conn, "articles_fts", "drilllegacywrite"
        )[0]
    finally:
        conn.close()

    report["second_connection_recheck"] = recheck
    passed = (
        report.get("fault_type") == "MigrationFault"
        and recheck["canonical_fts_columns"] == manifest["legacy_columns"]
        and set(recheck["canonical_historical_triggers_present"]) == canonical_names
        and all(recheck["canonical_trigger_sql_mentions_legacy"].values())
        and recheck["partial_staging_triggers_registered"] == [f"{staging_prefix}_ai"]
        and recheck["old_index_match_oldkeyword"] == [1, 2]
        and recheck["old_index_match_governance_before_auth_switch"] == []
        and recheck["update_id5_marker_hits_via_old_trigger"] == [5]
        and recheck["insert_marker_hits_via_old_trigger"] == [temp_id]
        and recheck["delete_temp_marker_hits_after_delete"] == []
        and recheck["old_trigger_still_syncs_deauthorized_column"] == [3]
    )
    report["passed"] = passed
    write_json(reports / "02_drill_build_failure.json", report)
    print(f"  演练 A 结论: {'PASS - 原搜索入口在失败窗口内持续可用' if passed else 'FAIL'}")
    return passed, report


def drill_cutover_rollback(db_path: Path, manifest: dict[str, Any], reports: Path) -> tuple[bool, dict[str, Any]]:
    banner("演练 B：切换事务中途 DDL 失败 -> 验证 ROLLBACK 恢复原入口")
    runner = MigrationRunner(db_path, manifest, run_label="drill-B-cutover-rollback",
                            backup_dir=ROOT / "work" / "backups")
    report: dict[str, Any] = {"scenario": "B_cutover_midway_rollback", "run_id": runner.run_id}
    try:
        runner.run(fault=FAULT_CUTOVER_MIDWAY)
        report["unexpected_success"] = True
    except MigrationFault as exc:
        report["fault_type"] = type(exc).__name__
        report["fault_message"] = str(exc)
        print(f"  expected fault captured: {exc}")
    except Exception as exc:  # noqa: BLE001
        report["unexpected_error"] = f"{type(exc).__name__}: {exc}"
    finally:
        runner.close()

    ledger = [row for row in load_ledger(db_path) if row["run_id"] == runner.run_id]
    report["ledger_cutover_statuses"] = [
        {"step": row["step"], "status": row["status"]} for row in ledger if row["phase"] == "cutover"
    ]

    print("  用第二连接核对回滚后的原索引/触发器与写入同步 ...")
    canonical_names = {"articles_ai", "articles_ad", "articles_au"}
    conn = sqlite3.connect(str(db_path))
    try:
        snapshot = catalog_snapshot(conn, manifest)
        canonical_trigger_sql = {
            trigger["name"]: trigger["sql"]
            for trigger in snapshot["triggers"]
            if trigger["name"] in canonical_names
        }
        recheck: dict[str, Any] = {
            "canonical_fts_columns_after_rollback": snapshot["fts_columns"],
            "fts_sql_mentions_legacy": "legacy_keywords" in (snapshot["fts_sql"] or ""),
            "canonical_triggers_after_rollback": sorted(canonical_trigger_sql),
            "canonical_trigger_sql_mentions_legacy": {
                name: ("legacy_keywords" in (sql or ""))
                for name, sql in canonical_trigger_sql.items()
            },
            "staging_triggers_from_failed_build": sorted(
                name for name in snapshot["trigger_names"] if name.startswith("articles_fts_new")
            ),
        }
        recheck["search_oldkeyword_after_rollback"] = match_ids(conn, "articles_fts", "oldkeyword")[0]
        conn.execute("UPDATE articles SET body = body || ' drillcutovermarker' WHERE id = 4")
        conn.commit()
        recheck["update_id4_marker_hits_after_rollback"] = match_ids(
            conn, "articles_fts", "drillcutovermarker"
        )[0]
    finally:
        conn.close()

    report["second_connection_recheck"] = recheck
    passed = (
        report.get("fault_type") == "MigrationFault"
        and recheck["canonical_fts_columns_after_rollback"] == manifest["legacy_columns"]
        and recheck["fts_sql_mentions_legacy"] is True
        and set(recheck["canonical_triggers_after_rollback"]) == canonical_names
        and all(recheck["canonical_trigger_sql_mentions_legacy"].values())
        and recheck["search_oldkeyword_after_rollback"] == [1, 2]
        and recheck["update_id4_marker_hits_after_rollback"] == [4]
        and any(item["step"] == "rollback-complete" and item["status"] == "rollback"
                for item in report["ledger_cutover_statuses"])
    )
    report["passed"] = passed
    write_json(reports / "03_drill_cutover_rollback.json", report)
    print(f"  演练 B 结论: {'PASS - 切换事务已回滚，原搜索入口完整恢复' if passed else 'FAIL'}")
    return passed, report


def run_normal_migration(db_path: Path, manifest: dict[str, Any], reports: Path) -> tuple[bool, dict[str, Any]]:
    banner("正式迁移：暂存重建 -> 全量触发器 -> 原子切换 -> 目录审计")
    runner = MigrationRunner(db_path, manifest, run_label="production-cutover",
                            backup_dir=ROOT / "work" / "backups")
    try:
        summary = runner.run(fault=None)
    finally:
        runner.close()

    ledger = load_ledger(db_path)
    successful_run_id = summary["run_id"]
    sql_lines = [
        "-- Rendered exact DDL/DML executed by the successful migration run",
        f"-- run_id={successful_run_id} manifest_sha256={summary['manifest_sha256']}",
        "",
    ]
    for row in ledger:
        if row["run_id"] == successful_run_id and row["sql_text"]:
            sql_lines.append(f"-- [{row['phase']}/{row['step']}] status={row['status']}")
            sql_lines.append(row["sql_text"].rstrip(";") + ";")
            sql_lines.append("")
    (ROOT / "sql" / "rendered_migration.sql").write_text("\n".join(sql_lines), encoding="utf-8")

    audit_report = {
        "successful_run_id": successful_run_id,
        "summary": summary,
        "ledger": ledger,
    }
    write_json(reports / "04_migration_audit.json", audit_report)
    print(f"  迁移完成 run_id={successful_run_id}")
    print(f"  目录审计: {'PASS' if summary['evaluation']['ok'] else 'FAIL'} "
          f"({sum(c['ok'] for c in summary['evaluation']['checks'])}/"
          f"{len(summary['evaluation']['checks'])})")
    return summary["evaluation"]["ok"], audit_report


def run_verifier_subprocess(db_path: Path, manifest_path: Path, reports: Path) -> bool:
    banner("独立核对：新进程 + 第二连接执行 verify.py")
    cmd = [
        sys.executable,
        "-m",
        "fts_drill.verify",
        "--db",
        str(db_path),
        "--manifest",
        str(manifest_path),
        "--json",
        str(reports / "05_verification_report.json"),
        "--md",
        str(reports / "05_verification_report.md"),
    ]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    (reports / "05_verification_console.log").write_text(
        proc.stdout + ("\n[stderr]\n" + proc.stderr if proc.stderr else ""), encoding="utf-8"
    )
    print(proc.stdout)
    if proc.returncode != 0:
        print(proc.stderr)
        return False
    report = json.loads((reports / "05_verification_report.json").read_text(encoding="utf-8"))
    return bool(report["ok"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the auditable FTS migration drill")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args()
    root = Path(args.root)
    config_path = root / "config" / "fts_authorization.json"
    work_dir = root / "work"
    reports_dir = root / "reports"

    if work_dir.exists():
        shutil.rmtree(work_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True)
    (work_dir / "backups").mkdir()

    manifest = load_manifest(config_path)
    db_path = work_dir / "app.db"
    neg_db_path = work_dir / "negative_control.db"
    neg_report_path = reports_dir / "06_negative_control.json"

    banner("阶段 0：建立 sqlite-utils 管理的旧状态（6 条记录 + 旧 FTS + 历史触发器）")
    setup_info = build_legacy_database(db_path, manifest)
    write_json(reports_dir / "01_legacy_setup.json", setup_info)
    conn = sqlite3.connect(str(db_path))
    legacy_snapshot = catalog_snapshot(conn, manifest)
    conn.close()
    write_json(reports_dir / "01_legacy_catalog.json", {
        "fts_sql": legacy_snapshot["fts_sql"],
        "fts_columns": legacy_snapshot["fts_columns"],
        "triggers": legacy_snapshot["triggers"],
    })
    pristine_backup = backup_database(
        str(db_path), str(work_dir / "backups" / "00_legacy_pristine.db")
    )
    print(f"  pristine backup: {pristine_backup}")

    ok_a, _ = drill_build_phase_failure(db_path, manifest, reports_dir)
    ok_b, _ = drill_cutover_rollback(db_path, manifest, reports_dir)
    ok_c, _ = run_normal_migration(db_path, manifest, reports_dir)

    banner("阶段 D：反例对照（只改 FTS 虚表定义、保留错误触发器）")
    negative = run_negative_control(str(neg_db_path), str(config_path), str(neg_report_path))
    ok_d = bool(negative["approach_rejected"])
    print(f"  反例被拒绝: {'PASS' if ok_d else 'FAIL'}")

    ok_e = run_verifier_subprocess(db_path, config_path, reports_dir)

    result = {
        "ok": all([ok_a, ok_b, ok_c, ok_d, ok_e]),
        "checks": {
            "A_build_phase_failure_original_entry_survives": ok_a,
            "B_cutover_midway_rollback_restores_entry": ok_b,
            "C_normal_migration_catalog_audit": ok_c,
            "D_fts_only_negative_control_rejected": ok_d,
            "E_second_connection_behavioral_verification": ok_e,
        },
        "artifacts": {
            "database": str(db_path),
            "reports_dir": str(reports_dir),
            "plan": str(root / "PLAN.md"),
            "rendered_sql": str(root / "sql" / "rendered_migration.sql"),
        },
    }
    write_json(reports_dir / "run_result.json", result)
    banner("演练总结果")
    print(json.dumps(result["checks"], ensure_ascii=False, indent=2))
    print(f"OVERALL: {'PASS' if result['ok'] else 'FAIL'}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
