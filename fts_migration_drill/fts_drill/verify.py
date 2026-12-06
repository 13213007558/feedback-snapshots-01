"""Independent second-connection verification of the completed FTS migration.

Runs as a separate process against the migrated database:

1. Catalog audit: actual FTS columns and every trigger's SQL must match the
   authorized column list.
2. Read-only match matrix compared against an independent LIKE oracle over the
   approved columns, plus explicit column-authorization boundary probes.
3. Live writes (update approved column / update de-authorized column / insert /
   delete) through this second connection, checking the rows the FTS actually
   returns and trigger scope.
4. Compatibility with the sqlite-utils search entry and its ``rebuild_fts``.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from .authorization import catalog_snapshot, evaluate_catalog, load_manifest, quote_ident
from .checks import fts_rowid_count, like_oracle_ids, match_ids

# Terms whose trigram MATCH result must equal a substring scan of the approved
# columns (all are contiguous tokens of length >= 3).
ORACLE_TERMS = [
    "migration",
    "governance",
    "authorization",
    "triggers",
    "audit",
    "scope",
    "rollback",
    "drillabuildmarker",
    "drillcutovermarker",
    "officemarker",
    "迁移指南",
    "触发器",
    "全文索引",
    "失败演练",
]

# Boundary probes: these live only in the de-authorized legacy column.
DEAUTH_BOUNDARY_TERMS = ["oldkeyword", "legacygamma", "drilllegacywrite"]

# Additional terms recorded as evidence but not gated by the LIKE oracle.
EXTRA_PROBE_TERMS = ["sqlite", "safety", "legacydelta", "legacyepsilon", "legacyzeta", "office"]


def _check(checks: list[dict[str, Any]], check_id: str, name: str, ok: bool, detail: Any) -> None:
    checks.append({"id": check_id, "name": name, "ok": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name} :: {json.dumps(detail, ensure_ascii=False)[:300]}")


def verify_database(db_path: str, manifest_path: str) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    conn = sqlite3.connect(db_path, isolation_level=None)
    checks: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {}
    table = manifest["table"]
    fts = manifest["fts_entry"]
    approved = list(manifest["approved_columns"])

    print(f"== verify {db_path} with sqlite {sqlite3.sqlite_version} ==")

    snapshot = catalog_snapshot(conn, manifest)
    catalog_evaluation = evaluate_catalog(snapshot, manifest)
    for catalog_check in catalog_evaluation["checks"]:
        _check(checks, catalog_check["id"], catalog_check["name"],
               catalog_check["ok"], catalog_check["detail"])
    evidence["catalog"] = {
        "fts_sql": snapshot["fts_sql"],
        "fts_columns": snapshot["fts_columns"],
        "trigger_sql": {trigger["name"]: trigger["sql"] for trigger in snapshot["triggers"]},
        "trigger_references": catalog_evaluation["trigger_references"],
    }

    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    _check(checks, "integrity-check", "PRAGMA integrity_check 返回 ok", integrity == "ok", integrity)

    # ---- Read-only baseline match matrix -----------------------------------
    matrix: list[dict[str, Any]] = []
    for term in ORACLE_TERMS + DEAUTH_BOUNDARY_TERMS + EXTRA_PROBE_TERMS:
        match_ids_result, match_error = match_ids(conn, fts, term)
        oracle_ids = like_oracle_ids(conn, table, approved, term)
        row = {
            "term": term,
            "match_ids": match_ids_result,
            "oracle_approved_columns_ids": oracle_ids,
            "match_error": match_error,
        }
        matrix.append(row)
        if term in ORACLE_TERMS:
            _check(
                checks,
                f"matrix-{term}",
                f"基线 MATCH '{term}' 与获准列 LIKE 预言一致",
                match_error is None and match_ids_result == oracle_ids,
                {"match": match_ids_result, "oracle": oracle_ids, "error": match_error},
            )
    evidence["baseline_matrix"] = matrix

    for term in DEAUTH_BOUNDARY_TERMS:
        row = next(item for item in matrix if item["term"] == term)
        _check(
            checks,
            f"deauth-boundary-{term}",
            f"失权列词 '{term}' 不进入新索引",
            row["match_error"] is None and row["match_ids"] == [],
            {"match": row["match_ids"], "base_rows_with_term": row["oracle_approved_columns_ids"]},
        )

    baseline_office = next(item for item in matrix if item["term"] == "officemarker")
    _check(
        checks,
        "baseline-office-row6",
        "删除前 officemarker 命中第 6 行",
        baseline_office["match_ids"] == [6],
        baseline_office["match_ids"],
    )

    # ---- Live writes through THIS second connection -------------------------
    conn.execute(f"UPDATE {quote_ident(table)} SET body = body || ' verifyupdatemarker' WHERE id = 2")
    updated_hits, update_error = match_ids(conn, fts, "verifyupdatemarker")
    _check(
        checks,
        "write-update-hit",
        "修改获准列后新标记实际命中 id=2（_au 触发器生效）",
        update_error is None and updated_hits == [2],
        {"hits": updated_hits, "error": update_error},
    )
    dup_count = fts_rowid_count(conn, fts, 2)
    _check(
        checks,
        "write-update-no-duplicate",
        "更新后 FTS 中 rowid=2 仍只有一条索引记录（delete+insert 模式）",
        dup_count == 1,
        {"fts_rows_for_rowid_2": dup_count},
    )

    conn.execute(
        f"UPDATE {quote_ident(table)} SET legacy_keywords = legacy_keywords || ' verifyunauthwrite' WHERE id = 3"
    )
    unauth_hits, unauth_error = match_ids(conn, fts, "verifyunauthwrite")
    governance_hits, governance_error = match_ids(conn, fts, "governance")
    _check(
        checks,
        "write-deauthorized-column-scope",
        "写失权列 legacy_keywords 不报错且不污染新索引（触发器范围=获准列）",
        unauth_error is None and unauth_hits == [],
        {"hits": unauth_hits, "error": unauth_error},
    )
    _check(
        checks,
        "write-approved-resync-still-correct",
        "同一 UPDATE 触发新 _au 后，获准列索引保持正确（governance -> [3]）",
        governance_error is None and governance_hits == [3],
        {"hits": governance_hits, "error": governance_error},
    )

    insert_cursor = conn.execute(
        f"INSERT INTO {quote_ident(table)} "
        "(title, body, tags, legacy_keywords) VALUES (?, ?, ?, ?)",
        ("Verify Insert Row", "包含 verifyinsertmarker 的第二连接新行", "verifytag", "legacy-only"),
    )
    new_id = int(insert_cursor.lastrowid)
    insert_hits, insert_error = match_ids(conn, fts, "verifyinsertmarker")
    _check(
        checks,
        "write-insert-hit",
        "第二连接插入新行后经 _ai 触发器立即命中",
        insert_error is None and insert_hits == [new_id],
        {"new_id": new_id, "hits": insert_hits, "error": insert_error},
    )

    before_delete, _ = match_ids(conn, fts, "officemarker")
    conn.execute(f"DELETE FROM {quote_ident(table)} WHERE id = 6")
    after_delete, delete_error = match_ids(conn, fts, "officemarker")
    fts_rowid_6 = fts_rowid_count(conn, fts, 6)
    base_row_6 = conn.execute(
        f"SELECT count(*) FROM {quote_ident(table)} WHERE id = 6"
    ).fetchone()[0]
    _check(
        checks,
        "write-delete-removes-index",
        "删除 id=6 后 _ad 触发器移除索引项，officemarker 不再命中",
        before_delete == [6]
        and delete_error is None
        and after_delete == []
        and fts_rowid_6 == 0
        and base_row_6 == 0,
        {
            "before": before_delete,
            "after": after_delete,
            "fts_rowid_6": fts_rowid_6,
            "base_row_6": base_row_6,
            "error": delete_error,
        },
    )
    evidence["mutation_result"] = {
        "new_insert_id": new_id,
        "update_marker_hits": updated_hits,
        "unauthorized_write_hits": unauth_hits,
        "insert_marker_hits": insert_hits,
        "delete_before": before_delete,
        "delete_after": after_delete,
    }

    # ---- sqlite-utils original search entry compatibility ------------------
    import sqlite_utils

    sqlite_db = sqlite_utils.Database(db_path)
    try:
        managed_table = sqlite_db[table]
        detected_fts = managed_table.detect_fts()
        su_update = [row["id"] for row in managed_table.search("verifyupdatemarker")]
        su_governance = [row["id"] for row in managed_table.search("governance")]
        su_insert = [row["id"] for row in managed_table.search("verifyinsertmarker")]
        _check(
            checks,
            "sqlite-utils-search-entry",
            "sqlite-utils .search() 仍指向迁移后的 articles_fts 且跨连接读到写入",
            detected_fts == fts
            and su_update == [2]
            and su_governance == [3]
            and su_insert == [new_id],
            {
                "detect_fts": detected_fts,
                "verifyupdatemarker": su_update,
                "governance": su_governance,
                "verifyinsertmarker": su_insert,
            },
        )

        managed_table.rebuild_fts()
        rebuilt_update = [row["id"] for row in managed_table.search("verifyupdatemarker")]
        rebuilt_insert = [row["id"] for row in managed_table.search("verifyinsertmarker")]
        rebuilt_office = [row["id"] for row in managed_table.search("officemarker")]
        rebuilt_oldkeyword = [row["id"] for row in managed_table.search("oldkeyword")]
        _check(
            checks,
            "sqlite-utils-rebuild-fts",
            "sqlite-utils rebuild_fts() 按新列定义重建后搜索矩阵仍正确",
            rebuilt_update == [2]
            and rebuilt_insert == [new_id]
            and rebuilt_office == []
            and rebuilt_oldkeyword == [],
            {
                "verifyupdatemarker": rebuilt_update,
                "verifyinsertmarker": rebuilt_insert,
                "officemarker": rebuilt_office,
                "oldkeyword": rebuilt_oldkeyword,
            },
        )
        evidence["sqlite_utils"] = {
            "version": getattr(sqlite_utils, "__version__", "editable-source"),
            "path": sqlite_utils.__file__,
            "before_rebuild": {
                "detect_fts": detected_fts,
                "verifyupdatemarker": su_update,
                "governance": su_governance,
                "verifyinsertmarker": su_insert,
            },
            "after_rebuild": {
                "verifyupdatemarker": rebuilt_update,
                "verifyinsertmarker": rebuilt_insert,
                "officemarker": rebuilt_office,
                "oldkeyword": rebuilt_oldkeyword,
            },
        }
    finally:
        sqlite_db.close()
    conn.close()

    report = {
        "ok": all(check["ok"] for check in checks),
        "db_path": str(Path(db_path).resolve()),
        "manifest": {
            "path": manifest["_manifest_path"],
            "sha256": manifest["_manifest_sha256"],
            "authorization_id": manifest["authorization_id"],
            "approved_columns": approved,
            "deauthorized_columns": manifest.get("deauthorized_columns", []),
        },
        "sqlite_version": sqlite3.sqlite_version,
        "checks": checks,
        "evidence": evidence,
    }
    return report


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# FTS 迁移独立核对报告（第二连接）",
        "",
        f"- 数据库：`{report['db_path']}`",
        f"- SQLite：{report['sqlite_version']}",
        f"- 授权单：`{report['manifest']['authorization_id']}` "
        f"sha256 `{report['manifest']['sha256'][:16]}…`",
        f"- 获准列：`{', '.join(report['manifest']['approved_columns'])}`",
        f"- 总体结论：**{'全部通过 ✅' if report['ok'] else '存在失败 ❌'}**",
        "",
        "## 核对项",
        "",
        "| 结果 | 核对项 | 证据 |",
        "| --- | --- | --- |",
    ]
    for check in report["checks"]:
        badge = "✅" if check["ok"] else "❌"
        detail = json.dumps(check["detail"], ensure_ascii=False, default=str)
        if len(detail) > 220:
            detail = detail[:217] + "…"
        lines.append(f"| {badge} | {check['name']} | `{detail.replace('|', '\\|')}` |")
    lines += ["", "## 基线匹配矩阵", "", "| 检索词 | 新 FTS 命中 rowid | 获准列 LIKE 预言 | 备注 |", "| --- | --- | --- | --- |"]
    for row in report["evidence"]["baseline_matrix"]:
        note = row.get("match_error") or ""
        lines.append(
            f"| `{row['term']}` | {row['match_ids']} | {row['oracle_approved_columns_ids']} | {note} |"
        )
    catalog = report["evidence"]["catalog"]
    lines += ["", "## 实际生效的 FTS DDL", "", "```sql", catalog["fts_sql"], "```", "",
              "## 实际生效的触发器 SQL", ""]
    for name, sql in catalog["trigger_sql"].items():
        lines += [f"### `{name}`", "", "```sql", sql, "```", ""]
    su = report["evidence"].get("sqlite_utils")
    if su:
        lines += [
            "## sqlite-utils 入口核对",
            "",
            f"- sqlite-utils：`{su['path']}`",
            f"- 重建前：`{json.dumps(su['before_rebuild'], ensure_ascii=False)}`",
            f"- 重建后：`{json.dumps(su['after_rebuild'], ensure_ascii=False)}`",
            "",
        ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent second-connection FTS migration verifier")
    default_root = Path(__file__).resolve().parent.parent
    parser.add_argument("--db", required=True)
    parser.add_argument("--manifest", default=str(default_root / "config" / "fts_authorization.json"))
    parser.add_argument("--json", dest="json_path", default=str(default_root / "reports" / "05_verification_report.json"))
    parser.add_argument("--md", dest="md_path", default=str(default_root / "reports" / "05_verification_report.md"))
    args = parser.parse_args(argv)

    report = verify_database(args.db, args.manifest)
    json_path = Path(args.json_path)
    md_path = Path(args.md_path)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    print(f"\nJSON report: {json_path}")
    print(f"Markdown report: {md_path}")
    print(f"OVERALL: {'PASS' if report['ok'] else 'FAIL'} ({sum(c['ok'] for c in report['checks'])}/{len(report['checks'])})")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
