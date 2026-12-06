"""Negative control: the forbidden "FTS definition only" migration.

This rebuilds ONLY the virtual table with the approved columns while leaving
the historical ``_ai/_ad/_au`` triggers (which still list ``legacy_keywords``)
in place. Existing searches happen to work after backfill, but every write
that fires a trigger fails with "table articles_fts has no column named
legacy_keywords". The catalog audit also rejects the resulting trigger scope.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from .authorization import catalog_snapshot, evaluate_catalog, load_manifest, quote_ident
from .checks import match_ids
from .migration import render_fts_create


def run_negative_control(db_path: str, manifest_path: str, output_path: str | None = None) -> dict[str, Any]:
    from .seed import build_legacy_database

    manifest = load_manifest(manifest_path)
    build_legacy_database(db_path, manifest)

    conn = sqlite3.connect(db_path, isolation_level=None)
    result: dict[str, Any] = {"db_path": str(Path(db_path).resolve()), "steps": []}

    canonical = manifest["fts_entry"]
    table = manifest["table"]
    approved = list(manifest["approved_columns"])

    conn.execute(f"DROP TABLE {quote_ident(canonical)}")
    result["steps"].append({"action": "drop-only-old-fts", "ok": True})
    conn.execute(render_fts_create(canonical, approved, manifest["tokenize"], manifest["content_table"]))
    result["steps"].append({"action": "create-new-fts-with-approved-columns", "ok": True})
    backfill = (
        f"INSERT INTO {quote_ident(canonical)} (rowid, {', '.join(quote_ident(c) for c in approved)}) "
        f"SELECT {quote_ident(manifest['primary_key'])}, {', '.join(quote_ident(c) for c in approved)} "
        f"FROM {quote_ident(table)}"
    )
    conn.execute(backfill)
    result["steps"].append({"action": "backfill-new-fts", "ok": True})

    gov, gov_err = match_ids(conn, canonical, "governance")
    old_kw, old_err = match_ids(conn, canonical, "oldkeyword")
    result["initial_search_after_fts_only_switch"] = {
        "governance_hits": gov,
        "governance_error": gov_err,
        "oldkeyword_hits": old_kw,
        "oldkeyword_error": old_err,
        "note": "已有记录的搜索在回填后表面可用，这正是该反例的迷惑性所在",
    }

    operations = [
        {
            "op": "INSERT",
            "sql": f"INSERT INTO {quote_ident(table)} "
            "(title, body, tags, legacy_keywords) VALUES (?, ?, ?, ?)",
            "args": ("Negative Insert", "neginsertmarker body", "neg-tag", "legacy-only"),
            "post_check_sql": f"SELECT count(*) FROM {quote_ident(table)} WHERE body LIKE '%neginsertmarker%'",
            "post_check_expected": 0,
        },
        {
            "op": "UPDATE",
            "sql": f"UPDATE {quote_ident(table)} SET body = body || ? WHERE id = 1",
            "args": (" negupdatemarker",),
            "post_check_sql": f"SELECT count(*) FROM {quote_ident(table)} WHERE body LIKE '%negupdatemarker%'",
            "post_check_expected": 0,
        },
        {
            "op": "DELETE",
            "sql": f"DELETE FROM {quote_ident(table)} WHERE id = 3",
            "args": (),
            "post_check_sql": f"SELECT count(*) FROM {quote_ident(table)} WHERE id = 3",
            "post_check_expected": 1,
        },
    ]

    for operation in operations:
        conn.execute("BEGIN")
        try:
            conn.execute(operation["sql"], operation["args"])
            conn.execute("COMMIT")
            applied = True
            error = None
        except Exception as exc:  # noqa: BLE001 - we are documenting the failure
            conn.execute("ROLLBACK")
            applied = False
            error = f"{type(exc).__name__}: {exc}"
        persisted = int(conn.execute(operation["post_check_sql"]).fetchone()[0])
        result["steps"].append(
            {
                "action": f"write-{operation['op'].lower()}",
                "applied": applied,
                "error": error,
                "post_check_persisted_count": persisted,
                "post_check_expected_after_rollback": operation["post_check_expected"],
                "rollback_verified": persisted == operation["post_check_expected"],
            }
        )

    snapshot = catalog_snapshot(conn, manifest)
    evaluation = evaluate_catalog(snapshot, manifest)
    result["catalog_evaluation_ok"] = evaluation["ok"]
    result["catalog_rejected_checks"] = [
        {"id": check["id"], "name": check["name"], "detail": check["detail"]}
        for check in evaluation["checks"]
        if not check["ok"]
    ]
    result["trigger_sql"] = {trigger["name"]: trigger["sql"] for trigger in snapshot["triggers"]}
    result["all_writes_broke"] = all(
        step.get("error") is not None and step.get("rollback_verified")
        for step in result["steps"]
        if step["action"].startswith("write-")
    )
    result["approach_rejected"] = (
        result["all_writes_broke"] and result["catalog_evaluation_ok"] is False
    )
    conn.close()

    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"negative control report: {out}")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Demonstrate the FTS-only migration anti-pattern")
    default_root = Path(__file__).resolve().parent.parent
    parser.add_argument("--db", default=str(default_root / "work" / "negative_control.db"))
    parser.add_argument("--manifest", default=str(default_root / "config" / "fts_authorization.json"))
    parser.add_argument("--output", default=str(default_root / "reports" / "06_negative_control.json"))
    args = parser.parse_args(argv)
    result = run_negative_control(args.db, args.manifest, args.output)
    print(json.dumps({"approach_rejected": result["approach_rejected"],
                      "all_writes_broke": result["all_writes_broke"],
                      "catalog_ok": result["catalog_evaluation_ok"]}, ensure_ascii=False, indent=2))
    return 0 if result["approach_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
