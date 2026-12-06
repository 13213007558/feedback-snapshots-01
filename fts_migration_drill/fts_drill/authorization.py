"""Authorization manifest loading plus catalog/trigger audit helpers."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any


def quote_ident(name: str) -> str:
    """Quote a SQL identifier the same way SQLite accepts double-quoted names."""
    return '"' + str(name).replace('"', '""') + '"'


def quote_string_literal(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def load_manifest(path: str | Path) -> dict[str, Any]:
    manifest_path = Path(path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    required = [
        "table",
        "primary_key",
        "fts_entry",
        "tokenize",
        "content_table",
        "legacy_columns",
        "approved_columns",
    ]
    missing = [key for key in required if key not in manifest]
    if missing:
        raise ValueError(f"authorization manifest {manifest_path} missing keys: {missing}")
    if list(manifest["approved_columns"]) == list(manifest["legacy_columns"]):
        raise ValueError("approved_columns must differ from legacy_columns for this migration")
    manifest["_manifest_path"] = str(manifest_path.resolve())
    manifest["_manifest_sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    return manifest


# Matches new.<col> / old.<col> with quoted, bracketed, backtick or bare names.
_PREFIXED_COL_RE = re.compile(
    r"\b(?:new|old)\s*\.\s*"
    r'(?:"([^"]+)"|\[([^\]]+)\]|`([^`]+)`|([A-Za-z_][A-Za-z0-9_]*))',
    re.IGNORECASE,
)


def trigger_referenced_columns(trigger_sql: str) -> set[str]:
    """Return base-table columns referenced via NEW./OLD. in a trigger body."""
    columns: set[str] = set()
    for match in _PREFIXED_COL_RE.finditer(trigger_sql or ""):
        column = next(group for group in match.groups() if group is not None)
        if column != "rowid":
            columns.add(column)
    return columns


def sql_mentions_identifier(sql: str, name: str) -> bool:
    """True when ``name`` appears as a quoted or bare SQL identifier."""
    pattern = (
        r'(?:"' + re.escape(name) + r'"'
        r'|\[' + re.escape(name) + r'\]'
        r'|`' + re.escape(name) + r'`'
        r'|(?<![A-Za-z0-9_])' + re.escape(name) + r'(?![A-Za-z0-9_]))'
    )
    return re.search(pattern, sql or "", re.IGNORECASE) is not None


def fts_declared_columns(conn: sqlite3.Connection, fts_name: str) -> list[str]:
    rows = conn.execute(f"PRAGMA table_info({quote_ident(fts_name)})").fetchall()
    return [row[1] for row in rows]


def catalog_snapshot(conn: sqlite3.Connection, manifest: dict[str, Any]) -> dict[str, Any]:
    table = manifest["table"]
    fts_name = manifest["fts_entry"]
    master_rows = conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()

    triggers = [
        {"name": name, "table": tbl_name, "sql": sql}
        for obj_type, name, tbl_name, sql in master_rows
        if obj_type == "trigger" and tbl_name == table
    ]
    fts_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
        (fts_name,),
    ).fetchone()
    staging_like = sorted(
        name
        for obj_type, name, _tbl, _sql in master_rows
        if "fts_new" in name and obj_type in ("table", "trigger")
    )
    return {
        "table_exists": conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
        is not None,
        "fts_exists": fts_row is not None,
        "fts_sql": fts_row[0] if fts_row else None,
        "fts_columns": fts_declared_columns(conn, fts_name) if fts_row else [],
        "triggers": triggers,
        "trigger_names": [trigger["name"] for trigger in triggers],
        "staging_leftovers": staging_like,
        "audit_table_exists": conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fts_migration_audit'"
        ).fetchone()
        is not None,
    }


def evaluate_catalog(snapshot: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    approved = list(manifest["approved_columns"])
    approved_set = set(approved)
    deauthorized = list(manifest.get("deauthorized_columns", []))
    table = manifest["table"]
    expected_triggers = {f"{table}_ai", f"{table}_ad", f"{table}_au"}
    checks: list[dict[str, Any]] = []

    def add(check_id: str, name: str, ok: bool, detail: Any) -> None:
        checks.append({"id": check_id, "name": name, "ok": bool(ok), "detail": detail})

    add("base-table", f"内容表 {table} 存在", snapshot["table_exists"], table)
    add("fts-entry", f"规范搜索入口 {manifest['fts_entry']} 存在", snapshot["fts_exists"],
        manifest["fts_entry"])
    add(
        "fts-columns",
        "FTS 虚表实际列与授权清单逐项一致",
        snapshot["fts_columns"] == approved,
        {"actual": snapshot["fts_columns"], "approved": approved},
    )
    actual_triggers = set(snapshot["trigger_names"])
    add(
        "trigger-inventory",
        "同步触发器为 sqlite-utils 约定的 _ai/_ad/_au 三件套且无历史残留",
        actual_triggers == expected_triggers,
        {"actual": sorted(actual_triggers), "expected": sorted(expected_triggers)},
    )

    references: dict[str, list[str]] = {}
    for trigger in snapshot["triggers"]:
        name = trigger["name"]
        sql = trigger["sql"] or ""
        referenced = trigger_referenced_columns(sql)
        references[name] = sorted(referenced)
        add(
            f"trigger-columns-{name}",
            f"触发器 {name} 的 NEW/OLD 引用恰好是获准列",
            referenced == approved_set,
            {"referenced": sorted(referenced), "approved": approved},
        )
        leaked = sorted(referenced & set(deauthorized))
        add(
            f"trigger-prefixed-deauth-{name}",
            f"触发器 {name} 未通过 NEW./OLD. 引用失权列",
            not leaked,
            {"deauthorized_references": leaked},
        )
        full_text_leaks = [col for col in deauthorized if sql_mentions_identifier(sql, col)]
        add(
            f"trigger-sql-deauth-{name}",
            f"触发器 {name} 的 SQL 文本不包含任何失权列标识符",
            not full_text_leaks,
            {"deauthorized_mentions": full_text_leaks},
        )

    add(
        "no-staging-leftover",
        "切换后无 fts_new 暂存对象残留",
        not snapshot["staging_leftovers"],
        snapshot["staging_leftovers"],
    )
    return {"ok": all(check["ok"] for check in checks), "checks": checks, "trigger_references": references}
