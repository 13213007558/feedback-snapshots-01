"""Safe FTS5 column-switch migration runner.

Safety model
------------
* The canonical search entry ``<table>_fts`` and its historical triggers are
  never touched while the new index is being built. The new index is built under
  the staging name ``<table>_fts_new`` and its triggers are registered one by
  one, so a failure at "rebuild done, triggers not fully registered" leaves the
  original entry fully operational.
* The cutover runs in one explicit ``BEGIN IMMEDIATE`` transaction: drop the
  three historical triggers, drop the old FTS, create the authorized FTS,
  backfill it and create the three new triggers. Any failure rolls the whole
  switch back, restoring the original search entry.
* Every step is written to the in-database ``fts_migration_audit`` ledger and
  returned in the structured run summary.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .authorization import (
    catalog_snapshot,
    evaluate_catalog,
    quote_ident,
    quote_string_literal,
)
from .checks import backup_database

FAULT_BUILD_PARTIAL = "build_after_rebuild_triggers_partial"
FAULT_CUTOVER_MIDWAY = "cutover_after_drop_old"


class MigrationFault(RuntimeError):
    """Raised by the drill to simulate an injected DDL failure."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def render_fts_create(fts_name: str, columns: list[str], tokenize: str, content_table: str) -> str:
    column_list = ",\n    ".join(quote_ident(column) for column in columns)
    return (
        f"CREATE VIRTUAL TABLE {quote_ident(fts_name)} USING FTS5 (\n"
        f"    {column_list},\n"
        f"    tokenize={quote_string_literal(tokenize)},\n"
        f"    content={quote_ident(content_table)}\n"
        f")"
    )


def render_trigger_create(
    trigger_name: str,
    table: str,
    fts_name: str,
    columns: list[str],
    suffix: str,
) -> str:
    columns_sql = ", ".join(quote_ident(column) for column in columns)
    new_values = ", ".join(f"new.{quote_ident(column)}" for column in columns)
    old_values = ", ".join(f"old.{quote_ident(column)}" for column in columns)
    trigger_q = quote_ident(trigger_name)
    table_q = quote_ident(table)
    fts_q = quote_ident(fts_name)
    if suffix == "_ai":
        return (
            f"CREATE TRIGGER {trigger_q} AFTER INSERT ON {table_q} BEGIN\n"
            f"  INSERT INTO {fts_q} (rowid, {columns_sql}) "
            f"VALUES (new.rowid, {new_values});\n"
            f"END;"
        )
    if suffix == "_ad":
        return (
            f"CREATE TRIGGER {trigger_q} AFTER DELETE ON {table_q} BEGIN\n"
            f"  INSERT INTO {fts_q} ({fts_q}, rowid, {columns_sql}) "
            f"VALUES('delete', old.rowid, {old_values});\n"
            f"END;"
        )
    if suffix == "_au":
        return (
            f"CREATE TRIGGER {trigger_q} AFTER UPDATE ON {table_q} BEGIN\n"
            f"  INSERT INTO {fts_q} ({fts_q}, rowid, {columns_sql}) "
            f"VALUES('delete', old.rowid, {old_values});\n"
            f"  INSERT INTO {fts_q} (rowid, {columns_sql}) "
            f"VALUES (new.rowid, {new_values});\n"
            f"END;"
        )
    raise ValueError(f"unknown trigger suffix {suffix!r}")


class MigrationRunner:
    def __init__(
        self,
        db_path: str | Path,
        manifest: dict[str, Any],
        run_label: str = "migration",
        backup_dir: str | Path | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self.manifest = manifest
        self.run_label = run_label
        self.run_id = datetime.now().strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:8]
        self.backup_dir = Path(backup_dir) if backup_dir else Path(self.db_path).parent / "backups"
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        # isolation_level=None => explicit autocommit; transactions are opened by us.
        self.conn = sqlite3.connect(self.db_path, isolation_level=None)
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.executed_sql: list[dict[str, Any]] = []
        self.cutover_sql: list[dict[str, Any]] = []
        self.backups: list[str] = []
        self.staging_fts = f"{manifest['fts_entry']}_new"

    def close(self) -> None:
        self.conn.close()

    def audit(
        self,
        phase: str,
        step: str,
        status: str,
        sql_text: str | None = None,
        detail: Any = None,
    ) -> int:
        cursor = self.conn.execute(
            "INSERT INTO fts_migration_audit "
            "(run_id, run_label, phase, step, status, sql_text, detail, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self.run_id,
                self.run_label,
                phase,
                step,
                status,
                sql_text,
                json.dumps(detail, ensure_ascii=False, default=str)
                if detail is not None and not isinstance(detail, str)
                else detail,
                now_iso(),
            ),
        )
        return int(cursor.lastrowid)

    def ensure_audit_table(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS fts_migration_audit (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                run_label TEXT,
                phase TEXT NOT NULL,
                step TEXT NOT NULL,
                status TEXT NOT NULL,
                sql_text TEXT,
                detail TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        self.audit("bootstrap", "ensure-audit-table", "ok", detail="fts_migration_audit ready")

    def take_backup(self, tag: str) -> str:
        destination = self.backup_dir / f"{Path(self.db_path).stem}.{tag}.{self.run_id}.bak"
        path = backup_database(self.db_path, str(destination))
        self.backups.append(path)
        self.audit("backup", f"backup-{tag}", "ok", detail=path)
        return path

    def exec_step(self, phase: str, step: str, sql_text: str, detail: str | None = None) -> float:
        started = time.perf_counter()
        self.conn.execute(sql_text)
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        record = {"phase": phase, "step": step, "sql": sql_text, "duration_ms": duration_ms}
        self.executed_sql.append(record)
        self.audit(phase, step, "ok", sql_text=sql_text, detail=detail or f"{duration_ms} ms")
        return duration_ms

    def preflight(self) -> dict[str, Any]:
        manifest = self.manifest
        table = manifest["table"]
        columns = {
            row[1]
            for row in self.conn.execute(f"PRAGMA table_info({quote_ident(table)})").fetchall()
        }
        required = set(manifest["approved_columns"]) | set(manifest["legacy_columns"])
        missing = sorted(required - columns)
        if missing:
            raise RuntimeError(f"content table {table} is missing required columns: {missing}")
        snapshot = catalog_snapshot(self.conn, manifest)
        self.audit(
            "preflight",
            "catalog-before",
            "ok",
            detail={
                "fts_sql": snapshot["fts_sql"],
                "fts_columns": snapshot["fts_columns"],
                "trigger_names": snapshot["trigger_names"],
                "manifest_sha256": manifest.get("_manifest_sha256"),
            },
        )
        return snapshot

    def cleanup_staging(self) -> None:
        for suffix in ("_ai", "_ad", "_au"):
            name = f"{self.staging_fts}{suffix}"
            self.exec_step(
                "cleanup",
                f"drop-staging-trigger{suffix}",
                f"DROP TRIGGER IF EXISTS {quote_ident(name)}",
            )
        self.exec_step(
            "cleanup",
            "drop-staging-fts",
            f"DROP TABLE IF EXISTS {quote_ident(self.staging_fts)}",
        )

    def build_staging(self, fault: str | None) -> None:
        manifest = self.manifest
        columns = list(manifest["approved_columns"])
        staging = self.staging_fts
        table = manifest["table"]
        pk = manifest["primary_key"]

        self.exec_step(
            "build",
            "create-staging-fts",
            render_fts_create(staging, columns, manifest["tokenize"], manifest["content_table"]),
        )
        backfill_sql = (
            f"INSERT INTO {quote_ident(staging)} (rowid, {', '.join(quote_ident(c) for c in columns)}) "
            f"SELECT {quote_ident(pk)}, {', '.join(quote_ident(c) for c in columns)} "
            f"FROM {quote_ident(table)}"
        )
        self.exec_step("build", "backfill-staging", backfill_sql)

        base_count = int(
            self.conn.execute(f"SELECT count(*) FROM {quote_ident(table)}").fetchone()[0]
        )
        staging_count = int(
            self.conn.execute(f"SELECT count(*) FROM {quote_ident(staging)}").fetchone()[0]
        )
        self.audit(
            "build",
            "row-count-parity",
            "ok" if base_count == staging_count else "failed",
            detail={"base_rows": base_count, "staging_rows": staging_count},
        )
        if base_count != staging_count:
            raise RuntimeError(f"staging backfill count mismatch: {staging_count} != {base_count}")

        self.exec_step(
            "build",
            "register-staging-insert-trigger",
            render_trigger_create(f"{staging}_ai", table, staging, columns, "_ai"),
        )
        if fault == FAULT_BUILD_PARTIAL:
            self.audit(
                "build",
                "fault-injection",
                "injected_fault",
                detail="rebuild complete; only the _ai trigger is registered; _ad/_au missing",
            )
            raise MigrationFault(
                "INJECTED DDL FAILURE: staging rebuild finished but trigger registration "
                "is incomplete (_ad/_au not created)"
            )

        self.exec_step(
            "build",
            "register-staging-delete-trigger",
            render_trigger_create(f"{staging}_ad", table, staging, columns, "_ad"),
        )
        self.exec_step(
            "build",
            "register-staging-update-trigger",
            render_trigger_create(f"{staging}_au", table, staging, columns, "_au"),
        )
        for term in ("governance", "rollback"):
            rows = self.conn.execute(
                f"SELECT rowid FROM {quote_ident(staging)} WHERE {quote_ident(staging)} MATCH ?",
                (term,),
            ).fetchall()
            self.audit("build", f"staging-smoke-match-{term}", "ok", detail=[row[0] for row in rows])

    def cutover(self, fault: str | None) -> dict[str, Any]:
        manifest = self.manifest
        table = manifest["table"]
        canonical = manifest["fts_entry"]
        columns = list(manifest["approved_columns"])
        steps: list[dict[str, Any]] = []

        def record(step: str, sql_text: str) -> None:
            steps.append({"phase": "cutover", "step": step, "sql": sql_text})
            self.cutover_sql.append(steps[-1])

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            for suffix in ("_ai", "_ad", "_au"):
                sql_text = f"DROP TRIGGER IF EXISTS {quote_ident(table + suffix)}"
                self.conn.execute(sql_text)
                record(f"drop-historical-trigger{suffix}", sql_text)

            drop_fts_sql = f"DROP TABLE {quote_ident(canonical)}"
            self.conn.execute(drop_fts_sql)
            record("drop-old-fts", drop_fts_sql)

            if fault == FAULT_CUTOVER_MIDWAY:
                self.audit(
                    "cutover",
                    "fault-injection",
                    "injected_fault",
                    detail="old triggers and old FTS dropped inside transaction; new objects not created",
                )
                raise MigrationFault(
                    "INJECTED DDL FAILURE: cutover interrupted after dropping the old index "
                    "and triggers, before creating the authorized index"
                )

            create_fts_sql = render_fts_create(
                canonical, columns, manifest["tokenize"], manifest["content_table"]
            )
            self.conn.execute(create_fts_sql)
            record("create-canonical-fts", create_fts_sql)

            backfill_sql = (
                f"INSERT INTO {quote_ident(canonical)} (rowid, {', '.join(quote_ident(c) for c in columns)}) "
                f"SELECT {quote_ident(manifest['primary_key'])}, "
                f"{', '.join(quote_ident(c) for c in columns)} "
                f"FROM {quote_ident(table)}"
            )
            self.conn.execute(backfill_sql)
            record("backfill-canonical", backfill_sql)

            for suffix in ("_ai", "_ad", "_au"):
                trigger_sql = render_trigger_create(
                    f"{table}{suffix}", table, canonical, columns, suffix
                )
                self.conn.execute(trigger_sql)
                record(f"create-canonical-trigger{suffix}", trigger_sql)

            self.conn.execute("COMMIT")
            for step in steps:
                self.audit("cutover", step["step"], "ok", sql_text=step["sql"], detail="committed")
            return {"committed": True, "steps": steps}
        except Exception as exc:  # noqa: BLE001 - rollback then re-raise with ledger evidence
            self.conn.execute("ROLLBACK")
            for step in steps:
                self.audit(
                    "cutover",
                    step["step"],
                    "rolled_back",
                    sql_text=step["sql"],
                    detail=f"transaction rolled back due to: {type(exc).__name__}: {exc}",
                )
            self.audit(
                "cutover",
                "rollback-complete",
                "rollback",
                detail=f"original search entry restored: {type(exc).__name__}: {exc}",
            )
            raise

    def run(self, fault: str | None = None) -> dict[str, Any]:
        self.ensure_audit_table()
        snapshot_before = self.preflight()
        self.take_backup(f"before-{self.run_label}")
        self.cleanup_staging()
        self.build_staging(fault)
        cutover_result = self.cutover(fault)
        self.cleanup_staging()

        snapshot_after = catalog_snapshot(self.conn, self.manifest)
        evaluation = evaluate_catalog(snapshot_after, self.manifest)
        self.audit(
            "final",
            "catalog-evaluation",
            "ok" if evaluation["ok"] else "failed",
            detail={"checks": evaluation["checks"], "trigger_references": evaluation["trigger_references"]},
        )
        if not evaluation["ok"]:
            raise RuntimeError("post-migration catalog evaluation failed; see audit ledger")
        self.audit("migrate", "complete", "ok", detail="authorized FTS and triggers active")
        return {
            "run_id": self.run_id,
            "run_label": self.run_label,
            "fault": fault,
            "committed": cutover_result["committed"],
            "manifest_sha256": self.manifest.get("_manifest_sha256"),
            "catalog_before": {
                "fts_columns": snapshot_before["fts_columns"],
                "fts_sql": snapshot_before["fts_sql"],
                "trigger_names": snapshot_before["trigger_names"],
            },
            "catalog_after": {
                "fts_columns": snapshot_after["fts_columns"],
                "fts_sql": snapshot_after["fts_sql"],
                "trigger_names": snapshot_after["trigger_names"],
            },
            "evaluation": evaluation,
            "backups": self.backups,
            "executed_sql": self.executed_sql,
            "cutover_sql": self.cutover_sql,
        }


def load_ledger(db_path: str | Path) -> list[dict[str, Any]]:
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT seq, run_id, run_label, phase, step, status, sql_text, detail, created_at "
            "FROM fts_migration_audit ORDER BY seq"
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    keys = ["seq", "run_id", "run_label", "phase", "step", "status", "sql_text", "detail", "created_at"]
    return [dict(zip(keys, row)) for row in rows]
