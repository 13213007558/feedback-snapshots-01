"""Small read-only check helpers shared by the drills and the verifier."""
from __future__ import annotations

import sqlite3
from typing import Any

from .authorization import quote_ident


def match_ids(conn: sqlite3.Connection, fts_name: str, term: str) -> tuple[list[int], str | None]:
    """Return rowids matched by ``fts_name MATCH term`` and any error text."""
    sql = (
        f"SELECT rowid FROM {quote_ident(fts_name)} "
        f"WHERE {quote_ident(fts_name)} MATCH ? ORDER BY rowid"
    )
    try:
        rows = conn.execute(sql, (term,)).fetchall()
        return [int(row[0]) for row in rows], None
    except Exception as exc:  # noqa: BLE001 - reported as evidence
        return [], f"{type(exc).__name__}: {exc}"


def like_oracle_ids(
    conn: sqlite3.Connection, table: str, columns: list[str], term: str, pk: str = "id"
) -> list[int]:
    """Independent substring oracle over the approved columns."""
    predicate = " OR ".join(f"{quote_ident(column)} LIKE ?" for column in columns)
    sql = f"SELECT {quote_ident(pk)} FROM {quote_ident(table)} WHERE {predicate} ORDER BY {quote_ident(pk)}"
    args = [f"%{term}%"] * len(columns)
    return [int(row[0]) for row in conn.execute(sql, args).fetchall()]


def table_row_count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT count(*) FROM {quote_ident(table)}").fetchone()[0])


def fts_rowid_count(conn: sqlite3.Connection, fts_name: str, rowid: int) -> int:
    return int(
        conn.execute(
            f"SELECT count(*) FROM {quote_ident(fts_name)} WHERE rowid = ?", (rowid,)
        ).fetchone()[0]
    )


def backup_database(src_path: str, dst_path: str) -> str:
    """Online-consistent copy using the SQLite backup API."""
    from pathlib import Path

    Path(dst_path).parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(src_path)
    target = sqlite3.connect(dst_path)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    return dst_path
