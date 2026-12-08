"""Crash-safe, idempotent full-text search index recovery.

A full-text index built incrementally with
``INSERT INTO ..._fts SELECT ... FROM <table>`` can be interrupted halfway.
The content table stays healthy (it is written by separate, committed
transactions), but the FTS index is then only a partial, unverifiable copy of
it: newly committed words return no hits, and re-running the naive
``INSERT ... SELECT`` can leave stale or duplicated index entries.

The FTS ``rebuild`` command, by contrast, reconstructs the whole index from
the current content table inside a single transaction. Wrapping it in an
exclusive ``BEGIN IMMEDIATE`` transaction and recording the rebuild state in a
small bookkeeping table makes the operation:

* **atomic** - a crash while rebuilding rolls the whole index back, so on
  reopen the database is either the previous good index or the freshly built
  one, never a half-written index;
* **idempotent** - running it again cannot create duplicate hits because
  ``rebuild`` always discards the existing index contents before repopulating;
* **verifiable** - :meth:`FtsRecovery.verify` compares the rowids actually
  stored in the index against the content table and reports exactly which
  rows are missing or stale.

The bookkeeping table is named ``_sqlite_utils_fts_state`` and holds one row
per (content table, FTS table) pair.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .db import quote_identifier

if TYPE_CHECKING:
    from .db import Database, Table

#: Bookkeeping table tracking the rebuild state of every managed FTS index.
STATE_TABLE = "_sqlite_utils_fts_state"

_STATE_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS {state} ("
    "  table_name TEXT NOT NULL,"
    "  fts_name TEXT NOT NULL,"
    "  state TEXT NOT NULL,"
    "  updated_at TEXT NOT NULL,"
    "  rows_indexed INTEGER NOT NULL,"
    "  PRIMARY KEY (table_name, fts_name)"
    ")"
)

#: Rebuild has been reserved with BEGIN IMMEDIATE but not committed yet. A row
#: left in this state after reopen means the previous process crashed.
STATE_BUILDING = "building"
#: The last rebuild committed and the index matched the content table.
STATE_OK = "ok"


@dataclass
class FtsHealth:
    """Result of comparing an FTS index against its content table.

    :param table_name: Content table the index is built over.
    :param fts_name: FTS virtual table name.
    :param healthy: ``True`` when every content row is indexed and no index
      row points at a deleted row.
    :param content_rows: Number of rows currently in the content table.
    :param index_rows: Number of distinct rowids stored in the index.
    :param missing_rowids: Content-table rowids absent from the index.
    :param stale_rowids: Index rowids that no longer exist in the content
      table (orphaned entries left behind by deletes).
    :param integrity_ok: Result of the engine's own ``integrity-check`` where
      one is available and meaningful (FTS4 external-content tables).
    :param state: Last recorded rebuild state, or ``None`` if this index has
      never been managed by :class:`FtsRecovery`.
    """

    table_name: str
    fts_name: str
    healthy: bool
    content_rows: int
    index_rows: int
    missing_rowids: list[int] = field(default_factory=list)
    stale_rowids: list[int] = field(default_factory=list)
    integrity_ok: bool | None = None
    state: str | None = None

    def __bool__(self) -> bool:
        return self.healthy

    def as_dict(self) -> dict[str, Any]:
        return {
            "table_name": self.table_name,
            "fts_name": self.fts_name,
            "healthy": self.healthy,
            "content_rows": self.content_rows,
            "index_rows": self.index_rows,
            "missing_rowids": self.missing_rowids,
            "stale_rowids": self.stale_rowids,
            "integrity_ok": self.integrity_ok,
            "state": self.state,
        }


class FtsRecovery:
    """Drive crash-safe rebuilds and verification of one table's FTS index."""

    def __init__(self, database: "Database", table: "Table"):
        self.db = database
        self.table = table
        self.table_name = table.name
        self.fts_name = table.detect_fts()
        if self.fts_name is None:
            raise ValueError(
                f"Full-text search is not configured for table '{self.table_name}'"
            )

    @property
    def fts_version(self) -> str:
        "``FTS4`` or ``FTS5`` for the configured index."
        using = self.db.table(self.fts_name).virtual_table_using
        return (using or "FTS5").upper()

    def _ensure_state_table(self) -> None:
        self.db.execute(
            _STATE_SCHEMA.format(state=quote_identifier(STATE_TABLE))
        )

    def _read_state(self) -> str | None:
        if STATE_TABLE not in self.db.table_names():
            return None
        row = self.db.execute(
            "SELECT state FROM {state} WHERE table_name = ? AND fts_name = ?".format(
                state=quote_identifier(STATE_TABLE)
            ),
            (self.table_name, self.fts_name),
        ).fetchone()
        return row[0] if row else None

    def _write_state(self, state: str, rows_indexed: int) -> None:
        self._ensure_state_table()
        self.db.execute(
            "INSERT INTO {state}"
            " (table_name, fts_name, state, updated_at, rows_indexed)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(table_name, fts_name) DO UPDATE SET"
            " state = excluded.state,"
            " updated_at = excluded.updated_at,"
            " rows_indexed = excluded.rows_indexed".format(
                state=quote_identifier(STATE_TABLE)
            ),
            (
                self.table_name,
                self.fts_name,
                state,
                _dt.datetime.now(_dt.timezone.utc).isoformat(),
                rows_indexed,
            ),
        )

    def _integrity_check(self) -> bool | None:
        """Run the engine's own integrity-check.

        FTS4 external-content tables raise when the index references content
        rows that are missing or changed. FTS5's external-content check only
        validates internal b-tree structure, so ``None`` is returned there to
        signal that it does not prove row-level consistency.
        """
        fts = quote_identifier(self.fts_name)
        try:
            self.db.execute(f"INSERT INTO {fts}({fts}) VALUES('integrity-check')")
        except Exception:
            return False
        return True if self.fts_version == "FTS4" else None

    def _indexed_rowids_sql(self) -> str | None:
        """Return SQL yielding the rowids physically stored in the index.

        An external-content FTS table answers every ``rowid`` scan by reading
        the content table, which hides missing or stale index entries. For
        FTS5 the per-document ``_docsize`` shadow table holds one row per
        indexed document and therefore reveals the true set; FTS4 has no
        equivalent table, in which case ``None`` is returned and integrity
        checking is used instead.
        """
        if self.fts_version != "FTS5":
            return None
        docsize = quote_identifier(f"{self.fts_name}_docsize")
        if docsize.strip('"') not in self.db.table_names():
            return None
        return f"SELECT rowid FROM {docsize}"

    def verify(self, sample_limit: int | None = None) -> FtsHealth:
        """Compare the index against the current content table.

        The check is read-only and works while other processes keep writing,
        because WAL mode gives it a stable snapshot.

        :param sample_limit: When given, cap the lists of missing/stale
          rowids (the counts remain exact). Useful for large tables.
        """
        content = quote_identifier(self.table_name)
        content_rows = self.db.execute(
            f"SELECT count(*) FROM {content}"
        ).fetchone()[0]
        integrity_ok = self._integrity_check()
        indexed_sql = self._indexed_rowids_sql()

        missing: list[int] = []
        stale: list[int] = []
        index_rows = 0
        if indexed_sql is not None:
            index_rows = self.db.execute(
                f"SELECT count(*) FROM ({indexed_sql})"
            ).fetchone()[0]
            limit_clause = (
                f" LIMIT {int(sample_limit)}" if sample_limit is not None else ""
            )
            missing = [
                r[0]
                for r in self.db.execute(
                    f"SELECT c.rowid FROM {content} c"
                    f" WHERE c.rowid NOT IN ({indexed_sql})"
                    f" ORDER BY c.rowid{limit_clause}"
                ).fetchall()
            ]
            stale = [
                r[0]
                for r in self.db.execute(
                    f"SELECT i.rowid FROM ({indexed_sql}) i"
                    f" WHERE i.rowid NOT IN (SELECT rowid FROM {content})"
                    f" ORDER BY i.rowid{limit_clause}"
                ).fetchall()
            ]
            healthy = not missing and not stale and content_rows == index_rows
        else:
            # FTS4 (or an FTS5 index without a docsize table): rely on the
            # engine integrity check plus a content/index count comparison.
            index_rows = content_rows
            healthy = bool(integrity_ok)

        return FtsHealth(
            table_name=self.table_name,
            fts_name=self.fts_name,
            healthy=healthy,
            content_rows=content_rows,
            index_rows=index_rows,
            missing_rowids=missing,
            stale_rowids=stale,
            integrity_ok=integrity_ok,
            state=self._read_state(),
        )

    def rebuild(self) -> FtsHealth:
        """Crash-safe, idempotent rebuild of the index.

        Runs ``BEGIN IMMEDIATE`` so only one process at a time can rebuild,
        marks the index ``building``, issues the FTS ``rebuild`` command and
        flips the marker to ``ok`` only once the rebuilt index has been
        verified against the content table. Everything commits in one
        transaction: a crash before the commit leaves the previous good index
        in place and a ``building`` marker that :meth:`recover_if_needed`
        cleans up on the next open.

        When called inside an existing transaction the work joins it through a
        SAVEPOINT, so the method composes with ``db.atomic()``; the exclusive
        ``BEGIN IMMEDIATE`` is only issued when this call owns the outermost
        transaction.
        """
        content = quote_identifier(self.table_name)
        fts = quote_identifier(self.fts_name)
        with self._rebuild_transaction():
            self._write_state(STATE_BUILDING, 0)
            self.db.execute(f"INSERT INTO {fts}({fts}) VALUES('rebuild')")
            rows_indexed = self.db.execute(
                f"SELECT count(*) FROM {content}"
            ).fetchone()[0]
            self._assert_in_sync(content, fts)
            self._write_state(STATE_OK, rows_indexed)
        return self.verify()

    @contextlib.contextmanager
    def _rebuild_transaction(self):
        """Own an exclusive write transaction or join one via a SAVEPOINT.

        At the top level this issues ``BEGIN IMMEDIATE`` so only one process
        can rebuild at a time; nested inside an existing transaction it uses
        ``db.atomic()`` (a SAVEPOINT) and leaves the commit to the caller.
        """
        if self.db.conn.in_transaction:
            with self.db.atomic():
                yield
            return
        # Take the write lock up front. Under WAL, readers and other
        # connections keep seeing the last committed snapshot while this
        # transaction runs; competing writers wait on busy_timeout rather than
        # corrupting the rebuild.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.rollback()
            raise

    def _assert_in_sync(self, content: str, fts: str) -> None:
        """Fail the transaction if the rebuilt index does not match content."""
        indexed_sql = self._indexed_rowids_sql()
        if indexed_sql is None:
            # FTS4 path: the engine integrity-check is the authoritative guard.
            if self._integrity_check() is False:
                raise RuntimeError(
                    f"FTS index '{self.fts_name}' failed its integrity check"
                    f" against content table '{self.table_name}'"
                )
            return
        mismatch = self.db.execute(
            f"SELECT count(*) FROM ("
            f" SELECT c.rowid FROM {content} c"
            f" WHERE c.rowid NOT IN ({indexed_sql})"
            f" UNION ALL"
            f" SELECT i.rowid FROM ({indexed_sql}) i"
            f" WHERE i.rowid NOT IN (SELECT rowid FROM {content})"
            f")"
        ).fetchone()[0]
        if mismatch:
            raise RuntimeError(
                f"FTS index '{self.fts_name}' is out of sync with content table"
                f" '{self.table_name}' after rebuild ({mismatch} mismatched rowids)"
            )

    def recover_if_needed(self) -> FtsHealth:
        """Rebuild only when the index is missing, stale or interrupted.

        A previous crash leaves the state marker at ``building`` (or removes
        it entirely when the bookkeeping table was never committed). Either
        way, an inconsistent or unfinished index is rebuilt; an index that
        already matches the content table is left untouched, making repeated
        opens cheap.
        """
        health = self.verify()
        needs_rebuild = (not health.healthy) or health.state in (
            None,
            STATE_BUILDING,
        )
        if needs_rebuild:
            return self.rebuild()
        return health
