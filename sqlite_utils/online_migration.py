"""
Crash-safe, resumable online migration for continuously-written tables.

This module implements :class:`OnlineMigration`, a copy-forward table
migration (change column types, rename or drop columns, adjust indexes)
designed for tables that keep receiving writes while the migration runs.

Guarantees:

* **Crash safety** - every step is committed in its own transaction and
  recorded in a state table, so a process that is killed at any point can
  be resumed later and will deliver exactly one generation of data + schema.
* **No lost writes** - triggers on the source table capture every committed
  insert/update/delete into a log table inside the same transaction as the
  write itself, so a write that was confirmed can never be skipped by the
  copy. The log is replayed into the new table after every batch and one
  final time inside the atomic swap transaction.
* **Reader isolation** - in WAL mode long-running readers keep their
  snapshot for the whole migration; the schema and data switch over in a
  single atomic transaction, so a reader never sees a torn state such as
  new columns with old indexes.
* **Bounded read latency** - the copy runs in small batches, each committed
  separately, so single reads are not stalled by the migration.

Usage::

    from sqlite_utils import Database
    from sqlite_utils.online_migration import OnlineMigration

    db = Database("data.db")
    OnlineMigration(
        db,
        "items",
        types={"price": float},
        add_indexes=[["price"]],
        drop_indexes=["idx_items_name"],
    ).run()

If the process dies, construct the same ``OnlineMigration`` again (or call
:meth:`OnlineMigration.recover_all`) and ``run()`` resumes from the last
committed step.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from typing import Any, Callable, Iterable

from .db import DEFAULT, Database, quote_identifier

__all__ = [
    "OnlineMigration",
    "OnlineMigrationError",
    "MigrationSpecMismatchError",
    "STATE_TABLE",
]

STATE_TABLE = "_sqlite_utils_online_migrations"

_PY_TYPE_NAMES = {"float": float, "int": int, "str": str, "bytes": bytes}

_INDEX_SQL_RE = re.compile(
    r"CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(\"[^\"]+\"|\[[^\]]+\]|[^\s(]+)\s+ON\s+(\"[^\"]+\"|\[[^\]]+\]|[^\s(]+)\s*\(",
    re.IGNORECASE,
)


class OnlineMigrationError(Exception):
    """Base error raised by :class:`OnlineMigration`."""


class MigrationSpecMismatchError(OnlineMigrationError):
    """Raised when resuming a migration with different parameters."""


def _quote(name: str) -> str:
    return quote_identifier(name)


def _unquote(identifier: str) -> str:
    if identifier.startswith("[") and identifier.endswith("]"):
        return identifier[1:-1]
    if identifier.startswith('"') and identifier.endswith('"'):
        return identifier[1:-1]
    if identifier.startswith("`") and identifier.endswith("`"):
        return identifier[1:-1]
    return identifier


def _normalize_sql(sql: str) -> str:
    sql = sql.strip().rstrip(";")
    for char in '[]"`':
        sql = sql.replace(char, "")
    return " ".join(sql.split())


def _index_name_from_sql(sql: str) -> str:
    match = _INDEX_SQL_RE.match(sql.strip())
    if not match:
        raise OnlineMigrationError(f"Could not parse index SQL: {sql!r}")
    return _unquote(match.group(2))


class OnlineMigration:
    """
    A crash-safe, resumable online migration of a single table.

    Parameters mirror :meth:`sqlite_utils.db.Table.transform`, plus:

    :param add_indexes: List of column lists to index on the new table,
      for example ``[["price"], ["category", "price"]]``
    :param drop_indexes: Names of existing indexes that should not be
      recreated on the new table
    :param batch_size: Rows copied per transaction while migrating
    :param keep_old: Keep the pre-migration table under a backup name
      instead of dropping it during cleanup
    :param migration_id: Stable identifier for this migration; defaults to
      a hash of the migration parameters
    :param on_batch: Optional callback invoked with the migration after
      each committed copy batch (used by tests to inject failures)
    :param before_swap: Optional callback invoked inside the swap
      transaction just before it commits (used by tests to inject failures)
    """

    def __init__(
        self,
        db: Database,
        table: str,
        *,
        types: dict | None = None,
        rename: dict | None = None,
        drop: Iterable | None = None,
        pk: Any = DEFAULT,
        not_null: Any = None,
        defaults: dict | None = None,
        column_order: list[str] | None = None,
        drop_foreign_keys: Iterable | None = None,
        add_foreign_keys: Any = None,
        foreign_keys: Any = None,
        strict: bool | None = None,
        add_indexes: Iterable[Iterable[str]] | None = None,
        drop_indexes: Iterable[str] | None = None,
        batch_size: int = 1000,
        keep_old: bool = False,
        migration_id: str | None = None,
        on_batch: Callable[["OnlineMigration"], None] | None = None,
        before_swap: Callable[["OnlineMigration"], None] | None = None,
    ):
        self.db = db
        self.table_name = table
        self.types = types or {}
        self.rename = rename or {}
        self.drop = set(drop or [])
        self.pk = pk
        self.not_null = not_null
        self.defaults = defaults
        self.column_order = column_order
        self.drop_foreign_keys = drop_foreign_keys
        self.add_foreign_keys = add_foreign_keys
        self.foreign_keys = foreign_keys
        self.strict = strict
        self.add_indexes = [list(columns) for columns in (add_indexes or [])]
        self.drop_indexes = list(drop_indexes or [])
        self.batch_size = batch_size
        self.keep_old = keep_old
        self.on_batch = on_batch
        self.before_swap = before_swap
        self._params = self._serialize_params()
        self._fingerprint = hashlib.sha1(
            json.dumps(self._params, sort_keys=True, default=repr).encode()
        ).hexdigest()[:16]
        self.migration_id = migration_id or f"m{self._fingerprint}"
        self.new_table = f"{table}_new_{self.migration_id}"
        self.log_table = f"__om_{self.migration_id}_log"
        self.backup_table = f"__om_{self.migration_id}_old"
        self._spec: dict[str, Any] | None = None

    # -- parameter serialization (for crash-safe resume) -----------------

    def _serialize_params(self) -> dict[str, Any]:
        def ser(obj: Any) -> Any:
            if isinstance(obj, type):
                return {"__pytype__": obj.__name__}
            if obj is DEFAULT:
                return "__DEFAULT__"
            if isinstance(obj, dict):
                return {str(key): ser(value) for key, value in obj.items()}
            if isinstance(obj, (set, frozenset)):
                return {"__set__": sorted(ser(value) for value in obj)}
            if isinstance(obj, (list, tuple)):
                return [ser(value) for value in obj]
            return obj

        return {
            "table": self.table_name,
            "types": ser(self.types),
            "rename": ser(self.rename),
            "drop": ser(self.drop),
            "pk": ser(self.pk),
            "not_null": ser(self.not_null),
            "defaults": ser(self.defaults),
            "column_order": ser(self.column_order),
            "strict": self.strict,
            "add_indexes": ser(self.add_indexes),
            "drop_indexes": ser(self.drop_indexes),
            "keep_old": self.keep_old,
            "batch_size": self.batch_size,
            "has_fk_params": bool(
                self.drop_foreign_keys or self.add_foreign_keys or self.foreign_keys
            ),
        }

    @staticmethod
    def _deserialize(value: Any) -> Any:
        if isinstance(value, dict):
            if "__pytype__" in value:
                return _PY_TYPE_NAMES[value["__pytype__"]]
            if "__set__" in value:
                return set(value["__set__"])
            return {key: OnlineMigration._deserialize(v) for key, v in value.items()}
        if isinstance(value, list):
            return [OnlineMigration._deserialize(v) for v in value]
        if value == "__DEFAULT__":
            return DEFAULT
        return value

    # -- state table ------------------------------------------------------

    def _ensure_state_table(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS {} ("
            "migration_id TEXT PRIMARY KEY, "
            "table_name TEXT NOT NULL, "
            "phase TEXT NOT NULL, "
            "cursor_rowid INTEGER NOT NULL DEFAULT 0, "
            "spec TEXT NOT NULL, "
            "updated_at REAL NOT NULL)".format(_quote(STATE_TABLE))
        )

    def _load_state(self, conn: sqlite3.Connection) -> dict[str, Any] | None:
        if not conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (STATE_TABLE,),
        ).fetchone():
            return None
        row = conn.execute(
            "SELECT phase, cursor_rowid, spec FROM {} WHERE migration_id = ?".format(
                _quote(STATE_TABLE)
            ),
            (self.migration_id,),
        ).fetchone()
        if row is None:
            return None
        return {"phase": row[0], "cursor": row[1], "spec": json.loads(row[2])}

    def _migration_id_for_table(self, conn: sqlite3.Connection) -> str | None:
        if not conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (STATE_TABLE,),
        ).fetchone():
            return None
        row = conn.execute(
            "SELECT migration_id FROM {} WHERE table_name = ?".format(
                _quote(STATE_TABLE)
            ),
            (self.table_name,),
        ).fetchone()
        return row[0] if row else None

    def _update_state(
        self, conn: sqlite3.Connection, phase: str, cursor: int | None = None
    ) -> None:
        if cursor is None:
            conn.execute(
                "UPDATE {} SET phase = ?, updated_at = ? "
                "WHERE migration_id = ?".format(_quote(STATE_TABLE)),
                (phase, time.time(), self.migration_id),
            )
        else:
            conn.execute(
                "UPDATE {} SET phase = ?, cursor_rowid = ?, updated_at = ? "
                "WHERE migration_id = ?".format(_quote(STATE_TABLE)),
                (phase, cursor, time.time(), self.migration_id),
            )

    # -- spec construction --------------------------------------------------

    def _build_spec(self) -> dict[str, Any]:
        table = self.db[self.table_name]
        if not table.exists():
            raise OnlineMigrationError(f"Table {self.table_name!r} does not exist")
        if "without rowid" in table.schema.lower():
            raise OnlineMigrationError(
                "OnlineMigration requires a table with a rowid "
                "(WITHOUT ROWID tables are not supported)"
            )
        sqls = table.transform_sql(
            types=self.types,
            rename=self.rename,
            drop=self.drop,
            pk=self.pk,
            not_null=self.not_null,
            defaults=self.defaults,
            drop_foreign_keys=self.drop_foreign_keys,
            add_foreign_keys=self.add_foreign_keys,
            foreign_keys=self.foreign_keys,
            column_order=self.column_order,
            tmp_suffix=self.migration_id,
            strict=self.strict,
        )
        create_table_sql = sqls[0]
        copy_sql = sqls[1].strip().rstrip(";")
        if not copy_sql.upper().startswith("INSERT INTO"):
            raise OnlineMigrationError(
                f"Unexpected copy SQL generated by transform_sql: {copy_sql!r}"
            )
        copy_sql = "INSERT OR REPLACE INTO" + copy_sql[len("INSERT INTO") :]
        index_sqls = [
            sql.strip().rstrip(";")
            for sql in sqls
            if _INDEX_SQL_RE.match(sql.strip())
        ]
        dropped = {name.lower() for name in self.drop_indexes}
        index_sqls = [
            sql
            for sql in index_sqls
            if _index_name_from_sql(sql).lower() not in dropped
        ]
        existing_index_names = {_index_name_from_sql(sql).lower() for sql in index_sqls}
        for columns in self.add_indexes:
            index_name = "idx_{}_{}".format(
                self.table_name.replace(" ", "_"), "_".join(columns)
            )
            if index_name.lower() in existing_index_names:
                continue
            index_sqls.append(
                "CREATE INDEX {} ON {} ({})".format(
                    _quote(index_name),
                    _quote(self.table_name),
                    ", ".join(_quote(column) for column in columns),
                )
            )
        sequence_sqls = [sql for sql in sqls if "sqlite_sequence" in sql]
        expected_schema = create_table_sql.replace(
            _quote(self.new_table), _quote(self.table_name)
        )
        if self.new_table in expected_schema:
            expected_schema = expected_schema.replace(self.new_table, self.table_name)
        return {
            "fingerprint": self._fingerprint,
            "params": self._params,
            "create_table_sql": create_table_sql,
            "copy_sql": copy_sql,
            "index_sqls": index_sqls,
            "index_names": [_index_name_from_sql(sql) for sql in index_sqls],
            "sequence_sqls": sequence_sqls,
            "expected_schema": expected_schema,
        }

    # -- transaction helper -------------------------------------------------

    @staticmethod
    def _transaction(conn: sqlite3.Connection):
        class _Txn:
            def __enter__(self):
                conn.execute("BEGIN IMMEDIATE")
                return conn

            def __exit__(self, exc_type, exc_value, traceback):
                if exc_type is None:
                    conn.execute("COMMIT")
                elif conn.in_transaction:
                    conn.execute("ROLLBACK")
                return False

        return _Txn()

    # -- phases ---------------------------------------------------------------

    def _init_phase(self, conn: sqlite3.Connection, spec: dict[str, Any]) -> None:
        triggers = []
        for suffix, timing, op, row_ref in (
            ("ins", "AFTER INSERT", "i", "NEW.rowid"),
            ("upd", "AFTER UPDATE", "u", "NEW.rowid"),
            ("del", "AFTER DELETE", "d", "OLD.rowid"),
        ):
            triggers.append(
                "CREATE TRIGGER {} {} ON {} BEGIN "
                "INSERT INTO {} (op, rowid) VALUES ('{}', {}); "
                "END".format(
                    _quote(f"__om_{self.migration_id}_{suffix}"),
                    timing,
                    _quote(self.table_name),
                    _quote(self.log_table),
                    op,
                    row_ref,
                )
            )
        with self._transaction(conn):
            self._ensure_state_table(conn)
            conn.execute(spec["create_table_sql"])
            conn.execute(
                "CREATE TABLE {} ("
                "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                "op TEXT NOT NULL, "
                "rowid INTEGER NOT NULL)".format(_quote(self.log_table))
            )
            for trigger_sql in triggers:
                conn.execute(trigger_sql)
            conn.execute(
                "INSERT INTO {} (migration_id, table_name, phase, cursor_rowid, "
                "spec, updated_at) VALUES (?, ?, 'copy', 0, ?, ?)".format(
                    _quote(STATE_TABLE)
                ),
                (self.migration_id, self.table_name, json.dumps(spec), time.time()),
            )

    def _replay_log(self, conn: sqlite3.Connection) -> None:
        spec = self._spec
        assert spec is not None
        ranked = (
            "SELECT rowid, op FROM ("
            "SELECT rowid, op, ROW_NUMBER() OVER "
            "(PARTITION BY rowid ORDER BY seq DESC) AS rn FROM {log}"
            ") WHERE rn = 1"
        ).format(log=_quote(self.log_table))
        conn.execute(
            "DELETE FROM {new} WHERE rowid IN "
            "(SELECT rowid FROM ({ranked}) WHERE op = 'd')".format(
                new=_quote(self.new_table), ranked=ranked
            )
        )
        conn.execute(
            "{copy} WHERE rowid IN "
            "(SELECT rowid FROM ({ranked}) WHERE op != 'd')".format(
                copy=spec["copy_sql"], ranked=ranked
            )
        )
        conn.execute("DELETE FROM {}".format(_quote(self.log_table)))

    def _copy_phase(self, conn: sqlite3.Connection, cursor: int) -> None:
        spec = self._spec
        assert spec is not None
        while True:
            with self._transaction(conn):
                row = conn.execute(
                    "SELECT MAX(rowid) FROM (SELECT rowid FROM {} "
                    "WHERE rowid > ? ORDER BY rowid LIMIT ?)".format(
                        _quote(self.table_name)
                    ),
                    (cursor, self.batch_size),
                ).fetchone()
                new_cursor = row[0] if row else None
                pending = conn.execute(
                    "SELECT COUNT(*) FROM {}".format(_quote(self.log_table))
                ).fetchone()[0]
                if new_cursor is not None:
                    conn.execute(
                        spec["copy_sql"] + " WHERE rowid > ? AND rowid <= ?",
                        (cursor, new_cursor),
                    )
                    cursor = new_cursor
                self._replay_log(conn)
                done = new_cursor is None and pending == 0
                self._update_state(conn, "swap" if done else "copy", cursor)
            if self.on_batch is not None:
                self.on_batch(self)
            if done:
                return

    def _swap_phase(self, conn: sqlite3.Connection) -> None:
        spec = self._spec
        assert spec is not None
        foreign_keys_was_on = bool(
            conn.execute("PRAGMA foreign_keys").fetchone()[0]
        )
        if foreign_keys_was_on:
            conn.execute("PRAGMA foreign_keys=OFF")
        legacy_row = conn.execute("PRAGMA legacy_alter_table").fetchone()
        legacy_was_on = bool(legacy_row and legacy_row[0])
        try:
            with self._transaction(conn):
                self._replay_log(conn)
                conn.execute("PRAGMA legacy_alter_table=ON")
                conn.execute(
                    "ALTER TABLE {} RENAME TO {}".format(
                        _quote(self.table_name), _quote(self.backup_table)
                    )
                )
                conn.execute(
                    "ALTER TABLE {} RENAME TO {}".format(
                        _quote(self.new_table), _quote(self.table_name)
                    )
                )
                conn.execute(
                    "PRAGMA legacy_alter_table={}".format(
                        "ON" if legacy_was_on else "OFF"
                    )
                )
                for suffix in ("ins", "upd", "del"):
                    conn.execute(
                        "DROP TRIGGER IF EXISTS {}".format(
                            _quote(f"__om_{self.migration_id}_{suffix}")
                        )
                    )
                for index_name in spec["index_names"]:
                    conn.execute(
                        "DROP INDEX IF EXISTS {}".format(_quote(index_name))
                    )
                for index_sql in spec["index_sqls"]:
                    conn.execute(index_sql)
                for sequence_sql in spec["sequence_sqls"]:
                    conn.execute(sequence_sql)
                if foreign_keys_was_on:
                    violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                    if violations:
                        raise sqlite3.IntegrityError("FOREIGN KEY constraint failed")
                self._update_state(conn, "cleanup")
                if self.before_swap is not None:
                    self.before_swap(self)
        finally:
            if foreign_keys_was_on:
                conn.execute("PRAGMA foreign_keys=ON")

    def _cleanup_phase(self, conn: sqlite3.Connection) -> None:
        with self._transaction(conn):
            if not self.keep_old:
                conn.execute(
                    "DROP TABLE IF EXISTS {}".format(_quote(self.backup_table))
                )
            conn.execute("DROP TABLE IF EXISTS {}".format(_quote(self.log_table)))
            conn.execute(
                "DELETE FROM {} WHERE migration_id = ?".format(_quote(STATE_TABLE)),
                (self.migration_id,),
            )

    # -- public API -----------------------------------------------------------

    def run(self) -> "OnlineMigration":
        """
        Run the migration to completion, resuming from the last committed
        step if a previous attempt was interrupted.
        """
        conn = self.db.conn
        if conn.in_transaction:
            raise OnlineMigrationError(
                "OnlineMigration.run() must be called outside of a transaction"
            )
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            self.db.enable_wal()
        except sqlite3.OperationalError:
            pass
        state = self._load_state(conn)
        if state is None:
            other = self._migration_id_for_table(conn)
            if other is not None:
                raise MigrationSpecMismatchError(
                    "A different migration ({!r}) is already in progress for "
                    "table {!r}; resume it with the original parameters".format(
                        other, self.table_name
                    )
                )
            spec = self._build_spec()
            self._init_phase(conn, spec)
            self._spec = spec
            phase = "copy"
            cursor = 0
        else:
            spec = state["spec"]
            if spec.get("fingerprint") != self._fingerprint:
                raise MigrationSpecMismatchError(
                    "A migration with id {!r} is already in progress for table "
                    "{!r} but with different parameters".format(
                        self.migration_id, self.table_name
                    )
                )
            self._spec = spec
            phase = state["phase"]
            cursor = state["cursor"]
        if phase == "copy":
            self._copy_phase(conn, cursor)
            phase = "swap"
        if phase == "swap":
            self._swap_phase(conn)
            phase = "cleanup"
        self._cleanup_phase(conn)
        return self

    def verify(self) -> dict[str, Any]:
        """
        Check that the live schema matches what this migration should have
        delivered. Returns a report dict; ``report["ok"]`` is True when the
        schema, constraints and indexes all match the migration spec.
        """
        if self._spec is None:
            state = self._load_state(self.db.conn)
            if state is not None:
                self._spec = state["spec"]
            else:
                self._spec = self._build_spec()
        spec = self._spec
        report: dict[str, Any] = {}
        table = self.db[self.table_name]
        report["schema_ok"] = _normalize_sql(table.schema) == _normalize_sql(
            spec["expected_schema"]
        )
        actual_indexes = {
            index.name
            for index in table.indexes
            if not index.name.startswith("sqlite_autoindex_")
        }
        report["indexes_ok"] = actual_indexes == set(spec["index_names"])
        report["foreign_key_violations"] = self.db.conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()
        report["integrity"] = self.db.conn.execute("PRAGMA integrity_check").fetchone()[
            0
        ]
        report["ok"] = (
            report["schema_ok"]
            and report["indexes_ok"]
            and not report["foreign_key_violations"]
            and report["integrity"] == "ok"
        )
        return report

    @classmethod
    def pending(cls, db: Database) -> list[dict[str, Any]]:
        """Return state rows for migrations that have not completed."""
        conn = db.conn
        if not conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (STATE_TABLE,),
        ).fetchone():
            return []
        return [
            {
                "migration_id": row[0],
                "table": row[1],
                "phase": row[2],
                "cursor": row[3],
            }
            for row in conn.execute(
                "SELECT migration_id, table_name, phase, cursor_rowid "
                "FROM {} ORDER BY migration_id".format(_quote(STATE_TABLE))
            )
        ]

    @classmethod
    def recover_all(cls, db: Database, **run_kwargs: Any) -> list["OnlineMigration"]:
        """
        Resume and finish every interrupted migration recorded in the
        database. Extra keyword arguments (for example ``on_batch``) are
        passed through to each :class:`OnlineMigration`.
        """
        conn = db.conn
        if not conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (STATE_TABLE,),
        ).fetchone():
            return []
        rows = conn.execute(
            "SELECT migration_id, spec FROM {} ORDER BY migration_id".format(
                _quote(STATE_TABLE)
            )
        ).fetchall()
        recovered = []
        for migration_id, spec_json in rows:
            params = json.loads(spec_json)["params"]
            if params.get("has_fk_params"):
                raise OnlineMigrationError(
                    "recover_all() cannot reconstruct foreign key parameters for "
                    f"migration {migration_id!r}; resume it by constructing "
                    "OnlineMigration with the original arguments instead"
                )
            migration = cls(
                db,
                params["table"],
                types=cls._deserialize(params["types"]),
                rename=params["rename"],
                drop=cls._deserialize(params["drop"]),
                pk=cls._deserialize(params["pk"]),
                not_null=cls._deserialize(params["not_null"]),
                defaults=params["defaults"],
                column_order=params["column_order"],
                strict=params["strict"],
                add_indexes=params["add_indexes"],
                drop_indexes=params["drop_indexes"],
                batch_size=params["batch_size"],
                keep_old=params["keep_old"],
                migration_id=migration_id,
                **run_kwargs,
            )
            migration.run()
            recovered.append(migration)
        return recovered
