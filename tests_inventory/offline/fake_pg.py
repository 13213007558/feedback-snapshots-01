"""Minimal in-memory stand-in for the PostgreSQL statements used by the
inventory package, so coordination/reconciliation logic can run without a
live database.

Models the semantics the real schema relies on:

* changes are private to the connection until ``commit``;
* a deferred foreign key checked at ``SET CONSTRAINTS ALL IMMEDIATE`` and at
  commit, raising ``ForeignKeyViolation`` (sqlstate 23503);
* unique/primary-key conflicts and ``ON CONFLICT`` upserts;
* row counts for the queries the store issues.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from psycopg import errors as pg_errors


@dataclass
class _Item:
    batch_id: int
    line_no: int
    payload: str
    seq: int


class FakeCursor:
    def __init__(self, db: "FakeDatabase", conn: "FakeConn"):
        self._db = db
        self._conn = conn
        self._rows: list[tuple] = []
        self.rowcount = 0

    def execute(self, sql: str, params=None):
        self._rows = []
        self.rowcount = 0
        self._db.dispatch(self._conn, " ".join(sql.split()), params or (), self)
        return self

    def fetchone(self):
        return self._rows.pop(0) if self._rows else None

    def fetchall(self):
        rows = self._rows
        self._rows = []
        return rows

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeConn:
    def __init__(self, db: "FakeDatabase"):
        self._db = db
        self.autocommit = False
        # Per-connection working copy while a transaction is open; None means
        # no transaction has started yet.
        self._view: dict | None = None
        self._drop_on_commit = False
        db.open_connection(self)

    def execute(self, sql: str, params=None):
        cur = FakeCursor(self._db, self)
        cur.execute(sql, params)
        return cur

    def cursor(self, row_factory=None):
        return FakeCursor(self._db, self)

    def commit(self):
        if self._drop_on_commit:
            self._drop_on_commit = False
            raise ConnectionResetError("connection closed during commit")
        self._db.commit(self)

    def rollback(self):
        # A rollback after a failed commit represents reconnect/recovery:
        # clear the one-shot drop flag alongside the working copy.
        self._drop_on_commit = False
        self._db.rollback(self)

    def close(self):
        self._db.close_connection(self)


@dataclass
class FakeDatabase:
    batches: dict[int, dict] = field(default_factory=dict)
    items: dict[tuple[int, int], _Item] = field(default_factory=dict)
    ledger: dict[int, dict] = field(default_factory=dict)
    _seq: int = 0
    _connections: int = 0
    replication_role: str = "origin"

    def open_connection(self, conn: FakeConn) -> None:
        self._connections += 1

    def reset_state(self) -> None:
        self.batches.clear()
        self.items.clear()
        self.ledger.clear()
        self._seq = 0
        self.replication_role = "origin"

    def close_connection(self, conn: FakeConn) -> None:
        self._connections = max(0, self._connections - 1)

    # --------------------------------------------------------- transactions
    def _view_of(self, conn: FakeConn) -> dict:
        if conn._view is None:
            # Deep enough copies: items/ledger values are replaced wholesale
            # on commit, so shallow-copying the dictionaries is sufficient.
            conn._view = self._committed_view()
        return conn._view

    def _committed_view(self) -> dict:
        return {
            "batches": dict(self.batches),
            "items": dict(self.items),
            "ledger": dict(self.ledger),
            "seq": self._seq,
        }

    def commit(self, conn: FakeConn) -> None:
        if conn._view is None:
            return
        self._check_deferred(conn._view, self.replication_role)
        self.batches = conn._view["batches"]
        self.items = conn._view["items"]
        self.ledger = conn._view["ledger"]
        self._seq = conn._view["seq"]
        conn._view = None

    def rollback(self, conn: FakeConn) -> None:
        conn._view = None

    def _check_deferred(self, view: dict, role: str = "origin") -> None:
        if role == "replica":
            # Triggers/foreign keys are disabled in replica role, which the
            # orphan-seeding tests use to inject parent-less child rows.
            return
        for batch_id, _line in view["items"]:
            if batch_id not in view["batches"]:
                raise pg_errors.ForeignKeyViolation(
                    'insert or update on table "device_item" violates '
                    'foreign key constraint "device_item_batch_fkey"'
                )

    # ------------------------------------------------------------- dispatch
    def dispatch(self, conn, sql_norm: str, params, cur: FakeCursor) -> None:
        if sql_norm.startswith(("SELECT",)) and conn._view is None:
            # READ COMMITTED: a read outside a write transaction sees the
            # last committed state directly.
            view = self._committed_view()
        else:
            view = self._view_of(conn)
        if sql_norm.startswith("SET CONSTRAINTS ALL IMMEDIATE"):
            self._check_deferred(view, self.replication_role)
        elif sql_norm.startswith("SET session_replication_role"):
            # In real PostgreSQL this GUC is session-scoped and not
            # transactional: apply it immediately and end any open txn so a
            # following commit cannot re-check the FK under the new role.
            self.replication_role = sql_norm.rsplit(" ", 1)[-1]
            conn._view = None
            return
        elif sql_norm.startswith(("CREATE TABLE", "CREATE INDEX")):
            return
        elif sql_norm.startswith("TRUNCATE"):
            view["batches"].clear()
            view["items"].clear()
            view["ledger"].clear()
            view["seq"] = 0
            self.replication_role = "origin"
        elif sql_norm.startswith("INSERT INTO device_item"):
            self._insert_items(view, params)
        elif sql_norm.startswith("INSERT INTO device_batch"):
            self._insert_batch(view, params)
        elif sql_norm.startswith("INSERT INTO batch_ledger"):
            self._insert_ledger(view, sql_norm, params)
        elif sql_norm.startswith("SELECT outcome FROM batch_ledger"):
            self._select_ledger_outcome(view, params, cur)
        elif sql_norm.startswith("SELECT item_count FROM batch_ledger"):
            self._select_committed_count(view, params, cur)
        elif sql_norm.startswith("SELECT count(*) FROM device_item"):
            self._count_items(view, params, cur)
        elif sql_norm.startswith("SELECT i.batch_id, count(*)"):
            self._find_orphans(view, cur)
        elif sql_norm.startswith("SELECT l.batch_id,"):
            self._find_incomplete(view, cur)
        elif sql_norm.startswith("DELETE FROM device_item"):
            cur.rowcount = self._delete_orphans(view)
        else:
            raise AssertionError(f"unexpected SQL: {sql_norm[:60]}")

    # --------------------------------------------------------------- writes
    def _insert_items(self, view: dict, params) -> None:
        batch_id, line_nos, payloads = params
        for line_no, payload in zip(line_nos, payloads):
            key = (batch_id, line_no)
            if key in view["items"]:
                raise pg_errors.UniqueViolation("duplicate key device_item_pkey")
            view["seq"] += 1
            view["items"][key] = _Item(batch_id, line_no, payload, view["seq"])

    def _insert_batch(self, view: dict, params) -> None:
        batch_id, customer_id, item_count = params
        if batch_id in view["batches"]:
            raise pg_errors.UniqueViolation("duplicate key device_batch_pkey")
        view["batches"][batch_id] = {
            "customer_id": customer_id,
            "item_count": item_count,
        }

    def _insert_ledger(self, view: dict, sql_norm: str, params) -> None:
        # The outcome is a SQL literal in both call sites; infer it from the
        # statement instead of relying on parameter arity:
        #   INSERT ... VALUES (%s, 'committed', %s) [ON CONFLICT DO UPDATE]
        #   INSERT ... VALUES (%s, 'rejected',  %s) [ON CONFLICT DO NOTHING]
        if "'committed'" in sql_norm:
            outcome = "committed"
        else:
            outcome = "rejected"
        batch_id, item_count = params[0], params[-1]
        if batch_id in view["ledger"]:
            if "DO UPDATE" in sql_norm:
                view["ledger"][batch_id] = {
                    "outcome": outcome,
                    "item_count": item_count,
                }
            # ON CONFLICT DO NOTHING: keep the existing row.
            return
        view["ledger"][batch_id] = {"outcome": outcome, "item_count": item_count}

    # ---------------------------------------------------------------- reads
    def _select_ledger_outcome(self, view, params, cur) -> None:
        row = view["ledger"].get(params[0])
        cur._rows = [(row["outcome"],)] if row else []

    def _select_committed_count(self, view, params, cur) -> None:
        row = view["ledger"].get(params[0])
        cur._rows = (
            [(row["item_count"],)]
            if row and row["outcome"] == "committed"
            else []
        )

    def _count_items(self, view, params, cur) -> None:
        cur._rows = [
            (sum(1 for key in view["items"] if key[0] == params[0]),)
        ]

    def _find_orphans(self, view, cur) -> None:
        grouped: dict[int, int] = {}
        for batch_id, _line in view["items"]:
            if batch_id not in view["batches"]:
                grouped[batch_id] = grouped.get(batch_id, 0) + 1
        cur._rows = [
            {"batch_id": bid, "orphan_items": n}
            for bid, n in sorted(grouped.items())
        ]

    def _find_incomplete(self, view, cur) -> None:
        rows = []
        for bid, entry in view["ledger"].items():
            if entry["outcome"] != "committed":
                continue
            visible = sum(1 for key in view["items"] if key[0] == bid)
            if bid not in view["batches"] or visible != entry["item_count"]:
                rows.append(
                    {
                        "batch_id": bid,
                        "expected_items": entry["item_count"],
                        "visible_items": visible,
                    }
                )
        cur._rows = rows

    def _delete_orphans(self, view) -> int:
        doomed = [key for key in view["items"] if key[0] not in view["batches"]]
        for key in doomed:
            del view["items"][key]
        return len(doomed)
