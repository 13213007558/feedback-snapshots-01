"""Single-authority inventory store backed by a psycopg connection pool.

All writes go through one explicit transaction.  Related items are inserted
first and the parent registration afterwards, which is legal because the
foreign key is deferred; PostgreSQL re-evaluates it at ``COMMIT``.  A missing
parent therefore aborts the whole transaction and the provisional child rows
never become visible.

The store never guesses outcomes:

* a constraint/integrity failure is a definitive *rejection* (rolled back);
* a connection or protocol failure is *infrastructure unknown*; the caller
  must reconcile instead of assuming success or failure.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from psycopg import errors as pg_errors
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .batch import Batch, BatchOutcome, BatchRejected
from .schema import SCHEMA_SQL

logger = logging.getLogger("inventory.store")


class WriterUnavailable(Exception):
    """The authority could not be reached or its answer was lost.

    The transaction's commit status is unknown, so the batch is neither
    confirmed nor rejected: the dual-write coordinator must reconcile.
    """

    def __init__(self, authority: str, reason: str):
        super().__init__(f"authority {authority!r} unavailable: {reason}")
        self.authority = authority
        self.reason = reason


class InventoryStore:
    """Pooled access to one PostgreSQL authority."""

    def __init__(
        self,
        authority: str,
        conninfo: str,
        *,
        min_size: int = 4,
        max_size: int = 8,
        timeout: float = 3.0,
    ):
        self.authority = authority
        self.conninfo = conninfo
        health_check = ConnectionPool.check_connection
        # A warm pool with a health check on borrow: failover happens at
        # checkout time, never silently inside a business transaction.
        self.pool = ConnectionPool(
            conninfo,
            min_size=min_size,
            max_size=max_size,
            timeout=timeout,
            check=health_check,
            kwargs={"autocommit": False},
            name=f"inventory-{authority}",
        )
        self.pool.wait(timeout=timeout)

    def close(self) -> None:
        self.pool.close()

    def __enter__(self) -> "InventoryStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def deploy_schema(self) -> None:
        """Create the schema objects (idempotent)."""
        with self.pool.connection() as conn:
            conn.execute(SCHEMA_SQL)
            conn.commit()

    def reset(self) -> None:
        """Empty every table (test/demo fixture helper)."""
        with self.pool.connection() as conn:
            conn.execute(
                "TRUNCATE device_item, device_batch, batch_ledger RESTART IDENTITY"
            )
            conn.commit()
        # Test doubles use this to clear non-SQL session state (e.g. the
        # in-memory replication-role flag); real pools do not implement it.
        reset_state = getattr(self.pool, "reset_state", None)
        if callable(reset_state):
            reset_state()

    # ------------------------------------------------------------------ reads

    def is_committed(self, batch_id: int) -> bool:
        with self.pool.connection() as conn:
            row = conn.execute(
                "SELECT outcome FROM batch_ledger WHERE batch_id = %s",
                (batch_id,),
            ).fetchone()
            return bool(row and row[0] == "committed")

    def visible_item_count(self, batch_id: int) -> int:
        with self.pool.connection() as conn:
            return conn.execute(
                "SELECT count(*) FROM device_item WHERE batch_id = %s",
                (batch_id,),
            ).fetchone()[0]

    def find_orphans(self) -> list[dict[str, Any]]:
        """Child rows whose parent registration is absent.

        On the corrected protocol this set is always empty: such rows can only
        exist as leftovers from the legacy write path or a mid-transaction
        crash before commit.
        """
        with self.pool.connection() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                return cur.execute(
                    """
                    SELECT i.batch_id, count(*) AS orphan_items,
                           min(i.seq) AS first_seq, max(i.seq) AS last_seq
                    FROM device_item AS i
                    LEFT JOIN device_batch AS b ON b.batch_id = i.batch_id
                    WHERE b.batch_id IS NULL
                    GROUP BY i.batch_id
                    ORDER BY i.batch_id
                    """
                ).fetchall()

    def find_incomplete_committed(self) -> list[dict[str, Any]]:
        """Ledger says committed but the visible rows do not match."""
        with self.pool.connection() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                return cur.execute(
                    """
                    SELECT l.batch_id,
                           l.item_count AS expected_items,
                           coalesce(i.item_count, 0) AS visible_items
                    FROM batch_ledger AS l
                    LEFT JOIN (
                        SELECT batch_id, count(*) AS item_count
                        FROM device_item GROUP BY batch_id
                    ) AS i ON i.batch_id = l.batch_id
                    LEFT JOIN device_batch AS b ON b.batch_id = l.batch_id
                    WHERE l.outcome = 'committed'
                      AND (b.batch_id IS NULL
                           OR i.item_count IS DISTINCT FROM l.item_count)
                    """
                ).fetchall()

    # ----------------------------------------------------------------- writes

    def write_batch(self, batch: Batch) -> BatchOutcome:
        """Write a complete batch; idempotent on ``batch_id``.

        Returns a committed outcome (possibly ``reused`` on retry) or raises
        `BatchRejected` / `WriterUnavailable`.
        """
        return self._write(batch, insert_parent=True)

    def write_batch_without_parent(self, batch: Batch) -> BatchOutcome:
        """Legacy-style write that omits the parent registration.

        Used to reproduce the incident: deferred constraint rejects the commit
        and the provisional child rows must not survive.
        """
        return self._write(batch, insert_parent=False)

    def _write(self, batch: Batch, *, insert_parent: bool) -> BatchOutcome:
        started = time.monotonic()
        try:
            return self._write_inner(batch, insert_parent, started)
        except (BatchRejected, WriterUnavailable):
            raise
        except pg_errors.Error as exc:
            # Backend errors reaching here happened outside the inner
            # classification (e.g. while opening the connection).
            raise WriterUnavailable(
                self.authority, f"{type(exc).__name__}: {exc}"
            ) from exc
        except (OSError, EOFError) as exc:
            # Connection refused/reset/closed are transport failures, not
            # PostgreSQL errors: the commit status is genuinely unknown.
            raise WriterUnavailable(
                self.authority, f"{type(exc).__name__}: {exc}"
            ) from exc

    def _write_inner(
        self, batch: Batch, insert_parent: bool, started: float
    ) -> BatchOutcome:
        with self.pool.connection() as conn:
            # Only a durable 'committed' marker short-circuits a replay.  A
            # 'rejected' audit row must not block a later valid attempt.
            existing = conn.execute(
                "SELECT item_count FROM batch_ledger "
                "WHERE batch_id = %s AND outcome = 'committed'",
                (batch.batch_id,),
            ).fetchone()
            if existing:
                visible = conn.execute(
                    "SELECT count(*) FROM device_item WHERE batch_id = %s",
                    (batch.batch_id,),
                ).fetchone()[0]
                if visible != existing[0] or existing[0] != batch.item_count:
                    raise BatchRejected(
                        batch.batch_id,
                        None,
                        f"committed batch has {visible} items, "
                        f"expected {batch.item_count}",
                    )
                conn.rollback()
                return BatchOutcome(
                    batch_id=batch.batch_id,
                    authority=self.authority,
                    committed=True,
                    item_count=batch.item_count,
                    reused=True,
                    elapsed_ms=(time.monotonic() - started) * 1000.0,
                )

            try:
                # Child rows first, parent later: the exact ordering from the
                # incident, legal thanks to the deferred foreign key.
                self._insert_items(conn, batch)
                if insert_parent:
                    conn.execute(
                        "INSERT INTO device_batch"
                        " (batch_id, customer_id, item_count)"
                        " VALUES (%s, %s, %s)",
                        (batch.batch_id, batch.customer_id, batch.item_count),
                    )
                # The ledger row rides the same transaction: it is only
                # visible if the commit below succeeds.  An earlier rejection
                # audit row for the same id is superseded; a committed row is
                # unreachable here because of the check above.
                conn.execute(
                    "INSERT INTO batch_ledger"
                    " (batch_id, outcome, item_count)"
                    " VALUES (%s, 'committed', %s)"
                    " ON CONFLICT (batch_id) DO UPDATE"
                    " SET outcome = EXCLUDED.outcome,"
                    "     item_count = EXCLUDED.item_count,"
                    "     recorded_at = now()",
                    (batch.batch_id, batch.item_count),
                )
                # Force the deferred checks at a controlled point so the
                # resulting SQLSTATE is classified precisely.
                conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
                conn.commit()
            except pg_errors.Error as exc:
                self._safe_rollback(conn)
                if isinstance(
                    exc,
                    (
                        pg_errors.ForeignKeyViolation,
                        pg_errors.NotNullViolation,
                        pg_errors.CheckViolation,
                        pg_errors.UniqueViolation,
                        pg_errors.DataError,
                    ),
                ):
                    self._record_rejection(conn, batch, exc)
                    raise BatchRejected(
                        batch.batch_id, exc.sqlstate, str(exc).strip()
                    ) from exc
                # Any other backend error leaves the commit status uncertain.
                raise WriterUnavailable(
                    self.authority, f"{type(exc).__name__}: {exc}"
                ) from exc
            except (OSError, EOFError) as exc:
                # Transport failure mid-flight (e.g. reset at commit time).
                self._safe_rollback(conn)
                raise WriterUnavailable(
                    self.authority, f"{type(exc).__name__}: {exc}"
                ) from exc

            return BatchOutcome(
                batch_id=batch.batch_id,
                authority=self.authority,
                committed=True,
                item_count=batch.item_count,
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )

    @staticmethod
    def _insert_items(conn: Any, batch: Batch) -> None:
        # One multi-row insert: a single network round trip regardless of the
        # 30-item batch size, which keeps tail latency low.
        line_nos = list(range(1, len(batch.items) + 1))
        conn.execute(
            """
            INSERT INTO device_item (batch_id, line_no, payload)
            SELECT %s, line_no, payload
            FROM unnest(%s::integer[], %s::text[])
                 AS t(line_no, payload)
            """,
            (batch.batch_id, line_nos, list(batch.items)),
        )

    def _safe_rollback(self, conn: Any) -> None:
        try:
            conn.rollback()
        except Exception as exc:  # pragma: no cover - best effort cleanup
            logger.warning("rollback failed on %s: %s", self.authority, exc)

    def _record_rejection(
        self, conn: Any, batch: Batch, exc: pg_errors.Error
    ) -> None:
        """Audit a definitive rejection in a fresh transaction.

        Never overwrites a durable ``committed`` row (``DO NOTHING``); if the
        same batch id is later accepted, the committed upsert supersedes this
        audit entry instead.
        """
        try:
            conn.execute(
                "INSERT INTO batch_ledger"
                " (batch_id, outcome, item_count)"
                " VALUES (%s, 'rejected', %s)"
                " ON CONFLICT (batch_id) DO NOTHING",
                (batch.batch_id, batch.item_count),
            )
            conn.commit()
        except Exception as audit_exc:  # pragma: no cover - audit only
            logger.warning("rejection audit failed: %s", audit_exc)

    def delete_orphans(self) -> int:
        """Remove child rows that have no committed parent.

        Safe because a batch without a committed parent was never confirmed;
        returns the number of child rows deleted.
        """
        with self.pool.connection() as conn:
            result = conn.execute(
                """
                DELETE FROM device_item AS i
                WHERE NOT EXISTS (
                    SELECT 1 FROM device_batch AS b
                    WHERE b.batch_id = i.batch_id
                )
                """
            )
            conn.commit()
            return result.rowcount
