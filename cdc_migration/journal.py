"""Durable, idempotent receiver journal (SQLite).

The journal is the receiver's source of truth for *what has already been
accepted*.  A replication slot is only advanced after the corresponding
transaction is persisted here, which is what makes a crash between "read the
change" and "acknowledge the change" lossless.

Three guarantees are encoded explicitly:

* **Atomic per-transaction apply** -- all rows of a source transaction are
  inserted in one SQLite transaction, so a receiver never observes a
  half-applied transaction.
* **Idempotent redelivery** -- a transaction is keyed by its source and commit
  LSN; re-receiving it after a reconnect never applies it twice.
* **Traceable resends**-- every discarded redelivery is recorded with the LSN
  at which it re-arrived, giving an audit trail of at-least-once transport and
  exactly-once effect.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

from .lsn import lsn_int, lsn_str


@dataclass(frozen=True)
class AppliedRecord:
    """One logical row change already accepted by the receiver."""

    source: str
    seq: int
    operation: str
    table: str
    commit_lsn: int
    xid: Optional[int]
    payload: Mapping[str, Any]

    @property
    def key(self) -> str:
        return f"{self.table}:{self.seq}"


@dataclass(frozen=True)
class TransactionResult:
    """Outcome of offering one decoded transaction to the journal."""

    source: str
    commit_lsn: int
    xid: Optional[int]
    first_change_lsn: int
    seqs: tuple
    applied: bool
    redelivered_rows: int
    flush_lsn: int


class ReceiverJournal:
    """SQLite-backed journal with synchronous, durable commits."""

    def __init__(self, path: str):
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        # check_same_thread=False so the two receiver threads in the
        # integration driver can share the file; a re-entrant lock serialises
        # every call because a single sqlite3 connection must not be used
        # concurrently, and SQLite's own file locking covers other processes.
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        # FULL fsyncs every commit: a journal write survives a hard kill.
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "ReceiverJournal":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _init_schema(self) -> None:
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS applied_txn (
                source           TEXT NOT NULL,
                commit_lsn       INTEGER NOT NULL,
                xid              INTEGER,
                first_change_lsn INTEGER NOT NULL,
                row_count        INTEGER NOT NULL,
                payload_json     TEXT NOT NULL,
                applied_at       REAL NOT NULL,
                PRIMARY KEY (source, commit_lsn)
            );

            CREATE TABLE IF NOT EXISTS applied_row (
                source     TEXT NOT NULL,
                seq        INTEGER NOT NULL,
                op         TEXT NOT NULL,
                tbl        TEXT NOT NULL,
                commit_lsn INTEGER NOT NULL,
                payload    TEXT NOT NULL,
                applied_at REAL NOT NULL,
                PRIMARY KEY (source, seq),
                FOREIGN KEY (source, commit_lsn)
                    REFERENCES applied_txn(source, commit_lsn)
            );

            CREATE TABLE IF NOT EXISTS redelivery (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                source     TEXT NOT NULL,
                commit_lsn INTEGER NOT NULL,
                observed_lsn INTEGER NOT NULL,
                seqs       TEXT NOT NULL,
                observed_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS slot_state (
                slot              TEXT PRIMARY KEY,
                source            TEXT NOT NULL,
                confirmed_flush   INTEGER NOT NULL,
                last_commit_lsn   INTEGER NOT NULL,
                last_xid          INTEGER,
                last_seq          INTEGER,
                updated_at        REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cutover (
                id              INTEGER PRIMARY KEY CHECK (id = 1),
                fence_seq       INTEGER NOT NULL,
                old_slot        TEXT NOT NULL,
                new_slot        TEXT NOT NULL,
                old_commit_lsn  INTEGER,
                old_xid         INTEGER,
                new_commit_lsn  INTEGER,
                new_xid         INTEGER,
                created_at      REAL NOT NULL
            );
            """
        )
        self._db.commit()

    # ------------------------------------------------------------------ txn

    def has_transaction(self, source: str, commit_lsn: int) -> bool:
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM applied_txn WHERE source=? AND commit_lsn=?",
                (source, lsn_int(commit_lsn)),
            ).fetchone()
            return row is not None

    def apply_transaction(
        self,
        source: str,
        commit_lsn: int,
        first_change_lsn: int,
        xid: Optional[int],
        rows: Iterable[Mapping[str, Any]],
        observed_lsn: Optional[int] = None,
    ) -> TransactionResult:
        """Atomically accept a transaction; idempotent on redelivery.

        ``rows`` are ordered mappings containing at least ``seq``, ``op`` and
        ``table`` keys plus the decoded columns under ``payload``.

        Returns a :class:`TransactionResult`.  When the transaction was already
        present no row is re-applied and the redelivery is logged.
        """
        commit_lsn = lsn_int(commit_lsn)
        first_change_lsn = lsn_int(first_change_lsn)
        rows = [r for r in rows if r.get("seq") is not None]
        seqs = tuple(int(r["seq"]) for r in rows)
        now = time.time()

        with self._lock:
            with self._db:  # one atomic SQLite transaction
                if self.has_transaction(source, commit_lsn):
                    self._db.execute(
                        "INSERT INTO redelivery "
                        "(source, commit_lsn, observed_lsn, seqs, observed_at) "
                        "VALUES (?,?,?,?,?)",
                        (
                            source,
                            commit_lsn,
                            lsn_int(observed_lsn) if observed_lsn is not None
                            else commit_lsn,
                            json.dumps(seqs),
                            now,
                        ),
                    )
                    return TransactionResult(
                        source=source,
                        commit_lsn=commit_lsn,
                        xid=xid,
                        first_change_lsn=first_change_lsn,
                        seqs=seqs,
                        applied=False,
                        redelivered_rows=len(seqs),
                        # The change is already durable, so its commit LSN is
                        # the correct (monotonic) position to re-acknowledge.
                        flush_lsn=commit_lsn,
                    )

                self._db.execute(
                    "INSERT INTO applied_txn "
                    "(source, commit_lsn, xid, first_change_lsn, row_count, "
                    " payload_json, applied_at) VALUES (?,?,?,?,?,?,?)",
                    (
                        source,
                        commit_lsn,
                        xid,
                        first_change_lsn,
                        len(rows),
                        json.dumps(rows, sort_keys=True, default=str),
                        now,
                    ),
                )
                self._db.executemany(
                    "INSERT INTO applied_row "
                    "(source, seq, op, tbl, commit_lsn, payload, applied_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    [
                        (
                            source,
                            int(r["seq"]),
                            str(r["op"]),
                            str(r["table"]),
                            commit_lsn,
                            json.dumps(r.get("payload", {}), sort_keys=True,
                                       default=str),
                            now,
                        )
                        for r in rows
                    ],
                )

        # The safe flush position is the commit record's *start* LSN: every
        # row of the transaction sits below it and is now durable.  We never use
        # the server's wal_end because that can point past unprocessed WAL.
        return TransactionResult(
            source=source,
            commit_lsn=commit_lsn,
            xid=xid,
            first_change_lsn=first_change_lsn,
            seqs=seqs,
            applied=True,
            redelivered_rows=0,
            flush_lsn=commit_lsn,
        )

    # ------------------------------------------------------------- checkpoints

    def get_confirmed_flush(self, slot: str) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT confirmed_flush FROM slot_state WHERE slot=?", (slot,)
            ).fetchone()
            return int(row["confirmed_flush"]) if row else 0

    def get_confirmed_flush_for_source(self, source: str) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT MAX(confirmed_flush) AS v FROM slot_state WHERE source=?",
                (source,),
            ).fetchone()
            return int(row["v"]) if row and row["v"] is not None else 0

    def record_slot_advance(
        self,
        slot: str,
        source: str,
        confirmed_flush: int,
        commit_lsn: int,
        xid: Optional[int],
        last_seq: Optional[int],
    ) -> None:
        """Persist that a slot feedback was durably sent.

        Monotonic by construction: a lower LSN is rejected so the journal can
        never record a slot moving backwards (the original incident's shape).
        """
        confirmed_flush = lsn_int(confirmed_flush)
        commit_lsn = lsn_int(commit_lsn)
        with self._lock:
            current = self.get_confirmed_flush(slot)
            if confirmed_flush < current:
                raise ValueError(
                    f"refusing to move slot {slot!r} backwards: "
                    f"{lsn_str(confirmed_flush)} < {lsn_str(current)}"
                )
            with self._db:
                self._db.execute(
                    "INSERT INTO slot_state "
                    "(slot, source, confirmed_flush, last_commit_lsn, last_xid, "
                    " last_seq, updated_at) VALUES (?,?,?,?,?,?,?) "
                    "ON CONFLICT(slot) DO UPDATE SET "
                    " source=excluded.source, "
                    " confirmed_flush=excluded.confirmed_flush, "
                    " last_commit_lsn=excluded.last_commit_lsn, "
                    " last_xid=excluded.last_xid, "
                    " last_seq=excluded.last_seq, "
                    " updated_at=excluded.updated_at",
                    (
                        slot,
                        source,
                        confirmed_flush,
                        commit_lsn,
                        xid,
                        last_seq,
                        time.time(),
                    ),
                )

    def slot_state(self, slot: str) -> Optional[Mapping[str, Any]]:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM slot_state WHERE slot=?", (slot,)
            ).fetchone()
            return dict(row) if row else None

    # --------------------------------------------------------------- cutover

    def record_cutover_fence(
        self, fence_seq: int, old_slot: str, new_slot: str
    ) -> None:
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO cutover "
                "(id, fence_seq, old_slot, new_slot, created_at) "
                "VALUES (1,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET fence_seq=excluded.fence_seq, "
                " old_slot=excluded.old_slot, new_slot=excluded.new_slot",
                (fence_seq, old_slot, new_slot, time.time()),
            )

    def get_fence(self) -> Optional[Mapping[str, Any]]:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM cutover WHERE id=1").fetchone()
            return dict(row) if row else None

    def resolve_boundary(self) -> Mapping[str, Any]:
        """Return the authoritative old/new transaction boundary.

        The answer is derived purely from durable journal contents, so it is
        stable across reconnects and can be audited after the run.
        """
        with self._lock:
            fence = self.get_fence()
            old = self._db.execute(
                "SELECT * FROM applied_txn WHERE source='old' "
                "ORDER BY commit_lsn DESC LIMIT 1"
            ).fetchone()
            new = self._db.execute(
                "SELECT * FROM applied_txn WHERE source='new' "
                "ORDER BY commit_lsn ASC LIMIT 1"
            ).fetchone()
            old_max_seq = self._db.execute(
                "SELECT MAX(seq) AS v FROM applied_row WHERE source='old'"
            ).fetchone()["v"]
            new_min_seq = self._db.execute(
                "SELECT MIN(seq) AS v FROM applied_row WHERE source='new'"
            ).fetchone()["v"]
            return {
                "fence_seq": fence["fence_seq"] if fence else None,
                "old_slot": fence["old_slot"] if fence else None,
                "new_slot": fence["new_slot"] if fence else None,
                "old_last": dict(old) if old else None,
                "new_first": dict(new) if new else None,
                "old_max_seq": old_max_seq,
                "new_min_seq": new_min_seq,
                "gap_free": (
                    old_max_seq is not None
                    and new_min_seq is not None
                    and new_min_seq == old_max_seq + 1
                ),
            }

    # --------------------------------------------------------------- metrics

    def applied_count(self, source: Optional[str] = None) -> int:
        with self._lock:
            if source is None:
                return self._db.execute(
                    "SELECT COALESCE(SUM(row_count),0) AS v FROM applied_txn"
                ).fetchone()["v"]
            return self._db.execute(
                "SELECT COALESCE(SUM(row_count),0) AS v FROM applied_txn "
                "WHERE source=?", (source,)
            ).fetchone()["v"]

    def redelivery_count(self) -> int:
        with self._lock:
            return self._db.execute(
                "SELECT COUNT(*) AS v FROM redelivery"
            ).fetchone()["v"]

    def redeliveries(self) -> list:
        with self._lock:
            return [
                dict(r)
                for r in self._db.execute(
                    "SELECT * FROM redelivery ORDER BY id"
                ).fetchall()
            ]

    def distinct_seqs(self) -> int:
        with self._lock:
            return self._db.execute(
                "SELECT COUNT(*) AS v FROM applied_row"
            ).fetchone()["v"]

    def max_seq(self) -> Optional[int]:
        with self._lock:
            return self._db.execute(
                "SELECT MAX(seq) AS v FROM applied_row"
            ).fetchone()["v"]

    def applied_seqs(self) -> list:
        """All distinct accepted sequences, sorted (lock-protected)."""
        with self._lock:
            return [
                row[0]
                for row in self._db.execute(
                    "SELECT seq FROM applied_row ORDER BY seq"
                ).fetchall()
            ]
