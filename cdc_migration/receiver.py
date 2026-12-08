"""Crash-safe logical replication receiver built on psycopg2.

The receiver fixes the original incident (a reconnect acknowledging a slot
past already-committed records) with one ordering rule:

    read a change  ->  durably journal the whole transaction  ->  acknowledge

A slot's feedback LSN is therefore always the commit LSN of a transaction that
is already on disk in the journal, and is never taken from the server's
``wal_end``.  On restart the stream resumes from the slot's retained position,
so every not-yet-acknowledged transaction is delivered again and then
de-duplicated by the journal -- at-least-once transport, exactly-once effect.

A non-blocking :meth:`read_message` loop (instead of ``consume_stream``) is
used deliberately so the integration test can force a disconnect *after* a
transaction has been read but *before* its receipt is recorded, reproducing the
dangerous window deterministically.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

import psycopg2
from psycopg2.extras import LogicalReplicationConnection

from .decoder import StreamDecoder
from .journal import ReceiverJournal, TransactionResult
from .lsn import lsn_int, lsn_str
from .topology import Server

log = logging.getLogger("cdc.receiver")


def _as_text(payload) -> str:
    if isinstance(payload, bytes):
        return payload.decode("utf-8", "replace")
    return payload if isinstance(payload, str) else str(payload)


@dataclass
class ReceiverConfig:
    server: Server
    slot: str
    journal: ReceiverJournal
    source: str                      # "old" or "new"
    poll_timeout: float = 1.0
    status_interval: float = 5.0
    # called with (source, seq) immediately after a change is read off the
    # wire and before any journal/feedback work; used to inject the crash
    # window.  It must not raise; the receiver performs the disconnect.
    fault_after_read: Optional[Callable[[str, int], None]] = None
    # Maximum number of disconnect faults this receiver may inject.  Bounded so
    # that a redelivered (already faulted) transaction is eventually processed
    # instead of looping forever on reconnect.
    fault_budget: int = 0
    start_lsn: int = 0
    max_transactions: int = 0        # 0 == run until stopped
    idle_rounds_to_stop: int = 0     # stop after N idle polls (0 disables)


@dataclass
class DeliveredTransaction:
    source: str
    commit_lsn: int
    xid: Optional[int]
    seqs: List[int]
    first_change_lsn: int
    applied: bool
    redelivered: bool
    flush_lsn: int


@dataclass
class ReceiverStats:
    read_transactions: int = 0
    applied_transactions: int = 0
    redelivered_transactions: int = 0
    applied_rows: int = 0
    faults: int = 0
    reconnects: int = 0
    last_confirmed_flush: int = 0
    last_commit_lsn: int = 0
    last_xid: Optional[int] = None
    last_seq: Optional[int] = None
    history: List[DeliveredTransaction] = field(default_factory=list)


class LogicalReceiver:
    """Connects to one slot and applies its stream exactly once."""

    def __init__(self, config: ReceiverConfig):
        self.cfg = config
        self.decoder = StreamDecoder(target_table="orders")
        self.stats = ReceiverStats()
        self._stop = False
        self._faults_remaining = config.fault_budget

    def stop(self) -> None:
        self._stop = True

    # ------------------------------------------------------------- connection

    def _connect(self):
        conn = psycopg2.connect(
            self.cfg.server.replication_dsn,
            connection_factory=LogicalReplicationConnection,
        )
        cur = conn.cursor()
        # Resume from the last durable checkpoint when present, else from the
        # slot's own restart position (start_lsn 0 lets the server decide).
        resume = self.cfg.journal.get_confirmed_flush(self.cfg.slot) or \
            self.cfg.start_lsn
        log.info(
            "source=%s starting slot=%s resume_lsn=%s",
            self.cfg.source, self.cfg.slot, lsn_str(resume),
        )
        cur.start_replication(
            slot_name=self.cfg.slot,
            start_lsn=resume,
            options={"include-xids": "1", "include-transaction": "on"},
            status_interval=self.cfg.status_interval,
        )
        return conn, cur

    def _ensure_slot(self) -> None:
        """Create the logical slot if it does not yet exist (idempotent)."""
        conn = psycopg2.connect(
            self.cfg.server.replication_dsn,
            connection_factory=LogicalReplicationConnection,
        )
        try:
            cur = conn.cursor()
            try:
                cur.create_replication_slot(
                    self.cfg.slot, output_plugin=self.cfg.server.plugin
                )
                log.info("source=%s created slot=%s",
                         self.cfg.source, self.cfg.slot)
            except psycopg2.errors.DuplicateObject:
                log.info("source=%s slot=%s already exists",
                         self.cfg.source, self.cfg.slot)
            conn.commit()
        finally:
            conn.close()

    # --------------------------------------------------------------- main loop

    def run(self, ensure_slot: bool = True) -> ReceiverStats:
        if ensure_slot:
            self._ensure_slot()

        idle_rounds = 0
        conn = cur = None
        while not self._stop:
            try:
                if conn is None:
                    conn, cur = self._connect()
                    self.stats.reconnects += 1
                msg = cur.read_message()
            except (psycopg2.OperationalError, psycopg2.InterfaceError) as exc:
                log.warning("source=%s connection lost: %s",
                            self.cfg.source, exc)
                self._safe_close(conn)
                conn = cur = None
                time.sleep(self.cfg.poll_timeout)
                continue

            if msg is None:
                idle_rounds += 1
                time.sleep(self.cfg.poll_timeout)
                if (self.cfg.idle_rounds_to_stop
                        and idle_rounds >= self.cfg.idle_rounds_to_stop):
                    break
                continue
            idle_rounds = 0

            txn = self.decoder.feed(msg.data_start, _as_text(msg.payload))
            if txn is None:
                continue

            delivered = self._handle_transaction(cur, txn, msg.data_start)
            if delivered is None:
                # fault window tripped: loop reconnects and resumes from slot
                self._safe_close(conn)
                conn = cur = None
                self.stats.faults += 1
                continue

            self.stats.history.append(delivered)
            self.stats.read_transactions += 1
            if delivered.applied:
                self.stats.applied_transactions += 1
                self.stats.applied_rows += len(delivered.seqs)
            else:
                self.stats.redelivered_transactions += 1

            if (self.cfg.max_transactions
                    and self.stats.read_transactions
                    >= self.cfg.max_transactions):
                break

        self._safe_close(conn)
        return self.stats

    # ------------------------------------------------------------- txn handle

    def _handle_transaction(
        self, cur, txn, observed_lsn: int
    ) -> Optional[DeliveredTransaction]:
        seqs = [c.seq for c in txn.changes if c.seq is not None]

        # ---- Fault window: the change is read but not yet journaled/acked.
        # Only fire for a genuinely new (not yet durable) transaction, and only
        # while the bounded budget lasts.  After reconnect the same change is
        # re-read; the budget is then exhausted so it is processed normally --
        # this is exactly the at-least-once redelivery the journal de-dupes.
        if (
            self.cfg.fault_after_read is not None
            and seqs
            and self._faults_remaining > 0
            and not self.cfg.journal.has_transaction(
                self.cfg.source, txn.commit_lsn)
        ):
            self._faults_remaining -= 1
            self.cfg.fault_after_read(self.cfg.source, seqs[0])
            # run() tears the socket down here, before any journal write or
            # feedback, reproducing "short disconnect after read, before
            # receipt".
            return None

        rows = [
            {
                "seq": change.seq,
                "op": change.op,
                "table": change.table,
                "payload": change.payload,
            }
            for change in txn.changes
        ]
        result: TransactionResult = self.cfg.journal.apply_transaction(
            source=self.cfg.source,
            commit_lsn=txn.commit_lsn,
            first_change_lsn=txn.begin_lsn,
            xid=txn.xid,
            rows=rows,
            observed_lsn=observed_lsn,
        )

        # Journal is durable: now it is safe to advance the slot.  We report
        # the commit LSN (already safely below this message's end), never
        # wal_end, and force the feedback onto the wire.
        self._acknowledge(cur, result.flush_lsn, txn, seqs)
        return DeliveredTransaction(
            source=self.cfg.source,
            commit_lsn=result.commit_lsn,
            xid=result.xid,
            seqs=list(seqs),
            first_change_lsn=result.first_change_lsn,
            applied=result.applied,
            redelivered=not result.applied,
            flush_lsn=result.flush_lsn,
        )

    def _acknowledge(self, cur, flush_lsn: int, txn, seqs: List[int]) -> None:
        flush_lsn = lsn_int(flush_lsn)
        # write/flush/apply all equal the durable journal position.
        cur.send_feedback(
            write_lsn=flush_lsn,
            flush_lsn=flush_lsn,
            apply_lsn=flush_lsn,
            force=True,
        )
        last_seq = max(seqs) if seqs else None
        self.cfg.journal.record_slot_advance(
            slot=self.cfg.slot,
            source=self.cfg.source,
            confirmed_flush=flush_lsn,
            commit_lsn=txn.commit_lsn,
            xid=txn.xid,
            last_seq=last_seq,
        )
        self.stats.last_confirmed_flush = flush_lsn
        self.stats.last_commit_lsn = txn.commit_lsn
        self.stats.last_xid = txn.xid
        self.stats.last_seq = last_seq
        log.info(
            "source=%s ack flush=%s xid=%s seqs=%s",
            self.cfg.source, lsn_str(flush_lsn), txn.xid, seqs,
        )

    @staticmethod
    def _safe_close(conn) -> None:
        if conn is None:
            return
        try:
            conn.close()
        except Exception:  # pragma: no cover - best effort cleanup
            pass
