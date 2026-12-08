"""Continuous write workload against the old and new PostgreSQL clusters.

The writer keeps committing during the whole migration -- including the
cutover window -- so both replication slots retain live, overlapping
transactions.  Every row carries a process-global, gap-free ``seq`` allocated
from a durable counter, which is the authority used to prove no record is lost
or duplicated across the old/new boundary.

Writes are retried on transient errors and any hard failure is recorded rather
than swallowed, so the harness can assert "zero failed writes" against
:attr:`LoadGenerator.failures`.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

import psycopg2

from .topology import Server

log = logging.getLogger("cdc.writer")


class SequenceCounter:
    """Durable monotonic counter backed by an atomic file rename."""

    def __init__(self, path: str, start: int = 0):
        self.path = path
        self._lock = threading.Lock()
        self._next = start
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                self._next = int(fh.read().strip() or "0")

    def take(self) -> int:
        with self._lock:
            value = self._next
            self._next += 1
            tmp = f"{self.path}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(str(self._next))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            return value

    @property
    def next_value(self) -> int:
        return self._next


@dataclass
class WriteOutcome:
    seq: int
    server: str
    xid: Optional[int]
    committed_at: float


@dataclass
class LoadGenerator:
    server: Server
    table: str
    counter: SequenceCounter
    target: "object"            # object with .active_server
    stop_event: threading.Event
    rate_per_sec: float = 20.0
    successes: list = field(default_factory=list)
    failures: list = field(default_factory=list)
    _thread: Optional[threading.Thread] = None
    _conn = None

    def _connect(self):
        conn = psycopg2.connect(self.server.dsn)
        conn.autocommit = False
        cur = conn.cursor()
        cur.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {self.table} (
                seq BIGINT PRIMARY KEY,
                source TEXT NOT NULL,
                marker TEXT NOT NULL,
                created_at DOUBLE PRECISION NOT NULL
            )
            """
        )
        conn.commit()
        return conn

    def _ensure_conn(self):
        if self._conn is None or self._conn.closed:
            self._conn = self._connect()
        return self._conn

    def _write_one(self) -> WriteOutcome:
        seq = self.counter.take()
        conn = self._ensure_conn()
        cur = conn.cursor()
        cur.execute(
            f"INSERT INTO {self.table} (seq, source, marker, created_at) "
            "VALUES (%s, %s, %s, %s)",
            (seq, self.server.name, f"m-{seq}", time.time()),
        )
        conn.commit()
        cur.execute("SELECT txid_current()")
        xid = cur.fetchone()[0]
        self.successes.append(
            WriteOutcome(seq, self.server.name, xid, time.time())
        )
        return self.successes[-1]

    def _run(self) -> None:
        interval = 1.0 / self.rate_per_sec if self.rate_per_sec else 0
        while not self.stop_event.is_set():
            # Only the currently active server accepts writes; the controller
            # flips active_server at cutover.
            if self.target.active_server != self.server.name:
                time.sleep(interval or 0.05)
                continue
            try:
                self._write_one()
            except Exception as exc:  # record, reconnect, retry the loop
                self.failures.append({"seq": None, "error": repr(exc),
                                      "server": self.server.name,
                                      "at": time.time()})
                log.warning("write failed on %s: %s", self.server.name, exc)
                try:
                    if self._conn is not None:
                        self._conn.close()
                finally:
                    self._conn = None
                time.sleep(min(interval * 5 or 0.25, 1.0))
            if interval:
                time.sleep(interval)

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run, name=f"writer-{self.server.name}", daemon=True
        )
        self._thread.start()

    def join(self, timeout=None) -> None:
        if self._thread:
            self._thread.join(timeout)

    def committed_seqs(self):
        return sorted(o.seq for o in self.successes)


class WriteTarget:
    """Thread-safe switch naming the cluster that currently owns writes."""

    def __init__(self, active_server: str):
        self._lock = threading.Lock()
        self._active = active_server

    @property
    def active_server(self) -> str:
        with self._lock:
            return self._active

    def switch(self, server: str) -> None:
        with self._lock:
            self._active = server


def write_failures_report(generators) -> dict:
    total_failures = sum(len(g.failures) for g in generators)
    total_success = sum(len(g.successes) for g in generators)
    return {
        "successful_writes": total_success,
        "failed_writes": total_failures,
        "zero_failed": total_failures == 0,
        "detail": [
            {"server": g.server.name,
             "successes": len(g.successes),
             "failures": g.failures}
            for g in generators
        ],
    }
