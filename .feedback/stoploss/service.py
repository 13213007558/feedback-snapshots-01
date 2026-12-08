"""
In-process report service backed by one stable CancellableConnection.

The process and the connection entry point never change for the lifetime of
the service; the stop-loss action operates on a registered report operation id
without restarting anything.
"""

from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass, field
from typing import Any, Optional

import aiosqlite
from aiosqlite import CancelStatus, CancellableConnection, OperationCancelledError

# A deliberately CPU-bound report: millions of recursive rows, no I/O wait.
REPORT_SQL = (
    "with recursive r(n) as ("
    "select 1 union all select n + 1 from r where n < :limit"
    ") select count(*), max(n) from r"
)
REPORT_LIMIT = 4_000_000


@dataclass
class ReportHandle:
    op_id: str
    task: "asyncio.Task[list[Any]]"
    started_at: float
    result: Optional[list[Any]] = None
    cancelled: bool = False
    error: Optional[str] = None
    stop_status: Optional[CancelStatus] = None
    stop_at: Optional[float] = None


@dataclass
class ServiceMetrics:
    writes: int = 0
    reads: int = 0
    reports_completed: int = 0
    reports_aborted: int = 0
    write_latencies: list[float] = field(default_factory=list)
    events: list[tuple[float, str]] = field(default_factory=list)

    def log(self, message: str) -> None:
        self.events.append((time.monotonic(), message))


class ReportService:
    """Holds one connection and serializes all statements through it."""

    def __init__(self, db_path: str, *, progress_steps: int = 100) -> None:
        self.db_path = db_path
        self._progress_steps = progress_steps
        self.db: Optional[CancellableConnection] = None
        self.pid = os.getpid()
        self._reports: dict[str, ReportHandle] = {}
        self.metrics = ServiceMetrics()

    async def start(self) -> None:
        self.db = aiosqlite.cancel.connect(
            self.db_path, progress_steps=self._progress_steps
        )
        await self.db
        await self.db.execute(
            "create table if not exists ledger("
            "id integer primary key autoincrement, note text)"
        )
        # WAL lets a genuinely separate connection observe committed writes
        # while the service keeps working on its own connection.
        await self.db.execute("pragma journal_mode=wal")
        await self.db.commit()
        self.metrics.log("service started")

    @property
    def connection_entry(self) -> str:
        """Stable identity of the single connection the service talks through."""
        assert self.db is not None
        return f"{self.db_path}#worker={self.db._thread.name}#pid={self.pid}"

    def reserve_report_id(self, label: str = "report") -> str:
        assert self.db is not None
        return self.db._new_op_id(label)

    def submit_report(
        self, op_id: Optional[str] = None, limit: int = REPORT_LIMIT
    ) -> ReportHandle:
        assert self.db is not None
        op_id = op_id or self.reserve_report_id()
        handle = ReportHandle(op_id, None, time.monotonic())
        handle.task = asyncio.ensure_future(self._run_report(handle, limit))
        self._reports[op_id] = handle
        return handle

    async def _run_report(self, handle: ReportHandle, limit: int) -> list[Any]:
        try:
            _, rows = await self.db.fetchall_cancellable(
                REPORT_SQL, {"limit": limit}, op_id=handle.op_id
            )
            handle.result = rows
            self.metrics.reports_completed += 1
            return rows
        except OperationCancelledError as exc:
            handle.cancelled = True
            handle.error = str(exc)
            self.metrics.reports_aborted += 1
            raise

    async def write(self, note: str) -> int:
        assert self.db is not None
        t0 = time.monotonic()
        row = await self.db.execute_insert(
            "insert into ledger(note) values (?)", (note,)
        )
        await self.db.commit()
        latency = time.monotonic() - t0
        self.metrics.writes += 1
        self.metrics.write_latencies.append(latency)
        self.metrics.log(f"write committed row={row[0]} latency={latency:.4f}")
        return row[0]

    async def read_count(self) -> int:
        assert self.db is not None
        rows = await self.db.execute_fetchall("select count(*) from ledger")
        self.metrics.reads += 1
        return int(rows[0][0])

    def stop_loss(self, op_id: str) -> CancelStatus:
        """The production stop-loss entry point: thread-safe, synchronous."""
        assert self.db is not None
        handle = self._reports.get(op_id)
        status = self.db.cancel(op_id)
        if handle is not None:
            handle.stop_status = status
            handle.stop_at = time.monotonic()
        self.metrics.log(f"stop_loss op={op_id} status={status.value}")
        return status

    def snapshot(self) -> dict[str, Any]:
        assert self.db is not None
        return self.db.snapshot()

    async def stop(self) -> None:
        assert self.db is not None
        await self.db.close()
        self.metrics.log("service stopped")
