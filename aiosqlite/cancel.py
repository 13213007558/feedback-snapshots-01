# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Targeted cancellation (stop-loss) for long-running statements.

A plain ``asyncio.Task.cancel()`` only cancels the coroutine waiting on the
result.  The queued function keeps running on the connection's worker thread,
so a slow report query keeps holding the single serialized connection and
every later read/write waits behind it.

The classes in this module give a running service a way to abort *one*
identified operation while leaving every other statement untouched:

* a queued operation is skipped before it ever touches SQLite;
* a running statement is interrupted through SQLite's progress handler, which
  aborts only that statement (a statement-level rollback) and never the
  surrounding connection or transaction;
* an operation that has already completed keeps its result, cancellation
  becomes a harmless no-op that reports ``ALREADY_COMPLETE``.

Committing and rolling back are never interruptible, so a transaction can never
be left half-committed by a stop-loss action.
"""

import asyncio
import sqlite3
import threading
from enum import Enum
from functools import partial
from typing import Any, Callable, Optional
from warnings import warn

from .core import Connection
from .cursor import Cursor

__all__ = [
    "CancellableConnection",
    "CancelStatus",
    "OperationCancelledError",
    "connect",
]


class CancelStatus(str, Enum):
    """Outcome of a single :meth:`CancellableConnection.cancel` request."""

    #: No live operation with that id (never registered, or already reaped).
    NOT_FOUND = "not_found"
    #: The statement had finished; its result is delivered untouched.
    ALREADY_COMPLETE = "already_complete"
    #: The operation was still waiting in the queue and was skipped.
    QUEUED = "queued"
    #: The statement was executing and has been asked to interrupt.
    RUNNING = "running"
    #: The operation is protected (e.g. a commit) and cannot be cancelled.
    PROTECTED = "protected"


class OperationCancelledError(sqlite3.OperationalError):
    """Raised on the future of an operation that a stop-loss action targeted."""

    def __init__(self, op_id: str, phase: str) -> None:
        self.op_id = op_id
        self.phase = phase
        super().__init__(f"operation {op_id!r} cancelled while {phase}")


#: Worker-thread phases recorded for each registered operation.
PHASE_QUEUED = "queued"
PHASE_RUNNING = "running"
PHASE_COMPLETE = "complete"


class CancellableConnection(Connection):
    """A :class:`~aiosqlite.Connection` with per-operation cancellation."""

    def __init__(
        self,
        connector: Callable[[], sqlite3.Connection],
        iter_chunk_size: int,
        loop: Optional[Any] = None,
        progress_steps: int = 100,
    ) -> None:
        super().__init__(connector, iter_chunk_size, loop)
        self._cancel_lock = threading.RLock()
        self._ops: dict[str, dict[str, Any]] = {}
        self._cancelled: set[str] = set()
        self._finished: set[str] = set()
        self._current_op_id: Optional[str] = None
        self._op_counter = 0
        self._progress_steps = progress_steps
        self._progress_installed = False
        #: Optional observability hook called (off the lock) on phase changes.
        self.on_op_phase: Optional[Callable[[str, str], None]] = None

    # -- connection / hook setup -------------------------------------------

    async def _connect(self) -> "CancellableConnection":
        await super()._connect()
        if not self._progress_installed:
            # Thread-affine call: run it on the worker thread like any op.
            await self._execute(
                self._conn.set_progress_handler,
                self._progress_callback,
                self._progress_steps,
                cancellable=False,
            )
            self._progress_installed = True
        return self

    def _new_op_id(self, label: Optional[str] = None) -> str:
        with self._cancel_lock:
            self._op_counter += 1
            seq = self._op_counter
        return f"op-{seq}" if label is None else f"op-{seq}:{label}"

    # -- the single choke point every worker call flows through ------------

    async def _execute(
        self,
        fn: Callable[..., Any],
        *args: Any,
        op_id: Optional[str] = None,
        cancellable: bool = True,
        **kwargs: Any,
    ) -> Any:
        if not self._running or not self._connection:
            raise ValueError("Connection closed")

        op_id = op_id or self._new_op_id()
        future = asyncio.get_event_loop().create_future()
        function = partial(fn, *args, **kwargs)
        wrapped = partial(self._run_operation, op_id, function, cancellable)

        with self._cancel_lock:
            self._ops[op_id] = {
                "phase": PHASE_QUEUED,
                "future": future,
                "cancellable": cancellable,
            }

        self._tx.put_nowait((future, wrapped))
        try:
            return await future
        finally:
            with self._cancel_lock:
                self._ops.pop(op_id, None)
                self._cancelled.discard(op_id)
                self._finished.discard(op_id)

    def _run_operation(
        self, op_id: str, function: Callable[[], Any], cancellable: bool
    ) -> Any:
        """Bookkeeping wrapper executed on the serialized worker thread."""
        skip_queued = False
        with self._cancel_lock:
            op = self._ops.get(op_id)
            if op is not None and cancellable and op_id in self._cancelled:
                op["phase"] = PHASE_COMPLETE
                self._finished.add(op_id)
                skip_queued = True
            elif op is not None:
                op["phase"] = PHASE_RUNNING
                self._current_op_id = op_id

        if skip_queued:
            self._fire_phase(op_id, PHASE_COMPLETE)
            raise OperationCancelledError(op_id, PHASE_QUEUED)

        self._fire_phase(op_id, PHASE_RUNNING)

        try:
            return function()
        except sqlite3.OperationalError as exc:
            with self._cancel_lock:
                targeted = cancellable and op_id in self._cancelled
            if targeted and _is_interrupted(exc):
                raise OperationCancelledError(op_id, PHASE_RUNNING) from exc
            raise
        finally:
            with self._cancel_lock:
                self._current_op_id = None
                if op is not None:
                    op["phase"] = PHASE_COMPLETE
                    self._finished.add(op_id)
            self._fire_phase(op_id, PHASE_COMPLETE)

    def _progress_callback(self) -> int:
        """SQLite progress handler: 1 aborts the current statement only."""
        with self._cancel_lock:
            op_id = self._current_op_id
            op = self._ops.get(op_id) if op_id is not None else None
            targeted = (
                op_id is not None
                and op is not None
                and op["cancellable"]
                and op_id in self._cancelled
            )
        return 1 if targeted else 0

    # -- public stop-loss API ----------------------------------------------

    def cancel(self, op_id: str) -> CancelStatus:
        """
        Request cancellation of one operation.

        Thread-safe and synchronous, so it can be driven from an asyncio
        timeout, an admin endpoint, or a signal handler on another thread.
        """
        with self._cancel_lock:
            op = self._ops.get(op_id)
            if op is None:
                return CancelStatus.NOT_FOUND
            if op["phase"] == PHASE_COMPLETE or op["future"].done():
                return CancelStatus.ALREADY_COMPLETE
            if not op["cancellable"]:
                return CancelStatus.PROTECTED

            self._cancelled.add(op_id)
            if op["phase"] == PHASE_QUEUED:
                return CancelStatus.QUEUED
            return CancelStatus.RUNNING

    def snapshot(self) -> dict[str, Any]:
        """Thread-safe view of the worker, for diagnostics and attribution."""
        with self._cancel_lock:
            operations = [
                {
                    "op_id": op_id,
                    "phase": op["phase"],
                    "cancellable": op["cancellable"],
                }
                for op_id, op in self._ops.items()
            ]
            return {
                "current": self._current_op_id,
                "operations": operations,
                "registered": len(self._ops),
                "cancelled": set(self._cancelled),
                "finished": set(self._finished),
            }

    # -- protected transaction boundaries ----------------------------------

    async def commit(self) -> None:
        await self._execute(self._conn.commit, cancellable=False)

    async def rollback(self) -> None:
        await self._execute(self._conn.rollback, cancellable=False)

    async def set_isolation_level(self, value: Optional[str]) -> None:
        """Thread-safe setter; the raw sqlite3 object lives on the worker."""

        def apply() -> None:
            self._conn.isolation_level = value

        await self._execute(apply, cancellable=False)

    async def close(self) -> None:
        await super().close()

    # -- convenient report helpers -----------------------------------------

    async def execute_cancellable(
        self,
        sql: str,
        parameters: Optional[Any] = None,
        *,
        op_id: Optional[str] = None,
        label: str = "report",
    ) -> tuple[str, Cursor]:
        """Run a report statement, returning its cancellation id and cursor."""
        op_id = op_id or self._new_op_id(label)
        cursor = await self._execute(
            self._conn.execute, sql, parameters or [], op_id=op_id
        )
        return op_id, Cursor(self, cursor)

    async def fetchall_cancellable(
        self,
        sql: str,
        parameters: Optional[Any] = None,
        *,
        op_id: Optional[str] = None,
        label: str = "report",
    ) -> tuple[str, list[Any]]:
        """Run and fully materialize a report under one cancellation id."""
        op_id = op_id or self._new_op_id(label)

        def run() -> list[Any]:
            cursor = self._conn.execute(sql, parameters or [])
            return cursor.fetchall()

        rows = await self._execute(run, op_id=op_id)
        return op_id, rows

    def _fire_phase(self, op_id: str, phase: str) -> None:
        hook = self.on_op_phase
        if hook is not None:
            hook(op_id, phase)


def _is_interrupted(exc: sqlite3.OperationalError) -> bool:
    # Prefer the structured SQLite result code (SQLITE_INTERRUPT == 9);
    # fall back to the message on builds that do not expose the attribute.
    code = getattr(exc, "sqlite_errorcode", None)
    if code is not None:
        return (code & 0xFF) == sqlite3.SQLITE_INTERRUPT
    return str(exc).strip().lower() == "interrupted"


def connect(
    database: Any,
    *,
    iter_chunk_size: int = 64,
    progress_steps: int = 100,
    loop: Optional[Any] = None,
    **kwargs: Any,
) -> CancellableConnection:
    """Create and return a cancellable proxy to a sqlite database."""
    if loop is not None:
        warn(
            "aiosqlite.connect() no longer uses the `loop` parameter",
            DeprecationWarning,
        )

    def connector() -> sqlite3.Connection:
        if isinstance(database, (str, bytes)):
            loc = database.decode("utf-8") if isinstance(database, bytes) else database
        else:
            loc = str(database)
        return sqlite3.connect(loc, **kwargs)

    return CancellableConnection(
        connector, iter_chunk_size, progress_steps=progress_steps
    )
