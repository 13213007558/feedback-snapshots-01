# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Core implementation of aiosqlite proxies
"""

import asyncio
import logging
import sqlite3
from collections.abc import AsyncIterator, Generator, Iterable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from queue import Empty, Queue, SimpleQueue
from threading import Event, Thread
from typing import Any, Callable, Literal, Optional, Union
from warnings import warn
import weakref

from .access import (
    Capability,
    Request,
    RequestAuthorizer,
    Scope,
    table_scope,
)
from .context import contextmanager
from .cursor import Cursor

__all__ = ["connect", "Connection", "Cursor"]

AuthorizerCallback = Callable[[int, str, str, str, str], int]

LOG = logging.getLogger("aiosqlite")


IsolationLevel = Optional[Literal["DEFERRED", "IMMEDIATE", "EXCLUSIVE"]]


def set_result(fut: asyncio.Future, result: Any) -> None:
    """Set the result of a future if it hasn't been set already."""
    if not fut.done():
        fut.set_result(result)


def set_exception(fut: asyncio.Future, e: BaseException) -> None:
    """Set the exception of a future if it hasn't been set already."""
    if not fut.done():
        fut.set_exception(e)


_STOP_RUNNING_SENTINEL = object()


def _allow_all(request: Request) -> bool:
    return True


_ALLOW_ALL = RequestAuthorizer(_allow_all)


@dataclass
class QueueItem:
    """A unit of work waiting for the worker thread.

    ``gate`` lets a test pause the worker so items stay queued, which makes the
    pre/post-takeover distinction observable. ``started`` flips on the worker
    thread the moment it picks the item up; an item cancelled before that never
    runs, while one cancelled afterwards may already have side effects.
    """

    future: Optional[asyncio.Future]
    function: Callable[[], Any]
    scope: Optional[Scope] = None
    sql: Optional[str] = None
    origin: str = "execute"
    gate: Optional[Event] = None
    started: Event = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.started is None:
            self.started = Event()


_TxQueue = SimpleQueue[QueueItem]


def _connection_worker_thread(
    tx: _TxQueue,
    connection_ref: "weakref.ReferenceType[Connection]",
):
    """
    Execute function calls on a separate thread.

    A weak reference to the connection avoids a worker->connection cycle that
    would otherwise prevent an unclosed connection from being garbage
    collected. The active authorizer is read through that reference on every
    item so a policy swapped at runtime takes effect immediately.

    :meta private:
    """
    item: Optional[QueueItem] = None
    future: Optional[asyncio.Future] = None
    function: Optional[Callable[[], Any]] = None

    while True:
        # Continues running until all queue items are processed,
        # even after connection is closed (so we can finalize all
        # futures)

        item = tx.get()

        if item.gate is not None:
            # Hold the item in the queue until the regression test releases
            # the gate, so it is demonstrably queued rather than running.
            item.gate.wait()

        item.started.set()
        future, function = item.future, item.function

        if future is not None and future.cancelled():
            # Cancelled on the event loop before the worker took over: never
            # touch SQLite for this request and leave its future cancelled.
            LOG.debug("skipping cancelled queued operation %s", function)
            item = future = function = None
            continue

        connection = connection_ref()
        authorizer = connection._authorizer if connection is not None else _ALLOW_ALL
        try:
            LOG.debug("executing %s", function)
            # Resolve the scope (expanding it through triggers) and bind it
            # *before* the function runs: SQLite invokes the authorizer while
            # it prepares the statement, which happens inside function().
            scope = (
                connection._resolve_scope(item.scope)
                if connection is not None
                else item.scope
            )
            authorizer.begin(scope, item.sql, item.origin)
            try:
                result = function()
            finally:
                authorizer.end()

            if future:
                future.get_loop().call_soon_threadsafe(set_result, future, result)
            LOG.debug("operation %s completed", function)

            if result is _STOP_RUNNING_SENTINEL:
                break

        except BaseException as e:  # noqa B036
            LOG.debug("returning exception %s", e)
            if future:
                future.get_loop().call_soon_threadsafe(set_exception, future, e)
        finally:
            # Drop references so a completed item cannot keep the connection
            # (or its bound sqlite objects) alive after the caller lets go.
            item = future = function = connection = None


class Connection:
    def __init__(
        self,
        connector: Callable[[], sqlite3.Connection],
        iter_chunk_size: int,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        request_authorizer: Optional[RequestAuthorizer] = None,
    ) -> None:
        self._running = True
        self._connection: Optional[sqlite3.Connection] = None
        self._connector = connector
        self._tx: _TxQueue = SimpleQueue()
        self._iter_chunk_size = iter_chunk_size
        self._authorizer = request_authorizer or _ALLOW_ALL
        # When set, the worker blocks on this event before running the next
        # gated item. Used by the regression test to freeze the queue.
        self._gate: Optional[Event] = None
        self._thread = Thread(
            target=_connection_worker_thread,
            args=(self._tx, weakref.ref(self)),
        )

        if loop is not None:
            warn(
                "aiosqlite.Connection no longer uses the `loop` parameter",
                DeprecationWarning,
            )

    def __del__(self):
        if self._connection is None:
            return

        warn(
            (
                f"{self!r} was deleted before being closed. "
                "Please use 'async with' or '.close()' to close the connection properly."
            ),
            ResourceWarning,
            stacklevel=1,
        )

        # Don't try to be creative here, the event loop may have already been closed.
        # Simply stop the worker thread, and let the underlying sqlite3 connection
        # be finalized by its own __del__.
        self.stop()

    def stop(self) -> Optional[asyncio.Future]:
        """Stop the background thread. Prefer `async with` or `await close()`"""
        self._running = False

        def close_and_stop():
            if self._connection is not None:
                self._connection.close()
                self._connection = None
            return _STOP_RUNNING_SENTINEL

        try:
            future = asyncio.get_event_loop().create_future()
        except Exception:
            future = None

        self._tx.put_nowait(QueueItem(future, close_and_stop))
        return future

    @property
    def _conn(self) -> sqlite3.Connection:
        if self._connection is None:
            raise ValueError("no active connection")

        return self._connection

    def _execute_insert(self, sql: str, parameters: Any) -> Optional[sqlite3.Row]:
        cursor = self._conn.execute(sql, parameters)
        cursor.execute("SELECT last_insert_rowid()")
        return cursor.fetchone()

    def _execute_fetchall(self, sql: str, parameters: Any) -> Iterable[sqlite3.Row]:
        cursor = self._conn.execute(sql, parameters)
        return cursor.fetchall()

    def _submit(
        self,
        fn: Callable[..., Any],
        *args: Any,
        scope: Optional[Scope] = None,
        sql: Optional[str] = None,
        origin: str = "execute",
        **kwargs: Any,
    ) -> QueueItem:
        """Queue a function and return the tracked :class:`QueueItem`."""
        if not self._running or not self._connection:
            raise ValueError("Connection closed")

        function = partial(fn, *args, **kwargs)
        future = asyncio.get_event_loop().create_future()
        item = QueueItem(
            future,
            function,
            scope=scope,
            sql=sql,
            origin=origin,
            gate=self._gate,
        )
        self._tx.put_nowait(item)
        return item

    async def _execute(
        self,
        fn,
        *args,
        scope: Optional[Scope] = None,
        sql: Optional[str] = None,
        **kwargs,
    ):
        """Queue a function with the given arguments for execution."""
        item = self._submit(fn, *args, scope=scope, sql=sql, **kwargs)
        assert item.future is not None
        return await item.future

    async def _connect(self) -> "Connection":
        """Connect to the actual sqlite database."""
        if self._connection is None:
            try:
                future = asyncio.get_event_loop().create_future()

                def connector() -> sqlite3.Connection:
                    connection = self._connector()
                    # SQLite authorizers must be installed from the thread that
                    # owns the connection, i.e. the worker thread.
                    connection.set_authorizer(self._authorizer.sqlite_hook)
                    return connection

                self._tx.put_nowait(QueueItem(future, connector))
                self._connection = await future
            except BaseException:
                self.stop()
                self._connection = None
                raise

        return self

    @staticmethod
    def _infer_scope(sql: str) -> Scope:
        """Build a :class:`Scope` for a statement based on its leading verb."""
        verb = sql.lstrip().split(None, 1)[0].upper() if sql.strip() else ""
        tables = table_scope(sql)
        capability = (
            Capability.READ
            if verb in {"SELECT", "WITH", "PRAGMA", "EXPLAIN"}
            else Capability.WRITE
        )
        return Scope(capability, frozenset(tables))

    def _expand_write_scope(self, scope: Scope) -> Scope:
        """Add every table a trigger on a scoped table may write to.

        Runs on the worker thread so it can read ``sqlite_master``. A write to
        a table fires its triggers, whose own writes must be covered by the
        same grant or SQLite rejects the whole statement.
        """
        if scope.capability is not Capability.WRITE or not scope.tables:
            return scope

        expanded = set(scope.tables)
        rows = self._conn.execute(
            "SELECT tbl_name, sql FROM sqlite_master "
            "WHERE type = 'trigger' AND sql IS NOT NULL"
        ).fetchall()
        for table_name, trigger_sql in rows:
            if table_name in expanded:
                expanded.update(table_scope(trigger_sql))
        return Scope(Capability.WRITE, frozenset(expanded))

    def _resolve_scope(self, scope: Optional[Scope]) -> Optional[Scope]:
        if scope is None or scope.capability is not Capability.WRITE:
            return scope
        return self._expand_write_scope(scope)

    def _scope_for(self, sql: str, scope: Optional[Scope]) -> Scope:
        return scope if scope is not None else self._infer_scope(sql)

    def arm_gate(self) -> Event:
        """Block the worker on subsequent items until :meth:`release_gate`.

        Returns the :class:`~threading.Event` the worker waits on. Intended for
        regression tests that need statements to remain queued.
        """
        self._gate = Event()
        return self._gate

    def release_gate(self) -> None:
        """Release a gate installed by :meth:`arm_gate`."""
        if self._gate is not None:
            self._gate.set()
            self._gate = None

    @property
    def pending(self) -> int:
        """Number of items currently sitting in the worker's queue."""
        return self._tx.qsize()

    def __await__(self) -> Generator[Any, None, "Connection"]:
        self._thread.start()
        return self._connect().__await__()

    async def __aenter__(self) -> "Connection":
        return await self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    @contextmanager
    async def cursor(self) -> Cursor:
        """Create an aiosqlite cursor wrapping a sqlite3 cursor object."""
        return Cursor(self, await self._execute(self._conn.cursor))

    async def commit(self) -> None:
        """Commit the current transaction."""
        await self._execute(self._conn.commit)

    async def rollback(self) -> None:
        """Roll back the current transaction."""
        await self._execute(self._conn.rollback)

    async def close(self) -> None:
        """Complete queued queries/cursors and close the connection."""

        if self._connection is None:
            return

        try:
            await self._execute(self._conn.close)
        except Exception:
            LOG.info("exception occurred while closing connection")
            raise
        finally:
            self._connection = None
            future = self.stop()
            if future:
                await future

    @contextmanager
    async def execute(
        self,
        sql: str,
        parameters: Optional[Iterable[Any]] = None,
        scope: Optional[Scope] = None,
    ) -> Cursor:
        """Helper to create a cursor and execute the given query."""
        if parameters is None:
            parameters = []
        request_scope = self._scope_for(sql, scope)
        item = self._submit(
            self._conn.execute, sql, parameters, scope=request_scope, sql=sql
        )
        assert item.future is not None
        cursor = await item.future
        return Cursor(self, cursor, scope=request_scope)

    @contextmanager
    async def execute_insert(
        self,
        sql: str,
        parameters: Optional[Iterable[Any]] = None,
        scope: Optional[Scope] = None,
    ) -> Optional[sqlite3.Row]:
        """Helper to insert and get the last_insert_rowid."""
        if parameters is None:
            parameters = []
        request_scope = self._scope_for(sql, scope)
        item = self._submit(
            self._execute_insert, sql, parameters, scope=request_scope, sql=sql
        )
        assert item.future is not None
        return await item.future

    @contextmanager
    async def execute_fetchall(
        self,
        sql: str,
        parameters: Optional[Iterable[Any]] = None,
        scope: Optional[Scope] = None,
    ) -> Iterable[sqlite3.Row]:
        """Helper to execute a query and return all the data."""
        if parameters is None:
            parameters = []
        request_scope = self._scope_for(sql, scope)
        item = self._submit(
            self._execute_fetchall, sql, parameters, scope=request_scope, sql=sql
        )
        assert item.future is not None
        return await item.future

    @contextmanager
    async def executemany(
        self,
        sql: str,
        parameters: Iterable[Iterable[Any]],
        scope: Optional[Scope] = None,
    ) -> Cursor:
        """Helper to create a cursor and execute the given multiquery."""
        request_scope = self._scope_for(sql, scope)
        item = self._submit(
            self._conn.executemany, sql, parameters, scope=request_scope, sql=sql
        )
        assert item.future is not None
        cursor = await item.future
        return Cursor(self, cursor, scope=request_scope)

    @contextmanager
    async def executescript(self, sql_script: str) -> Cursor:
        """Helper to create a cursor and execute a user script."""
        cursor = await self._execute(self._conn.executescript, sql_script)
        return Cursor(self, cursor)

    async def interrupt(self) -> None:
        """Interrupt pending queries."""
        return self._conn.interrupt()

    async def create_function(
        self, name: str, num_params: int, func: Callable, deterministic: bool = False
    ) -> None:
        """
        Create user-defined function that can be later used
        within SQL statements. Must be run within the same thread
        that query executions take place so instead of executing directly
        against the connection, we defer this to `run` function.

        If ``deterministic`` is true, the created function is marked as deterministic,
        which allows SQLite to perform additional optimizations. This flag is supported
        by SQLite 3.8.3 or higher, ``NotSupportedError`` will be raised if used with
        older versions.
        """
        await self._execute(
            self._conn.create_function,
            name,
            num_params,
            func,
            deterministic=deterministic,
        )

    @property
    def in_transaction(self) -> bool:
        return self._conn.in_transaction

    @property
    def isolation_level(self) -> Optional[str]:
        return self._conn.isolation_level

    @isolation_level.setter
    def isolation_level(self, value: IsolationLevel) -> None:
        self._conn.isolation_level = value

    @property
    def row_factory(self) -> Optional[type]:
        return self._conn.row_factory

    @row_factory.setter
    def row_factory(self, factory: Optional[type]) -> None:
        self._conn.row_factory = factory

    @property
    def text_factory(self) -> Callable[[bytes], Any]:
        return self._conn.text_factory

    @text_factory.setter
    def text_factory(self, factory: Callable[[bytes], Any]) -> None:
        self._conn.text_factory = factory

    @property
    def total_changes(self) -> int:
        return self._conn.total_changes

    async def enable_load_extension(self, value: bool) -> None:
        await self._execute(self._conn.enable_load_extension, value)  # type: ignore

    async def load_extension(self, path: str):
        await self._execute(self._conn.load_extension, path)  # type: ignore

    async def set_progress_handler(
        self, handler: Callable[[], Optional[int]], n: int
    ) -> None:
        await self._execute(self._conn.set_progress_handler, handler, n)

    async def set_trace_callback(self, handler: Callable) -> None:
        await self._execute(self._conn.set_trace_callback, handler)

    async def set_authorizer(
        self, authorizer_callback: Optional[AuthorizerCallback]
    ) -> None:
        """
        Set an authorizer callback to control database access.

        The authorizer callback is invoked for each SQL statement that is prepared,
        and controls whether specific operations are permitted.

        Example::

            import sqlite3

            def restrict_drops(action_code, arg1, arg2, db_name, trigger_name):
                # Deny all DROP operations
                if action_code == sqlite3.SQLITE_DROP_TABLE:
                    return sqlite3.SQLITE_DENY
                # Allow everything else
                return sqlite3.SQLITE_OK

            await conn.set_authorizer(restrict_drops)

        See ``sqlite3`` documentation for details:
        https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.set_authorizer

        :param authorizer_callback: An optional callable that receives five arguments:

            - ``action_code`` (int): The action to be authorized (e.g., ``SQLITE_READ``)
            - ``arg1`` (str): First argument, meaning depends on ``action_code``
            - ``arg2`` (str): Second argument, meaning depends on ``action_code``
            - ``db_name`` (str): Database name (e.g., ``"main"``, ``"temp"``)
            - ``trigger_name`` (str): Name of trigger or view that is doing the access,
              or ``None``

            The callback should return:

            - ``SQLITE_OK`` (0): Allow the operation
            - ``SQLITE_DENY`` (1): Deny the operation, raise ``sqlite3.DatabaseError``
            - ``SQLITE_IGNORE`` (2): Treat operation as no-op

            Pass ``None`` to remove the authorizer.
        """
        await self._execute(self._conn.set_authorizer, authorizer_callback)

    async def set_request_authorizer(
        self, request_authorizer: Optional[RequestAuthorizer]
    ) -> None:
        """
        Install or remove the optional request-level :class:`RequestAuthorizer`.

        The policy is enforced at three points: when a statement reaches the
        front of the queue, when SQLite performs a write (including from a
        trigger), and each time a cursor fetches another row. Pass ``None`` to
        fall back to an always-allow policy.
        """
        self._authorizer = request_authorizer or _ALLOW_ALL
        await self._execute(self._conn.set_authorizer, self._authorizer.sqlite_hook)

    @property
    def request_authorizer(self) -> RequestAuthorizer:
        """The request-level policy currently attached to the connection."""
        return self._authorizer

    async def iterdump(self) -> AsyncIterator[str]:
        """
        Return an async iterator to dump the database in SQL text format.

        Example::

            async for line in db.iterdump():
                ...

        """
        dump_queue: Queue = Queue()

        def dumper():
            try:
                for line in self._conn.iterdump():
                    dump_queue.put_nowait(line)
                dump_queue.put_nowait(None)

            except Exception:
                LOG.exception("exception while dumping db")
                dump_queue.put_nowait(None)
                raise

        fut = self._execute(dumper)
        task = asyncio.ensure_future(fut)

        while True:
            try:
                line: Optional[str] = dump_queue.get_nowait()
                if line is None:
                    break
                yield line

            except Empty:
                if task.done():
                    LOG.warning("iterdump completed unexpectedly")
                    break

                await asyncio.sleep(0.01)

        await task

    async def backup(
        self,
        target: Union["Connection", sqlite3.Connection],
        *,
        pages: int = 0,
        progress: Optional[Callable[[int, int, int], None]] = None,
        name: str = "main",
        sleep: float = 0.250,
    ) -> None:
        """
        Make a backup of the current database to the target database.

        Takes either a standard sqlite3 or aiosqlite Connection object as the target.
        """
        if isinstance(target, Connection):
            target = target._conn

        await self._execute(
            self._conn.backup,
            target,
            pages=pages,
            progress=progress,
            name=name,
            sleep=sleep,
        )


def connect(
    database: Union[str, Path],
    *,
    iter_chunk_size=64,
    loop: Optional[asyncio.AbstractEventLoop] = None,
    request_authorizer: Optional[RequestAuthorizer] = None,
    **kwargs: Any,
) -> Connection:
    """Create and return a connection proxy to the sqlite database."""

    if loop is not None:
        warn(
            "aiosqlite.connect() no longer uses the `loop` parameter",
            DeprecationWarning,
        )

    def connector() -> sqlite3.Connection:
        if isinstance(database, str):
            loc = database
        elif isinstance(database, bytes):
            loc = database.decode("utf-8")
        else:
            loc = str(database)

        return sqlite3.connect(loc, **kwargs)

    return Connection(connector, iter_chunk_size, request_authorizer=request_authorizer)
