# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Durable, resumable change stream built on top of :mod:`aiosqlite`.

Producers append opaque payloads inside transactions; each appended event
receives a gap-free sequence number and the identifier of the transaction
that published it. Consumers subscribe by name and read the stream through
their own read-only connection, which pins a WAL snapshot (a *transaction
view*) until they are ready to observe newer commits. Progress is recorded
per consumer with explicit acknowledgements, so an export process that dies
after prefetching - but before acknowledging - resumes at the last durable
acknowledgement and neither skips unconfirmed events nor redelivers the
already confirmed contiguous prefix.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Deque, Optional, Union, cast
from urllib.parse import quote

from .. import connect
from ..core import Connection

__all__ = ["Event", "EventStore", "Subscription"]

PathLike = Union[str, Path]
Payload = Union[bytes, str]


async def _scalar(connection: Connection, sql: str, *params: Any) -> Any:
    """Run ``sql`` and return the first column of the first row."""
    rows = cast(
        list[tuple[Any, ...]], await connection.execute_fetchall(sql, params)
    )
    return rows[0][0]


async def _first_row(
    connection: Connection, sql: str, *params: Any
) -> Optional[tuple[Any, ...]]:
    """Run ``sql`` and return the first row, or ``None`` when empty."""
    rows = cast(
        list[tuple[Any, ...]], await connection.execute_fetchall(sql, params)
    )
    return rows[0] if rows else None


@dataclass(frozen=True)
class Event:
    """A single entry of the change stream.

    :param seq: gap-free sequence number, starting at one.
    :param txid: identifier of the transaction that appended the event.
    :param payload: the opaque payload stored by the producer.
    """

    seq: int
    txid: int
    payload: bytes


_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS stream_events ("
    " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " txid INTEGER NOT NULL,"
    " payload BLOB NOT NULL"
    ")",
    "CREATE TABLE IF NOT EXISTS stream_consumers ("
    " name TEXT PRIMARY KEY,"
    " ack_seq INTEGER NOT NULL,"
    " view_txid INTEGER NOT NULL"
    ")",
)


class EventStore:
    """A durable append-only change log with independent consumer cursors.

    The store owns one read-write :class:`aiosqlite.Connection`. Every
    :meth:`append` call is one SQLite transaction and therefore receives a
    unique, monotonically increasing transaction identifier. Subscriptions
    open additional read-only connections so that a slow consumer can keep an
    older WAL snapshot while the writer keeps committing.
    """

    def __init__(self, connection: Connection, *, poll_interval: float = 0.05):
        self._db = connection
        self._poll_interval = poll_interval
        self._append_lock = asyncio.Lock()
        self._wakeup = asyncio.Event()
        self._subscriptions: dict[str, Subscription] = {}
        self._closed = False
        self._db_filename: Optional[str] = None

    @property
    def connection(self) -> Connection:
        """The read-write connection backing the store."""
        return self._db

    @property
    def closed(self) -> bool:
        return self._closed

    async def __aenter__(self) -> "EventStore":
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    async def initialize(self) -> "EventStore":
        """Create the stream schema and switch the database to WAL mode."""
        await self._db.execute("PRAGMA journal_mode=WAL")
        await self._db.execute("PRAGMA busy_timeout=5000")
        for statement in _SCHEMA:
            await self._db.execute(statement)
        await self._db.commit()

        def _read_filename() -> Optional[str]:
            cursor = self._db._conn.execute("PRAGMA database_list")
            try:
                for _, name, filename in cursor.fetchall():
                    if name == "main":
                        return filename or None
            finally:
                cursor.close()
            return None

        self._db_filename = await self._db._execute(_read_filename)
        return self

    # ------------------------------------------------------------------
    # Producer side
    # ------------------------------------------------------------------

    async def append(self, payload: Union[Payload, list[Payload]]) -> list[int]:
        """Append one payload or a batch of payloads in a single transaction.

        Returns the gap-free list of sequence numbers assigned to the new
        events. An empty batch writes nothing and returns an empty list.
        """
        if isinstance(payload, (bytes, str)):
            payloads: list[Payload] = [payload]
        else:
            payloads = list(payload)

        if not payloads:
            return []

        async with self._append_lock:
            if self._closed:
                raise ValueError("event store is closed")
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                txid = await _scalar(
                    self._db,
                    "SELECT COALESCE(MAX(txid), 0) + 1 FROM stream_events",
                )
                seqs: list[int] = []
                for item in payloads:
                    cursor = await self._db.execute(
                        "INSERT INTO stream_events (txid, payload) VALUES (?, ?)",
                        (txid, item),
                    )
                    seqs.append(cast(int, cursor.lastrowid))
                    await cursor.close()
                await self._db.commit()
            except BaseException:
                await self._db.rollback()
                raise

        self._wakeup.set()
        return seqs

    async def latest_seq(self) -> int:
        """Return the sequence number of the most recently appended event."""
        return cast(
            int,
            await _scalar(
                self._db, "SELECT COALESCE(MAX(seq), 0) FROM stream_events"
            ),
        )

    # ------------------------------------------------------------------
    # Consumer side
    # ------------------------------------------------------------------

    async def subscribe(self, name: str) -> "Subscription":
        """Open (or reopen) an independent subscription for ``name``.

        Reopening a previously acknowledged consumer resumes immediately
        after its last acknowledged event. A brand new consumer starts at the
        beginning of the retained history with a view of the latest committed
        transaction.
        """
        if self._closed:
            raise ValueError("event store is closed")
        existing = self._subscriptions.get(name)
        if existing is not None and not existing.closed:
            return existing

        existing_row = await _first_row(
            self._db,
            "SELECT ack_seq, view_txid FROM stream_consumers WHERE name = ?",
            name,
        )
        if existing_row is not None:
            ack_seq = cast(int, existing_row[0])
            view_txid = cast(int, existing_row[1])
        else:
            ack_seq, view_txid = 0, await self.latest_txid()
            await self._db.execute(
                "INSERT INTO stream_consumers (name, ack_seq, view_txid)"
                " VALUES (?, 0, ?)",
                (name, view_txid),
            )
            await self._db.commit()

        reader = await self._open_reader()
        subscription = Subscription(self, name, reader, ack_seq, view_txid)
        self._subscriptions[name] = subscription
        return subscription

    async def _open_reader(self) -> Connection:
        if not self._db_filename:
            raise ValueError("stream subscriptions require a file-based WAL database")
        location = quote(self._db_filename, safe="/\\:")
        reader = await connect(
            f"file:{location}?mode=ro",
            uri=True,
            isolation_level=None,
            timeout=5.0,
        )
        await reader.execute("PRAGMA query_only = ON")
        return reader

    async def latest_txid(self) -> int:
        return cast(
            int,
            await _scalar(
                self._db, "SELECT COALESCE(MAX(txid), 0) FROM stream_events"
            ),
        )

    async def _wait_for_data(self) -> None:
        self._wakeup.clear()
        try:
            await asyncio.wait_for(self._wakeup.wait(), timeout=self._poll_interval)
        except asyncio.TimeoutError:
            pass

    # ------------------------------------------------------------------
    # Acknowledgement, retention and lifecycle
    # ------------------------------------------------------------------

    async def _acknowledge(self, subscription: "Subscription", seq: int) -> None:
        if seq <= subscription.ack_seq:
            return
        if seq > subscription.sent_high_water:
            raise ValueError(
                f"cannot acknowledge seq {seq}: only events up to "
                f"{subscription.sent_high_water} have been delivered"
            )
        view_txid = subscription.view_txid
        await self._db.execute(
            "UPDATE stream_consumers SET ack_seq = ?, view_txid = ?"
            " WHERE name = ? AND ack_seq < ?",
            (seq, view_txid, subscription.name, seq),
        )
        await self._db.commit()
        subscription._ack_seq = seq

    async def compact(self) -> int:
        """Delete events every active or retained consumer has acknowledged.

        Returns the number of events removed. Consumers that were permanently
        released via :meth:`Subscription.release` no longer retain history.
        """
        cutoff = cast(
            int,
            await _scalar(
                self._db, "SELECT COALESCE(MIN(ack_seq), 0) FROM stream_consumers"
            ),
        )
        if cutoff <= 0:
            return 0
        cursor = await self._db.execute(
            "DELETE FROM stream_events WHERE seq <= ?", (cutoff,)
        )
        removed = cursor.rowcount
        await cursor.close()
        await self._db.commit()
        return max(removed, 0)

    async def checkpoint(self) -> tuple[int, int, int]:
        """Merge WAL frames into the database without blocking on readers.

        Returns SQLite's ``(busy, log_frames, checkpointed_frames)`` result.
        A passive checkpoint never waits on a reader that still pins an old
        view, so this stays fast even while slow consumers are active; call
        :meth:`truncate_wal` after every reader has released its snapshot to
        return the WAL file to zero size.
        """
        row = cast(
            list[tuple[int, int, int]],
            await self._db.execute_fetchall("PRAGMA wal_checkpoint(PASSIVE)"),
        )
        return row[0]

    async def truncate_wal(self) -> tuple[int, int, int]:
        """Checkpoint and truncate the WAL once no reader pins old frames.

        Only safe to call after the relevant subscriptions have been closed
        or have drained their pinned snapshots; otherwise SQLite reports a
        busy result instead of waiting.
        """
        row = cast(
            list[tuple[int, int, int]],
            await self._db.execute_fetchall("PRAGMA wal_checkpoint(TRUNCATE)"),
        )
        return row[0]

    async def _forget_consumer(self, subscription: "Subscription") -> None:
        if self._subscriptions.get(subscription.name) is subscription:
            del self._subscriptions[subscription.name]

    async def close(self) -> None:
        """Close every subscription reader and the backing connection."""
        if self._closed:
            return
        self._closed = True
        for subscription in list(self._subscriptions.values()):
            await subscription.close()
        self._subscriptions.clear()
        self._wakeup.set()
        await self._db.close()


class Subscription:
    """An independent, resumable cursor over the change stream.

    Three positions are tracked separately:

    * ``read_seq``      - events fetched from the database into local memory;
    * ``sent_seq``      - events handed out to the consuming coroutine;
    * ``ack_seq``       - events durably acknowledged by the consumer.

    A crashed export process loses only its in-memory read/sent state; on
    reopen it restarts at ``ack_seq + 1``.
    """

    def __init__(
        self,
        store: EventStore,
        name: str,
        reader: Connection,
        ack_seq: int,
        view_txid: int,
    ) -> None:
        self._store = store
        self._name = name
        self._reader = reader
        self._ack_seq = ack_seq
        self._view_txid = view_txid
        self._read_seq = ack_seq
        self._sent_seq = ack_seq
        self._buffer: Deque[Event] = deque()
        self._snapshot_open = False
        self._closed = False

    def __aiter__(self) -> "Subscription":
        return self

    async def __anext__(self) -> Event:
        event = await self.get()
        if event is None:
            raise StopAsyncIteration
        return event

    async def __aenter__(self) -> "Subscription":
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    @property
    def name(self) -> str:
        return self._name

    @property
    def ack_seq(self) -> int:
        """Highest durably acknowledged sequence number."""
        return self._ack_seq

    @property
    def read_seq(self) -> int:
        """Highest sequence prefetched into local memory."""
        return self._read_seq

    @property
    def sent_seq(self) -> int:
        """Highest sequence handed to the consuming coroutine."""
        return self._sent_seq

    @property
    def sent_high_water(self) -> int:
        return self._sent_seq

    @property
    def view_txid(self) -> int:
        """Transaction identifier of the subscription's current view."""
        return self._view_txid

    @property
    def closed(self) -> bool:
        return self._closed

    def _ensure_open(self) -> None:
        if self._closed:
            raise ValueError(f"subscription {self._name!r} is closed")

    async def _begin_snapshot(self) -> None:
        if not self._snapshot_open:
            await self._reader.execute("BEGIN")
            self._snapshot_open = True
            self._view_txid = cast(
                int,
                await _scalar(
                    self._reader,
                    "SELECT COALESCE(MAX(txid), 0) FROM stream_events",
                ),
            )

    async def _release_snapshot(self) -> None:
        if self._snapshot_open:
            await self._reader.execute("COMMIT")
            self._snapshot_open = False

    async def _fetch_batch(self, limit: int) -> list[Event]:
        self._ensure_open()
        await self._begin_snapshot()
        rows = cast(
            list[tuple[int, int, bytes]],
            await self._reader.execute_fetchall(
                "SELECT seq, txid, CAST(payload AS BLOB) FROM stream_events"
                " WHERE seq > ? ORDER BY seq LIMIT ?",
                (self._read_seq, limit),
            ),
        )
        events = [Event(seq=row[0], txid=row[1], payload=row[2]) for row in rows]
        if events:
            self._read_seq = events[-1].seq
            self._buffer.extend(events)
        else:
            # Everything visible in this snapshot has been drained: release
            # it so the next read observes subsequently committed writes and
            # so the WAL frames backing the old view can be reclaimed.
            await self._release_snapshot()
        return events

    async def get(self, *, prefetch: int = 64) -> Optional[Event]:
        """Return the next event, or ``None`` if no event is currently ready.

        Up to ``prefetch`` events are read ahead into local memory per round
        trip. Reads never block the writer and the pinned snapshot is only
        held while unread events are visible.
        """
        self._ensure_open()
        if not self._buffer:
            await self._fetch_batch(prefetch)
        if not self._buffer:
            return None
        event = self._buffer.popleft()
        self._sent_seq = event.seq
        return event

    async def wait_event(self, *, prefetch: int = 64) -> Event:
        """Wait for and return the next event, polling until one is appended."""
        self._ensure_open()
        while True:
            event = await self.get(prefetch=prefetch)
            if event is not None:
                return event
            await self._store._wait_for_data()
            self._ensure_open()

    async def ack(self, seq: Optional[int] = None) -> int:
        """Durably acknowledge delivery through ``seq`` (defaults to last sent).

        Acknowledgements are monotonic and idempotent. The transaction view at
        acknowledgement is persisted alongside the sequence number so that a
        reopened subscription recovers both its position and its view.
        """
        self._ensure_open()
        if seq is None:
            seq = self._sent_seq
        if seq <= self._ack_seq:
            return self._ack_seq
        await self._store._acknowledge(self, seq)
        return self._ack_seq

    async def release(self) -> None:
        """Close the subscription and remove its retention cursor.

        Its acknowledgement history is deleted, allowing :meth:`EventStore.compact`
        to reclaim every remaining event.
        """
        self._ensure_open()
        await self._release_snapshot()
        await self._store.connection.execute(
            "DELETE FROM stream_consumers WHERE name = ?", (self._name,)
        )
        await self._store.connection.commit()
        await self._store._forget_consumer(self)
        self._closed = True
        await self._reader.close()

    async def close(self) -> None:
        """Close the reader but keep the durable acknowledgement for reopen."""
        if self._closed:
            return
        self._closed = True
        await self._release_snapshot()
        await self._store._forget_consumer(self)
        await self._reader.close()


async def open_store(
    database: PathLike, *, poll_interval: float = 0.05, **kwargs: Any
) -> EventStore:
    """Open and initialize an :class:`EventStore` backed by ``database``."""
    connection = await connect(str(database), **kwargs)
    store = EventStore(connection, poll_interval=poll_interval)
    try:
        await store.initialize()
    except BaseException:
        await connection.close()
        raise
    return store
