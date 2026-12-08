"""Cross-domain mirroring watcher with exactly-once, ordered delivery.

A naive watcher bound to one bucket breaks across a cut-over: the new domain
restarts its stream sequence, so an entry can repeat a revision number the
watcher already saw from the old domain (same number, different value), and a
watcher that disconnects mid-switch must replay without re-delivering.

``MirrorWatcher`` consumes both backends and projects them onto the logical
version space inside each envelope:

* **de-duplication** - a record whose ``(key, version)`` was already delivered
  is dropped, regardless of its native revision or epoch. This makes replay and
  cross-boundary overlap exactly-once at the logical level.
* **ordering** - per key, versions are delivered strictly ascending; a lower
  version arriving late (replay from the new domain) is ignored. Across keys
  delivery follows each backend's stream order, while the per-key invariant
  guarantees a self-consistent local mirror.
* **resilience** - a broken backend stream is restarted from its last seen
  native revision (reconnect in place). Cut-over simply adds the new domain's
  stream; the version fence absorbs the overlap.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from kv_migration.backends.base import Backend, BackendUnavailable, RawEntry, open_watch
from kv_migration.envelope import Envelope, decode_envelope
from kv_migration.errors import WatcherClosedError


@dataclass(frozen=True, slots=True)
class WatchEvent:
    """One de-duplicated, order-checked logical change."""

    key: str
    envelope: Envelope
    epoch: int
    native_revision: int

    @property
    def version(self) -> int:
        return self.envelope.version

    @property
    def is_tombstone(self) -> bool:
        return self.envelope.is_tombstone


@dataclass(slots=True)
class _Cursor:
    backend: Backend
    last_revision: int = 0
    task: asyncio.Task | None = None
    # When set, this watcher's stream is forced to fail once (a broken client
    # connection) while the underlying domain stays healthy for everyone else.
    break_once: bool = False


class MirrorWatcher:
    """Fan-in watcher over old and new domains with logical exactly-once."""

    def __init__(
        self,
        backends: list[Backend],
        *,
        reconnect_delay: float = 0.01,
        max_reconnect_attempts: int = 50,
    ) -> None:
        if not backends:
            raise ValueError("MirrorWatcher needs at least one backend")
        self._cursors = [_Cursor(backend=b) for b in backends]
        self._reconnect_delay = reconnect_delay
        self._max_reconnect_attempts = max_reconnect_attempts
        self._queue: asyncio.Queue[WatchEvent | object] = asyncio.Queue()
        self._sentinel = object()
        # Highest delivered logical version per key.
        self._delivered_version: dict[str, int] = {}
        # Set of (key, version) ever delivered, for exact-once under overlap.
        self._delivered_pairs: set[tuple[str, int]] = set()
        self._stopped = False
        self._tasks: list[asyncio.Task] = []
        # Tracks which epoch contributed the current head per key for tests.
        self.delivered_events: list[WatchEvent] = []

    # --- lifecycle --------------------------------------------------------

    async def start(self) -> None:
        self._tasks = [asyncio.create_task(self._pump(cursor)) for cursor in self._cursors]

    def break_connection(self, epoch: int) -> None:
        """Break this watcher's stream for one epoch, without touching the domain.

        Models a single client losing its watcher connection during cut-over
        while the broker and every other watcher keep running. The pump treats
        it like any transport drop and reconnects in place from its resume token.
        """
        for cursor in self._cursors:
            if cursor.backend.epoch == epoch:
                cursor.break_once = True
                if cursor.task is not None:
                    cursor.task.cancel()
                return
        raise KeyError(f"no cursor for epoch {epoch}")

    async def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

    async def __aenter__(self) -> MirrorWatcher:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    # --- delivery ---------------------------------------------------------

    async def _pump(self, cursor: _Cursor) -> None:
        attempts = 0
        while not self._stopped:
            cursor.task = asyncio.current_task()
            try:
                if cursor.break_once:
                    cursor.break_once = False
                    raise BackendUnavailable("injected watcher connection break")
                stream = await open_watch(cursor.backend, resume_from_revision=cursor.last_revision)
                attempts = 0
                async for raw in stream:
                    if self._stopped:
                        return
                    cursor.last_revision = max(cursor.last_revision, raw.revision)
                    await self._ingest(raw)
            except BackendUnavailable:
                # Watcher broke (the acceptance test kills one during cut-over).
                attempts += 1
                if attempts > self._max_reconnect_attempts:
                    await self._queue.put(self._sentinel)
                    return
                if self._stopped:
                    return
                await asyncio.sleep(self._reconnect_delay)
            except asyncio.CancelledError:
                # A break_connection() cancels the running pump on purpose;
                # loop and reconnect rather than terminating the watcher.
                if self._stopped or not cursor.break_once:
                    raise
                cursor.break_once = False
                await asyncio.sleep(self._reconnect_delay)

    async def _ingest(self, raw: RawEntry) -> None:
        envelope = decode_envelope(raw.value)
        pair = (raw.key, envelope.version)
        if pair in self._delivered_pairs:
            return  # exact-once: replayed/overlapping record
        last = self._delivered_version.get(raw.key)
        if last is not None and envelope.version <= last:
            return  # late/older record after a newer one: keep order consistent
        event = WatchEvent(
            key=raw.key,
            envelope=envelope,
            epoch=raw.epoch,
            native_revision=raw.revision,
        )
        self._delivered_pairs.add(pair)
        self._delivered_version[raw.key] = envelope.version
        self.delivered_events.append(event)
        await self._queue.put(event)

    async def next_event(self, timeout: float | None = None) -> WatchEvent:
        if self._stopped and self._queue.empty():
            raise WatcherClosedError("watcher stopped")
        item = await asyncio.wait_for(self._queue.get(), timeout=timeout)
        if item is self._sentinel:
            raise WatcherClosedError("backend exceeded reconnect attempts")
        return item  # type: ignore[return-value]

    def latest_versions(self) -> dict[str, int]:
        """Snapshot of the highest delivered logical version per key."""
        return dict(self._delivered_version)
