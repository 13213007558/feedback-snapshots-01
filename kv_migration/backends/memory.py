"""Deterministic in-memory KV domains.

Each :class:`InMemoryDomain` is an independent JetStream KV domain with its own
monotonic stream sequence. Because sequences are per-domain, two domains
created the same way naturally produce *same revision number, different value*
situations - exactly the hazard the migration client must survive.

It also models the operational failures in the acceptance window:

* :meth:`InMemoryDomain.set_available` flips connectivity (a broken watcher, a
  broker unreachable for reconnect-in-place).
* :meth:`InMemoryDomain.freeze` makes the domain reject writes while still
  serving reads, matching a domain that has entered the cut-over barrier.
* watchers are resumable by stream revision, mirroring an ordered JetStream
  consumer restarted with ``opt_start_seq``.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from kv_migration.backends.base import BackendUnavailable, RawEntry, RevisionConflict

OP_PUT = "put"
OP_DELETE = "delete"


class InMemoryDomain:
    """A single independent KV domain (one broker / one KV bucket)."""

    def __init__(self, epoch: int, *, name: str = "") -> None:
        self.epoch = epoch
        self.name = name or f"domain-{epoch}"
        self._records: list[RawEntry] = []
        # Per-key pointer to its current record; absent keys have no entry.
        self._latest: dict[str, RawEntry] = {}
        self._lock = asyncio.Lock()
        self._wake = asyncio.Condition()
        self._available = True
        self._frozen = False

    @property
    def available(self) -> bool:
        return self._available

    @property
    def frozen(self) -> bool:
        return self._frozen

    def set_available(self, value: bool) -> None:
        """Connect or disconnect the domain; wakes watchers either way."""
        self._available = value
        self._notify()

    def freeze(self) -> None:
        """Enter cut-over barrier: reads allowed, writes rejected."""
        self._frozen = True
        self._notify()

    def _notify(self) -> None:
        # Condition.notify_all must be called from the loop; all callers are
        # async, so scheduling the callback keeps the helper sync-safe.
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        cond = self._wake

        def _poke() -> None:
            async def _drain() -> None:
                async with cond:
                    cond.notify_all()

            loop.create_task(_drain())

        loop.call_soon(_poke)

    async def _require_available(self) -> None:
        if not self._available:
            raise BackendUnavailable(f"{self.name} is unavailable")

    async def get(self, key: str) -> RawEntry | None:
        await self._require_available()
        return self._latest.get(key)

    async def latest_revision(self) -> int:
        await self._require_available()
        return len(self._records)

    def _append(self, key: str, value: bytes, op: str) -> RawEntry:
        revision = len(self._records) + 1
        entry = RawEntry(key=key, value=value, revision=revision, op=op, epoch=self.epoch)
        self._records.append(entry)
        self._latest[key] = entry
        self._notify()
        return entry

    async def put(self, key: str, value: bytes, *, expected_revision: int) -> RawEntry:
        await self._require_available()
        if self._frozen:
            raise BackendUnavailable(f"{self.name} is frozen for cut-over")
        async with self._lock:
            current = self._latest.get(key)
            current_revision = 0 if current is None else current.revision
            if current_revision != expected_revision:
                raise RevisionConflict(key, expected_revision, current_revision)
            return self._append(key, value, OP_PUT)

    async def delete(self, key: str, *, expected_revision: int, tombstone: bytes = b"") -> RawEntry:
        await self._require_available()
        if self._frozen:
            raise BackendUnavailable(f"{self.name} is frozen for cut-over")
        async with self._lock:
            current = self._latest.get(key)
            current_revision = 0 if current is None else current.revision
            if current_revision != expected_revision:
                raise RevisionConflict(key, expected_revision, current_revision)
            # The tombstone is an encoded envelope (carrying the next logical
            # version) so version history stays monotonic through delete.
            return self._append(key, tombstone, OP_DELETE)

    async def watch(self, *, resume_from_revision: int = 0) -> AsyncIterator[RawEntry]:
        index = max(0, resume_from_revision)
        sent: set[int] = set()
        while True:
            if not self._available:
                raise BackendUnavailable(f"{self.name} watcher disconnected")
            if index < len(self._records):
                record = self._records[index]
                index += 1
                if record.revision not in sent:
                    sent.add(record.revision)
                    yield record
                continue
            async with self._wake:
                if not self._available:
                    raise BackendUnavailable(f"{self.name} watcher disconnected")
                if index >= len(self._records):
                    await self._wake.wait()

    async def replay(self, *, after_revision: int) -> AsyncIterator[RawEntry]:
        if not self._available:
            raise BackendUnavailable(f"{self.name} is unavailable")
        # Pin the head at call time so the replay is bounded even if writes
        # continue while we iterate.
        head = len(self._records)
        for record in self._records[after_revision:head]:
            yield record

    def snapshot(self) -> list[RawEntry]:
        """All records in stream order (used by the migration/replay tooling)."""
        return list(self._records)


class InMemoryBackend:
    """Adapter exposing an :class:`InMemoryDomain` through the Backend protocol."""

    def __init__(self, domain: InMemoryDomain) -> None:
        self._domain = domain

    @property
    def epoch(self) -> int:
        return self._domain.epoch

    def bind(self, domain: InMemoryDomain) -> None:
        self._domain = domain

    async def get(self, key: str) -> RawEntry | None:
        return await self._domain.get(key)

    async def put(self, key: str, value: bytes, *, expected_revision: int) -> RawEntry:
        return await self._domain.put(key, value, expected_revision=expected_revision)

    async def delete(self, key: str, *, expected_revision: int, tombstone: bytes = b"") -> RawEntry:
        return await self._domain.delete(key, expected_revision=expected_revision, tombstone=tombstone)

    async def watch(self, *, resume_from_revision: int = 0) -> AsyncIterator[RawEntry]:
        async for item in self._domain.watch(resume_from_revision=resume_from_revision):
            yield item

    async def replay(self, *, after_revision: int) -> AsyncIterator[RawEntry]:
        async for item in self._domain.replay(after_revision=after_revision):
            yield item

    async def latest_revision(self) -> int:
        return await self._domain.latest_revision()
