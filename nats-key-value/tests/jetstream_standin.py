"""Local, in-process JetStream Key-Value stand-in for retention tests.

It reproduces the slice of JetStream KV semantics the versioned cleanup
contract depends on, without needing a ``nats-server`` binary:

* monotonic, stream-wide revisions shared by every key;
* per-key history trimming (``max_msgs_per_subject``);
* PUT / DEL / PURGE markers, with PURGE rolling up prior revisions;
* an inclusive ``seq`` purge bound, matching the JetStream stream purge API;
* a single asyncio lock so the current-revision check and the purge are atomic.

Keys are grouped into partitions by their first path segment, which lets a
test lay tombstones down in two partitions inside one bucket.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from nats.key_value.errors import RetryableCleanupError
from nats.key_value.retention import (
    CleanupBackend,
    CleanupClaim,
    CleanupOutcome,
    CleanupOutcomeKind,
    TombstoneObservation,
)

OP_PUT = "PUT"
OP_DEL = "DEL"
OP_PURGE = "PURGE"
_TOMBSTONES = frozenset({OP_DEL, OP_PURGE})


@dataclass(slots=True)
class StoredMessage:
    """One revision stored by the stand-in, mirroring a JetStream message."""

    sequence: int
    key: str
    value: bytes
    operation: str
    created: datetime

    @property
    def is_tombstone(self) -> bool:
        return self.operation in _TOMBSTONES


class InMemoryJetStreamKV:
    """In-process KV bucket with JetStream-style revisions and history."""

    def __init__(
        self,
        bucket: str,
        *,
        history: int = 10,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if history < 1:
            raise ValueError("history must be at least 1")
        self.bucket = bucket
        self.history = history
        self.subject_prefix = f"$KV.{bucket}."
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._messages: list[StoredMessage] = []
        self._next_sequence = 1
        self._lock = asyncio.Lock()

    def now(self) -> datetime:
        return self._clock()

    def partition_of(self, key: str) -> str:
        return key.split(".", 1)[0]

    def partitions(self) -> set[str]:
        return {self.partition_of(message.key) for message in self._messages}

    async def put(self, key: str, value: bytes) -> int:
        return await self._append(key, value, OP_PUT, rollup=False)

    async def delete(self, key: str) -> int:
        return await self._append(key, b"", OP_DEL, rollup=False)

    async def purge(self, key: str) -> int:
        return await self._append(key, b"", OP_PURGE, rollup=True)

    async def _append(self, key: str, value: bytes, operation: str, *, rollup: bool) -> int:
        async with self._lock:
            if rollup:
                self._messages = [message for message in self._messages if message.key != key]
            sequence = self._next_sequence
            self._next_sequence += 1
            message = StoredMessage(sequence, key, value, operation, self.now())
            self._messages.append(message)
            self._trim_history(key)
            return sequence

    def _trim_history(self, key: str) -> None:
        key_messages = [message for message in self._messages if message.key == key]
        if len(key_messages) <= self.history:
            return
        overflow = len(key_messages) - self.history
        stale_sequences = {message.sequence for message in key_messages[:overflow]}
        self._messages = [message for message in self._messages if message.sequence not in stale_sequences]

    async def get(self, key: str) -> StoredMessage:
        for message in reversed(self._messages):
            if message.key == key:
                if message.is_tombstone:
                    raise KeyError(key)
                return message
        raise KeyError(key)

    async def last_message(self, key: str) -> StoredMessage:
        """Return the leading message for a key, including tombstones."""
        for message in reversed(self._messages):
            if message.key == key:
                return message
        raise LookupError(key)

    async def history_of(self, key: str) -> list[StoredMessage]:
        return [message for message in self._messages if message.key == key]

    async def all_messages(self) -> list[StoredMessage]:
        return list(self._messages)

    @property
    def last_sequence(self) -> int:
        """Highest sequence ever allocated, mirroring the stream high-water mark."""
        return self._next_sequence - 1

    async def jetstream_purge(self, key: str, *, sequence: int) -> None:
        """Emulate the JetStream purge API: remove subject messages up to ``seq``.

        Like the server, ``sequence`` is an inclusive upper bound. Messages
        above it survive even when they share the subject.
        """
        async with self._lock:
            self._purge_up_to(key, sequence)

    def _purge_up_to(self, key: str, sequence: int) -> None:
        """Internal, lock-free purge primitive; callers must hold ``_lock``."""
        self._messages = [
            message
            for message in self._messages
            if not (message.key == key and message.sequence <= sequence)
        ]


class StandInCleanupBackend(CleanupBackend):
    """Cleanup backend driven by :class:`InMemoryJetStreamKV`."""

    def __init__(self, kv: InMemoryJetStreamKV) -> None:
        self._kv = kv
        self.subject_prefix = kv.subject_prefix

    async def list_tombstones(self, *, older_than: timedelta) -> AsyncIterator[TombstoneObservation]:
        filter_age = older_than.total_seconds() > 0
        now = self._kv.now()
        seen: set[str] = set()
        for message in reversed(await self._kv.all_messages()):
            if message.key in seen or not message.is_tombstone:
                continue
            seen.add(message.key)
            if filter_age and now - message.created < older_than:
                continue
            yield TombstoneObservation(
                key=message.key,
                tombstone_revision=message.sequence,
                operation=message.operation,
                observed_at=now,
                created=message.created,
            )

    async def purge_if_current(self, claim: CleanupClaim) -> CleanupOutcome:
        async with self._kv._lock:
            current: StoredMessage | None = None
            for message in reversed(self._kv._messages):
                if message.key == claim.key:
                    current = message
                    break
            if current is None:
                return CleanupOutcome(
                    key=claim.key,
                    kind=CleanupOutcomeKind.ALREADY_CLEANED,
                    observed_tombstone_revision=claim.tombstone_revision,
                    current_revision=None,
                    attempts=claim.attempts,
                )

            if current.sequence != claim.tombstone_revision:
                return CleanupOutcome(
                    key=claim.key,
                    kind=CleanupOutcomeKind.SUPERSEDED,
                    observed_tombstone_revision=claim.tombstone_revision,
                    current_revision=current.sequence,
                    superseding_revision=current.sequence,
                    attempts=claim.attempts,
                )

            self._kv._purge_up_to(claim.key, claim.tombstone_revision)
            return CleanupOutcome(
                key=claim.key,
                kind=CleanupOutcomeKind.PURGED,
                observed_tombstone_revision=claim.tombstone_revision,
                purged_revision=claim.tombstone_revision,
                current_revision=claim.tombstone_revision,
                attempts=claim.attempts,
            )


class FailingCleanupBackend:
    """Wraps a backend and fails chosen keys with a retryable error.

    The first ``fail_times[key]`` attempts raise; afterwards the wrapped
    backend is called normally, modelling a transient outage that recovers.
    """

    def __init__(self, backend: CleanupBackend, *, fail_times: dict[str, int]) -> None:
        self._backend = backend
        self._fail_times = dict(fail_times)
        self._failures_seen: dict[str, int] = {}
        self.subject_prefix = backend.subject_prefix

    @property
    def failures_seen(self) -> dict[str, int]:
        return dict(self._failures_seen)

    async def list_tombstones(self, *, older_than: timedelta) -> AsyncIterator[TombstoneObservation]:
        async for observation in self._backend.list_tombstones(older_than=older_than):
            yield observation

    async def purge_if_current(self, claim: CleanupClaim) -> CleanupOutcome:
        seen = self._failures_seen.get(claim.key, 0)
        if seen < self._fail_times.get(claim.key, 0):
            self._failures_seen[claim.key] = seen + 1
            raise RetryableCleanupError(f"simulated transient purge failure for {claim.key!r}")
        return await self._backend.purge_if_current(claim)
