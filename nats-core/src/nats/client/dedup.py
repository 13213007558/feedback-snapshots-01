"""Exactly-once guarding for queue-group consumers across failover.

Two independent NATS servers do not share delivery state. During a cutover an
event that was already handled can be routed again — either by the new endpoint
or by a late delivery still arriving from the old one. NATS queue groups only
load-balance within one server; they cannot deduplicate across them.

These helpers give a consumer an in-process record of the event identifiers it
has already applied. The record is keyed per group, so an event acknowledged by
the manifest group and by the monitoring group is tracked independently while a
bypass (non-queue) subscription still observes every message.

The engine is synchronous and uses only :class:`collections.OrderedDict`, so it
has no background tasks, takes no locks under a single event loop, and runs in
constant amortized time — cheap enough to sit on the hot path of a health
monitoring update.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Awaitable, Callable, Hashable, Iterable, Mapping
from time import monotonic
from types import MappingProxyType
from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
    from nats.client.message import Message

__all__ = ["DuplicateGuard", "GroupDeduplicator", "dedup", "once"]

_K = TypeVar("_K", bound=Hashable)


class DuplicateGuard:
    """Track seen identifiers with TTL expiry and bounded memory.

    Each identifier is stored once with the time it was first observed. A
    repeated identifier within its time-to-live is reported as a duplicate and
    leaves the record untouched, so a late redelivery never refreshes the window
    or produces a new effect. Expired identifiers are dropped lazily, and once
    the store exceeds ``capacity`` the oldest entries are evicted.

    All operations are O(1) amortized. The guard is intended for use from a
    single event loop and is not thread-safe.
    """

    __slots__ = ("_ttl", "_capacity", "_seen")

    def __init__(self, *, ttl: float, capacity: int = 65536) -> None:
        if ttl <= 0:
            msg = "ttl must be greater than zero"
            raise ValueError(msg)
        if capacity <= 0:
            msg = "capacity must be greater than zero"
            raise ValueError(msg)
        self._ttl: float = float(ttl)
        self._capacity: int = int(capacity)
        self._seen: OrderedDict[Hashable, float] = OrderedDict()

    @property
    def ttl(self) -> float:
        """Time-to-live applied to each recorded identifier."""
        return self._ttl

    @property
    def capacity(self) -> int:
        """Maximum number of identifiers retained before oldest are evicted."""
        return self._capacity

    def __len__(self) -> int:
        return len(self._seen)

    def is_duplicate(self, key: Hashable, now: float) -> bool:
        """Return ``True`` if ``key`` was already seen and is still live.

        A first sighting records ``key`` at ``now`` and returns ``False``. A
        repeat within the TTL returns ``True``. An identifier whose prior entry
        has expired is treated as new again.

        Args:
            key: Stable event identifier, e.g. an acceptance number.
            now: Monotonic timestamp from :func:`time.monotonic` or any clock
                whose units match ``ttl``.
        """
        seen_at = self._seen.get(key)
        if seen_at is not None:
            if now - seen_at < self._ttl:
                return True
            # Expired: drop the stale entry and re-record with the current time.
            del self._seen[key]

        self._seen[key] = now
        self._maintain(now)
        return False

    def filter_new(self, keys: Iterable[_K], now: float) -> list[_K]:
        """Return the members of ``keys`` not already recorded, recording them.

        Order is preserved. Duplicates both within ``keys`` and against the
        existing record are removed. Useful when reconciling a batch fetched
        after a reconnect.
        """
        return [key for key in keys if not self.is_duplicate(key, now)]

    def discard(self, key: Hashable) -> None:
        """Forget ``key`` if present, allowing it to be processed again."""
        self._seen.pop(key, None)

    def clear(self) -> None:
        """Drop every recorded identifier."""
        self._seen.clear()

    def _maintain(self, now: float) -> None:
        # Reclaim expired entries once the store fills to capacity. Sweeping in
        # bulk on this boundary keeps the common insert path allocation-free
        # while ensuring expired identifiers cannot crowd out live ones.
        if len(self._seen) >= self._capacity:
            for key in tuple(self._seen):
                if now - self._seen[key] >= self._ttl:
                    del self._seen[key]

        # Hard bound: with only live entries left, evict the oldest so the most
        # recently seen identifiers are retained and the store never exceeds
        # capacity.
        overflow = len(self._seen) - self._capacity
        for _ in range(max(0, overflow)):
            self._seen.popitem(last=False)


class GroupDeduplicator:
    """Clock-aware, per-group facade over :class:`DuplicateGuard`.

    Holds one guard per queue group so each group suppresses its own
    redeliveries independently. A bypass subscription that is not part of a
    queue group is never registered here and keeps receiving every message.
    """

    __slots__ = ("_guards", "_time_func")

    def __init__(
        self,
        guards: Mapping[str, DuplicateGuard],
        *,
        time_func: Callable[[], float] = monotonic,
    ) -> None:
        self._guards: dict[str, DuplicateGuard] = dict(guards)
        self._time_func = time_func

    @property
    def groups(self) -> tuple[str, ...]:
        """Names of the groups currently guarded."""
        return tuple(self._guards)

    def is_duplicate(self, group: str, key: Hashable) -> bool:
        """Whether ``key`` was already applied within ``group``'s window."""
        guard = self._guards[group]
        return guard.is_duplicate(key, self._time_func())

    def should_process(self, group: str, key: Hashable) -> bool:
        """Inverse of :meth:`is_duplicate`, reading naturally in a handler."""
        return not self.is_duplicate(group, key)

    def discard(self, group: str, key: Hashable) -> None:
        """Forget ``key`` in ``group`` so it can be processed again."""
        self._guards[group].discard(key)

    def clear(self, group: str | None = None) -> None:
        """Clear one group, or every group when ``group`` is ``None``."""
        if group is None:
            for guard in self._guards.values():
                guard.clear()
        else:
            self._guards[group].clear()


def dedup(
    groups: Iterable[str],
    *,
    ttl: float,
    capacity: int = 65536,
    time_func: Callable[[], float] = monotonic,
) -> GroupDeduplicator:
    """Build one independent :class:`DuplicateGuard` per receiving group.

    Each queue group gets its own guard, matching the NATS guarantee that an
    event is delivered once to every group that should receive it. A bypass
    subscription that is not part of a queue group simply does not consult the
    returned deduplicator and continues to receive every message.

    Args:
        groups: Names of the queue groups that require exactly-once handling.
        ttl: How long an identifier stays suppressed after its first
            processing. Choose a window comfortably longer than the worst-case
            cutover and redelivery delay.
        capacity: Per-group bound on retained identifiers.
        time_func: Injectable monotonic clock, mainly for tests.

    Returns:
        A :class:`GroupDeduplicator` keyed by group name.
    """
    guards: dict[str, DuplicateGuard] = {}
    for group in groups:
        if not group:
            msg = "group names must be non-empty; bypass subscriptions need no guard"
            raise ValueError(msg)
        if group not in guards:
            guards[group] = DuplicateGuard(ttl=ttl, capacity=capacity)
    return GroupDeduplicator(MappingProxyType(guards), time_func=time_func)


def once(
    deduplicator: GroupDeduplicator,
    group: str,
    key_of: Callable[[Message], Hashable],
    handler: Callable[[Message], Awaitable[object]],
) -> Callable[[Message], Awaitable[None]]:
    """Wrap a queue-group handler so each event identifier runs once.

    The returned coroutine extracts the event identifier with ``key_of``, asks
    the group's guard whether it is new, and awaits ``handler`` only on the
    first sighting. A late redelivery from the old endpoint — or a second
    routing by the new one — resolves immediately without invoking ``handler``,
    so it never creates a duplicate file-list entry or a repeated side effect.

    Bypass subscriptions keep using their own plain callback and are not passed
    through this wrapper, so they continue to observe every message.

    Args:
        deduplicator: The per-group deduplicator returned by :func:`dedup`.
        group: Queue group this handler belongs to.
        key_of: Returns the stable event identifier (e.g. an acceptance number)
            for a message.
        handler: The actual processing coroutine, run only for new identifiers.

    Returns:
        A coroutine suitable for a subscription's message callback.
    """

    async def guarded(message: Message) -> None:
        if deduplicator.should_process(group, key_of(message)):
            await handler(message)

    return guarded
