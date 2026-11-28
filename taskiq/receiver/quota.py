from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from taskiq.abc.broker import AsyncBroker


@dataclass(frozen=True, slots=True)
class SourceQuota:
    """Per-source admission limits.

    Each source keeps its own delivery (prefetch) and execution
    (concurrent callbacks) limits. The limits are always bounded by
    the Receiver-wide shared capacity, so a single source can never
    reserve more than the worker physically runs.
    """

    source: "AsyncBroker"
    name: str
    delivery_limit: int
    execution_limit: int


class _QuotaLimiter:
    """One shared global semaphore plus a per-source local semaphore.

    A slot is granted only when both the global and the source-local
    semaphore are available. The global semaphore is acquired first,
    then the local one. This ordering keeps every grant bounded by the
    shared capacity, while the local semaphore prevents one source from
    holding more than its own limit. When other sources are idle their
    share of the global capacity stays free, so a busy source may borrow
    it up to its own local limit and the global ceiling.
    """

    def __init__(self, global_limit: int, sources: list[SourceQuota]) -> None:
        self.global_semaphore = asyncio.Semaphore(global_limit)
        self.local_semaphores: dict[AsyncBroker, asyncio.Semaphore] = {
            quota.source: asyncio.Semaphore(self.local_limit(quota))
            for quota in sources
        }

    @staticmethod
    def local_limit(quota: SourceQuota) -> int:
        """Return the per-source limit guarded by this limiter kind."""
        raise NotImplementedError

    async def acquire(self, quota: SourceQuota) -> None:
        """Acquire one slot for the source, respecting both limits."""
        local = self.local_semaphores[quota.source]
        await self.global_semaphore.acquire()
        try:
            await local.acquire()
        except BaseException:
            self.global_semaphore.release()
            raise

    def release(self, quota: SourceQuota) -> None:
        """Return one local and one global slot to the source."""
        self.local_semaphores[quota.source].release()
        self.global_semaphore.release()


class _DeliveryLimiter(_QuotaLimiter):
    """Limits prefetched (in-flight, not yet handed off) deliveries."""

    @staticmethod
    def local_limit(quota: SourceQuota) -> int:
        return quota.delivery_limit


class _ExecutionLimiter(_QuotaLimiter):
    """Limits concurrently running callbacks."""

    @staticmethod
    def local_limit(quota: SourceQuota) -> int:
        return quota.execution_limit


class SourceQuotaGroup:
    """Shared admission control for every listened source.

    The group owns two layers of capacity:

    * delivery capacity bounds prefetched messages waiting to run;
    * execution capacity bounds callbacks running at the same time.

    Each layer combines a global semaphore (the total worker capacity)
    with one local semaphore per source (the source's own share). A
    source therefore always keeps its guaranteed share available, but
    may borrow idle capacity from other sources without ever exceeding
    either its own limit or the global ceiling.
    """

    def __init__(
        self,
        sources: list[SourceQuota],
        global_delivery: int,
        global_execution: int,
    ) -> None:
        if not sources:
            raise ValueError("SourceQuotaGroup requires at least one source.")
        self.sources = sources
        self._by_broker = {quota.source: quota for quota in sources}
        self.delivery = _DeliveryLimiter(global_delivery, sources)
        self.execution = _ExecutionLimiter(global_execution, sources)

    def quota_for(self, source: AsyncBroker) -> SourceQuota:
        """Resolve the quota registered for a broker source."""
        return self._by_broker[source]

    def release_delivery(self, quota: SourceQuota) -> None:
        """Return a delivery slot owned by the source."""
        self.delivery.release(quota)

    async def acquire_execution(self, quota: SourceQuota) -> None:
        """Reserve one execution slot for the source."""
        await self.execution.acquire(quota)

    def release_execution(self, quota: SourceQuota) -> None:
        """Return an execution slot owned by the source."""
        self.execution.release(quota)
