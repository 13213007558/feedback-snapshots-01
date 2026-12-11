"""Application-grouped resource batches with configuration generations.

A service that mounts several sub-applications often lets them share outbound
clients, pools or other finite resources.  Replacing the configuration of one
sub-application (for example withdrawing a report backend and restoring a new
one) must not tear down a resource that a request has already borrowed: the
borrowed generation stays usable until its own response finishes, and the lease
is returned exactly once whether the request completes normally or is
cancelled.

``ResourceRegistry`` owns named :class:`ResourceGroup` batches (one per
sub-application or shared intentionally).  Every ``configure()`` call installs a
new :class:`ResourceGeneration`; the previous generation becomes *draining*: new
borrows no longer reach it, while its outstanding leases keep its resource alive.
The generation's resource is disposed only after the last lease is returned.

The registry can be driven directly or attached to an
:class:`~aiohttp.web.Application` through
:meth:`ResourceRegistry.cleanup_context`, which plugs into the application's
``cleanup_ctx`` and therefore runs with the AppRunner service lifecycle.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import itertools
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from .log import web_logger

__all__ = (
    "GenerationSnapshot",
    "GroupSnapshot",
    "ResourceGroup",
    "ResourceGroupClosed",
    "ResourceGroupUnavailable",
    "ResourceLease",
    "ResourceRegistry",
)

T = TypeVar("T")

ResourceFactory = Callable[[], Awaitable[T] | T]
ResourceCloser = Callable[[T], Awaitable[None] | None]


class ResourceGroupError(RuntimeError):
    """Base class for resource group failures."""


class ResourceGroupUnavailable(ResourceGroupError):
    """The group has no active configuration generation (for example withdrawn)."""


class ResourceGroupClosed(ResourceGroupError):
    """The resource group has been closed and can no longer lend leases."""


@dataclass(frozen=True)
class GenerationSnapshot:
    """Immutable view of one configuration generation."""

    id: int
    state: str
    config: Any
    outstanding: int


@dataclass(frozen=True)
class GroupSnapshot:
    """Immutable observability view of a :class:`ResourceGroup`."""

    name: str
    limit: int
    borrowed: int
    waiting: int
    acquired_total: int
    returned_completed: int
    returned_cancelled: int
    duplicate_release_calls: int
    current_generation: int | None
    generations: tuple[GenerationSnapshot, ...]
    waiters: tuple[str | None, ...]


class ResourceLease(Generic[T]):
    """A single borrowed resource handle.

    ``release()`` is idempotent: the first call returns the lease to its group
    and every later call is counted as a duplicate release but has no effect on
    the accounting.  The handle is also an async context manager so request
    handlers can use ``async with group.borrow(...) as resource:`` and get
    exactly-once return on both normal exit and cancellation.
    """

    __slots__ = (
        "_generation",
        "_group",
        "_id",
        "_owner",
        "_released",
        "_release_calls",
        "_resource",
    )

    def __init__(
        self,
        group: ResourceGroup[T],
        generation: _ResourceGeneration[T],
        resource: T,
        lease_id: int,
        owner: str | None,
    ) -> None:
        self._group = group
        self._generation = generation
        self._resource = resource
        self._id = lease_id
        self._owner = owner
        self._released = False
        self._release_calls = 0

    @property
    def resource(self) -> T:
        """The borrowed resource instance (valid until the lease is released)."""
        return self._resource

    @property
    def lease_id(self) -> int:
        return self._id

    @property
    def generation_id(self) -> int:
        return self._generation.id

    @property
    def config(self) -> Any:
        """Configuration payload of the generation this lease was borrowed from."""
        return self._generation.config

    @property
    def owner(self) -> str | None:
        """Optional label of the borrower, used by status pages and traces."""
        return self._owner

    @property
    def released(self) -> bool:
        return self._released

    @property
    def release_calls(self) -> int:
        """How many times ``release()`` was invoked (including duplicates)."""
        return self._release_calls

    def release(self, *, cancelled: bool = False) -> bool:
        """Return the lease.

        Returns ``True`` for the effective return and ``False`` when the lease
        was already released.  ``cancelled`` records the terminal reason for
        the exactly-once return accounting.
        """
        self._release_calls += 1
        if self._released:
            self._group._account_duplicate_release()
            return False
        self._released = True
        self._group._return_lease(self, cancelled=cancelled)
        return True

    async def __aenter__(self) -> ResourceLease[T]:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        cancelled = exc_type is not None and issubclass(
            exc_type, asyncio.CancelledError
        )
        self.release(cancelled=cancelled)

    def __repr__(self) -> str:
        state = "released" if self._released else "held"
        return (
            f"<ResourceLease id={self._id} group={self._group.name!r} "
            f"generation={self._generation.id} owner={self._owner!r} {state}>"
        )


class _ResourceGeneration(Generic[T]):
    """One configuration version of a group's resource batch."""

    __slots__ = (
        "closer",
        "config",
        "factory",
        "group",
        "id",
        "leases",
        "outstanding",
        "resource",
        "state",
        "dispose_task",
    )

    def __init__(
        self,
        group: ResourceGroup[T],
        generation_id: int,
        config: Any,
        factory: ResourceFactory[T],
        closer: ResourceCloser[T] | None,
    ) -> None:
        self.group = group
        self.id = generation_id
        self.config = config
        self.factory = factory
        self.closer = closer
        self.state = "active"  # active -> draining -> closed
        self.resource: T | None = None
        self.outstanding = 0
        self.leases: set[ResourceLease[T]] = set()
        self.dispose_task: asyncio.Task[None] | None = None

    async def ensure_resource(self) -> T:
        resource = self.resource
        if resource is None:
            made = self.factory()
            if inspect.isawaitable(made):
                made = await made
            self.resource = made
            resource = made
        return resource

    def reserve(self) -> None:
        """Hold one slot for a lease whose resource is being created."""
        self.outstanding += 1

    def attach(self, lease: ResourceLease[T]) -> None:
        self.leases.add(lease)

    def cancel_reservation(self) -> None:
        if self.outstanding > 0:
            self.outstanding -= 1
        if self.state == "draining" and self.outstanding == 0:
            self._schedule_dispose()

    def note_return(self, lease: ResourceLease[T]) -> None:
        self.leases.discard(lease)
        if self.outstanding > 0:
            self.outstanding -= 1
        if self.state == "draining" and self.outstanding == 0:
            self._schedule_dispose()

    def schedule_dispose(self) -> None:
        if self.dispose_task is None and self.state != "closed":
            self._schedule_dispose()

    def _schedule_dispose(self) -> None:
        if self.dispose_task is not None or self.state == "closed":
            return
        loop = asyncio.get_running_loop()
        self.dispose_task = loop.create_task(self._dispose())

    async def wait_closed(self, timeout: float | None = None) -> None:
        task = self.dispose_task
        if task is None:
            return
        await asyncio.wait_for(asyncio.shield(task), timeout=timeout)

    async def _dispose(self) -> None:
        if self.state == "closed":
            return
        self.state = "closed"
        resource = self.resource
        try:
            if resource is not None:
                closer = self.closer
                if closer is not None:
                    result = closer(resource)
                    if inspect.isawaitable(result):
                        await result
                elif hasattr(resource, "aclose"):
                    result = resource.aclose()
                    if inspect.isawaitable(result):
                        await result
                elif hasattr(resource, "close"):
                    result = resource.close()
                    if inspect.isawaitable(result):
                        await result
        except (Exception, asyncio.CancelledError):
            web_logger.exception(
                "Error while disposing resource generation %s#%s",
                self.group.name,
                self.id,
            )
        finally:
            self.resource = None
            self.group._generation_disposed(self)


class ResourceGroup(Generic[T]):
    """A named batch of leases over configuration generations.

    Each active generation owns exactly one resource bundle created by the
    configured factory (typically a ``ClientSession``, connector or pool);
    every lease of that generation shares the bundle.  ``limit`` bounds the
    number of concurrently held leases; borrowers beyond it queue FIFO and are
    woken as leases are returned.  Replacing the configuration retires the
    current generation to draining without invalidating its outstanding leases.

    Args:
        name: Stable group identity, shown on status pages and in logs.
        limit: Maximum number of concurrently held leases. ``0`` means no
            limit; borrowers beyond the limit queue FIFO and are woken as
            leases are returned.
    """

    def __init__(self, name: str, *, limit: int = 0) -> None:
        self.name = name
        self._limit = limit
        self._waiters: OrderedDict[asyncio.Future[None], str | None] = OrderedDict()
        self._current: _ResourceGeneration[T] | None = None
        self._generations: list[_ResourceGeneration[T]] = []
        self._ids = itertools.count(1)
        self._lease_ids = itertools.count(1)
        self._closed = False
        self._acquired_total = 0
        self._returned_completed = 0
        self._returned_cancelled = 0
        self._duplicate_release_calls = 0

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def current_generation(self) -> int | None:
        return self._current.id if self._current is not None else None

    def configure(
        self,
        factory: ResourceFactory[T],
        *,
        config: Any = None,
        closer: ResourceCloser[T] | None = None,
    ) -> int:
        """Install a new active configuration generation.

        The previous generation is withdrawn (draining).  It keeps serving
        the leases already borrowed from it and is disposed once they all
        return.  Returns the new generation id.
        """
        if self._closed:
            raise ResourceGroupClosed(f"Resource group {self.name!r} is closed")
        previous = self._current
        generation = _ResourceGeneration(
            self,
            next(self._ids),
            config,
            factory,
            closer,
        )
        self._generations.append(generation)
        self._current = generation
        if previous is not None:
            previous.state = "draining"
            if previous.outstanding == 0:
                previous.schedule_dispose()
        return generation.id

    def withdraw(self) -> int | None:
        """Withdraw the active configuration without installing a replacement.

        New borrows raise :class:`ResourceGroupUnavailable` until
        :meth:`configure` restores a configuration.  The withdrawn
        generation's outstanding leases remain valid until returned.
        Returns the withdrawn generation id, or ``None`` if none was active.
        """
        if self._closed:
            raise ResourceGroupClosed(f"Resource group {self.name!r} is closed")
        previous = self._current
        self._current = None
        if previous is not None:
            previous.state = "draining"
            if previous.outstanding == 0:
                previous.schedule_dispose()
            return previous.id
        return None

    @contextlib.asynccontextmanager
    async def borrow(
        self,
        *,
        owner: str | None = None,
        timeout: float | None = None,
    ) -> AsyncIterator[T]:
        """Borrow the active generation's resource as an async context manager.

        The lease is released exactly once on normal exit, on an exception and
        on cancellation, with the terminal reason recorded for accounting.
        """
        lease = await self.acquire(owner=owner, timeout=timeout)
        cancelled = False
        try:
            yield lease.resource
        except asyncio.CancelledError:
            cancelled = True
            raise
        finally:
            lease.release(cancelled=cancelled)

    async def acquire(
        self,
        *,
        owner: str | None = None,
        timeout: float | None = None,
    ) -> ResourceLease[T]:
        """Acquire a :class:`ResourceLease`, queueing when the limit is reached."""
        if self._closed:
            raise ResourceGroupClosed(f"Resource group {self.name!r} is closed")

        generation = self._current
        if generation is None:
            raise ResourceGroupUnavailable(
                f"Resource group {self.name!r} has no active configuration"
            )

        if self._limit and self._outstanding() >= self._limit:
            await self._wait_for_slot(owner, timeout)
            generation = self._current
            if generation is None:
                raise ResourceGroupUnavailable(
                    f"Resource group {self.name!r} was withdrawn while waiting"
                )
            if self._closed:
                raise ResourceGroupClosed(f"Resource group {self.name!r} is closed")

        # Reserve the slot before awaiting resource creation so an async
        # factory cannot let the group over-admit beyond its limit.
        generation.reserve()
        try:
            resource = await generation.ensure_resource()
        except BaseException:
            generation.cancel_reservation()
            self._release_waiter()
            raise
        lease = ResourceLease(
            self,
            generation,
            resource,
            next(self._lease_ids),
            owner,
        )
        generation.attach(lease)
        self._acquired_total += 1
        return lease

    async def _wait_for_slot(
        self, owner: str | None, timeout: float | None
    ) -> None:
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + timeout
        while True:
            future: asyncio.Future[None] = loop.create_future()
            self._waiters[future] = owner
            try:
                if deadline is None:
                    await future
                else:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise asyncio.TimeoutError
                    await asyncio.wait_for(future, timeout=remaining)
            except BaseException:
                self._waiters.pop(future, None)
                # A cancelled/timed-out waiter may have been woken for a slot
                # it never consumed; pass that slot to the next waiter.
                self._release_waiter()
                raise
            finally:
                self._waiters.pop(future, None)

            if self._closed:
                raise ResourceGroupClosed(f"Resource group {self.name!r} is closed")
            if self._current is None:
                raise ResourceGroupUnavailable(
                    f"Resource group {self.name!r} was withdrawn while waiting"
                )
            if not self._limit or self._outstanding() < self._limit:
                return

    def _outstanding(self) -> int:
        return sum(gen.outstanding for gen in self._generations)

    def _release_waiter(self) -> None:
        while self._waiters:
            if self._limit and self._outstanding() >= self._limit:
                return
            future, _owner = next(iter(self._waiters.items()))
            self._waiters.pop(future, None)
            if not future.done():
                future.set_result(None)
            return

    def _return_lease(self, lease: ResourceLease[T], *, cancelled: bool) -> None:
        if cancelled:
            self._returned_cancelled += 1
        else:
            self._returned_completed += 1
        lease._generation.note_return(lease)
        self._release_waiter()

    def _account_duplicate_release(self) -> None:
        self._duplicate_release_calls += 1

    def _generation_disposed(self, generation: _ResourceGeneration[T]) -> None:
        self._release_waiter()

    def snapshot(self) -> GroupSnapshot:
        return GroupSnapshot(
            name=self.name,
            limit=self._limit,
            borrowed=self._outstanding(),
            waiting=len(self._waiters),
            acquired_total=self._acquired_total,
            returned_completed=self._returned_completed,
            returned_cancelled=self._returned_cancelled,
            duplicate_release_calls=self._duplicate_release_calls,
            current_generation=self._current.id if self._current else None,
            generations=tuple(
                GenerationSnapshot(
                    id=gen.id,
                    state=gen.state,
                    config=gen.config,
                    outstanding=gen.outstanding,
                )
                for gen in self._generations
            ),
            waiters=tuple(self._waiters.values()),
        )

    async def wait_generation_closed(
        self, generation_id: int, timeout: float | None = None
    ) -> None:
        for gen in self._generations:
            if gen.id == generation_id:
                await gen.wait_closed(timeout=timeout)
                return

    async def aclose(self) -> None:
        """Close the group and dispose every generation.

        Waiters are cancelled.  Unlike configuration withdrawal, this is the
        terminal lifecycle step (used by the application cleanup context);
        resources still held by leases are disposed as well.
        """
        if self._closed:
            return
        self._closed = True
        for future in list(self._waiters):
            if not future.done():
                future.cancel()
        self._waiters.clear()

        tasks: list[asyncio.Task[None]] = []
        for gen in self._generations:
            if gen.state != "closed":
                gen.state = "draining"
                gen.schedule_dispose()
            if gen.dispose_task is not None:
                tasks.append(gen.dispose_task)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


class ResourceRegistry:
    """A named collection of :class:`ResourceGroup` batches for one service.

    A root application owns a registry and shares it with sub-applications via
    application state (the documented cross-subapp sharing pattern).  Each
    sub-application normally uses its own group name so a slow report batch
    cannot queue health probes behind the same slots.
    """

    def __init__(self) -> None:
        self._groups: dict[str, ResourceGroup[Any]] = {}

    def group(self, name: str, *, limit: int = 0) -> ResourceGroup[Any]:
        """Return the named group, creating it on first use."""
        group = self._groups.get(name)
        if group is None:
            group = ResourceGroup(name, limit=limit)
            self._groups[name] = group
        return group

    def get(self, name: str) -> ResourceGroup[Any] | None:
        return self._groups.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(self._groups)

    def snapshot(self) -> dict[str, GroupSnapshot]:
        return {name: group.snapshot() for name, group in self._groups.items()}

    async def aclose(self) -> None:
        for group in list(self._groups.values()):
            await group.aclose()

    @contextlib.asynccontextmanager
    async def cleanup_context(self, app: Any) -> AsyncIterator[None]:
        """``cleanup_ctx`` callable: closes all groups at application cleanup."""
        try:
            yield None
        finally:
            await self.aclose()
