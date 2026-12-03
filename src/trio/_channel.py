from __future__ import annotations

import sys
from collections import OrderedDict, deque
from collections.abc import AsyncGenerator, Callable  # noqa: TC003  # Needed for Sphinx
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from functools import wraps
from math import inf
from typing import (
    TYPE_CHECKING,
    Generic,
)

import attrs
from outcome import Error, Value

import trio

from ._abc import ReceiveChannel, ReceiveType, SendChannel, SendType, T
from ._core import (
    Abort,
    BrokenResourceError,
    ParkingLot,
    RaiseCancelT,
    Task,
    enable_ki_protection,
)
from ._util import (
    MultipleExceptionError,
    NoPublicConstructor,
    final,
    raise_single_exception_from_group,
)

if sys.version_info < (3, 11):
    from exceptiongroup import BaseExceptionGroup

if TYPE_CHECKING:
    from types import TracebackType

    from typing_extensions import ParamSpec, Self

    P = ParamSpec("P")
elif "sphinx.ext.autodoc" in sys.modules:
    # P needs to exist for Sphinx to parse the type hints successfully.
    try:
        from typing_extensions import ParamSpec
    except ImportError:
        P = ...  # This is valid in Callable, though not correct
    else:
        P = ParamSpec("P")


# written as a class so you can say open_memory_channel[int](5)
@final
class open_memory_channel(tuple["MemorySendChannel[T]", "MemoryReceiveChannel[T]"]):
    """Open a channel for passing objects between tasks within a process.

    Memory channels are lightweight, cheap to allocate, and entirely
    in-memory. They don't involve any operating-system resources, or any kind
    of serialization. They just pass Python objects directly between tasks
    (with a possible stop in an internal buffer along the way).

    Channel objects can be closed by calling `~trio.abc.AsyncResource.aclose`
    or using ``async with``. They are *not* automatically closed when garbage
    collected. Closing memory channels isn't mandatory, but it is generally a
    good idea, because it helps avoid situations where tasks get stuck waiting
    on a channel when there's no-one on the other side. See
    :ref:`channel-shutdown` for details.

    Memory channel operations are all atomic with respect to
    cancellation, either `~trio.abc.ReceiveChannel.receive` will
    successfully return an object, or it will raise :exc:`Cancelled`
    while leaving the channel unchanged.

    Args:
      max_buffer_size (int or math.inf): The maximum number of items that can
        be buffered in the channel before :meth:`~trio.abc.SendChannel.send`
        blocks. Choosing a sensible value here is important to ensure that
        backpressure is communicated promptly and avoid unnecessary latency;
        see :ref:`channel-buffering` for more details. If in doubt, use 0.

    Returns:
      A pair ``(send_channel, receive_channel)``. If you have
      trouble remembering which order these go in, remember: data
      flows from left → right.

    In addition to the standard channel methods, all memory channel objects
    provide a ``statistics()`` method, which returns an object with the
    following fields:

    * ``current_buffer_used``: The number of items currently stored in the
      channel buffer.
    * ``max_buffer_size``: The maximum number of items allowed in the buffer,
      as passed to :func:`open_memory_channel`.
    * ``open_send_channels``: The number of open
      :class:`MemorySendChannel` endpoints pointing to this channel.
      Initially 1, but can be increased by
      :meth:`MemorySendChannel.clone`.
    * ``open_receive_channels``: Likewise, but for open
      :class:`MemoryReceiveChannel` endpoints.
    * ``tasks_waiting_send``: The number of tasks blocked in ``send`` on this
      channel (summing over all clones).
    * ``tasks_waiting_receive``: The number of tasks blocked in ``receive`` on
      this channel (summing over all clones).
    * ``peak_buffer_used``: The largest number of items that have been in the
      buffer at once since the channel was created.
    """

    def __new__(  # type: ignore[misc]  # "must return a subtype"
        cls,
        max_buffer_size: int | float,  # noqa: PYI041
    ) -> tuple[MemorySendChannel[T], MemoryReceiveChannel[T]]:
        if max_buffer_size != inf and not isinstance(max_buffer_size, int):
            raise TypeError("max_buffer_size must be an integer or math.inf")
        if max_buffer_size < 0:
            raise ValueError("max_buffer_size must be >= 0")
        state: MemoryChannelState[T] = MemoryChannelState(max_buffer_size)
        return (
            MemorySendChannel[T]._create(state),
            MemoryReceiveChannel[T]._create(state),
        )

    def __init__(self, max_buffer_size: int | float) -> None:  # noqa: PYI041
        ...


@attrs.frozen
class MemoryChannelStatistics:
    """Statistics describing the current state of a memory channel.

    Returned by :meth:`MemorySendChannel.statistics` and
    :meth:`MemoryReceiveChannel.statistics`.
    """

    current_buffer_used: int
    """The number of items currently stored in the channel buffer."""

    max_buffer_size: int | float
    """The maximum number of items that can be buffered in the channel."""

    open_send_channels: int
    """The number of open :class:`MemorySendChannel` endpoints pointing to this channel."""

    open_receive_channels: int
    """The number of open :class:`MemoryReceiveChannel` endpoints pointing to this channel."""

    tasks_waiting_send: int
    """The number of tasks currently blocked waiting to send."""

    tasks_waiting_receive: int
    """The number of tasks currently blocked waiting to receive."""

    peak_buffer_used: int
    """The largest number of items that have been in the buffer at once
    since the channel was created."""


@attrs.define
class MemoryChannelState(Generic[T]):
    max_buffer_size: int | float
    data: deque[T] = attrs.Factory(deque)
    # Counts of open endpoints using this state
    open_send_channels: int = 0
    open_receive_channels: int = 0
    # {task: value}
    send_tasks: OrderedDict[Task, T] = attrs.Factory(OrderedDict)
    # {task: None}
    receive_tasks: OrderedDict[Task, None] = attrs.Factory(OrderedDict)
    # The largest len(self.data) has ever been
    peak_buffer_used: int = 0

    def statistics(self) -> MemoryChannelStatistics:
        return MemoryChannelStatistics(
            current_buffer_used=len(self.data),
            max_buffer_size=self.max_buffer_size,
            open_send_channels=self.open_send_channels,
            open_receive_channels=self.open_receive_channels,
            tasks_waiting_send=len(self.send_tasks),
            tasks_waiting_receive=len(self.receive_tasks),
            peak_buffer_used=self.peak_buffer_used,
        )


@attrs.frozen
class SendQuotaStatistics:
    """Statistics describing the current state of a `SendQuota`.

    Returned by `SendQuota.statistics`.
    """

    max_blocking_sends: int
    """The number of senders that may be blocked on the underlying channel
    at once, as passed to `SendQuota`."""

    blocked_sends: int
    """The number of senders currently holding a quota slot and blocked on
    the underlying channel's ``send``."""

    tasks_waiting_quota: int
    """The number of senders currently blocked waiting for a quota slot to
    become available, before they have even entered the channel."""

    completed_sends: int
    """The number of ``send`` calls that have handed their value off to the
    channel (either into its buffer or directly to a receiver)."""

    aborted_sends: int
    """The number of blocking ``send`` calls that ended without handing
    their value off, because they were cancelled while holding a slot or
    their handle errored (e.g. closed). Each one freed its slot for the
    next waiter."""


@final
class SendQuota:
    """A per-group scheduling quota for senders sharing a memory channel.

    A `SendQuota` caps how many senders from one producer *group* may be
    truly blocked in ``send`` on their channel at the same time. Every
    `QuotaMemorySendChannel` created from the same `SendQuota` belongs to
    that group and draws from the same pool of slots; clones of one such
    channel stay in the same group, while a second `SendQuota` defines an
    independent group whose budget is accounted for separately.

    A ``send`` that fits in the channel's buffer (or is handed straight to
    a waiting receiver) does not take a slot, so fast-path sends are never
    throttled. Only a ``send`` that would otherwise block first acquires a
    slot; when the budget is exhausted the task parks here, in FIFO order,
    until a slot is released. A slot is released once the blocked send
    completes, or when that send is cancelled -- cancellation only ever
    frees the slot belonging to the cancelled task, never anyone else's.

    Args:
      max_blocking_sends (int): The maximum number of senders from this
        group that may be blocked on the channel simultaneously. Must be
        ``>= 1``; use a larger value when you want several clones to be
        able to queue at once.
    """

    def __init__(self, max_blocking_sends: int) -> None:
        """Initialize a quota allowing ``max_blocking_sends`` blocked senders."""
        if not isinstance(max_blocking_sends, int):
            raise TypeError("max_blocking_sends must be an int")
        if max_blocking_sends < 1:
            raise ValueError("max_blocking_sends must be >= 1")
        self._max_blocking_sends = max_blocking_sends
        # Slots currently free; never goes below zero.
        self._available = max_blocking_sends
        # FIFO queue of clones whose senders are waiting for a slot. A clone
        # parks at most one task here at a time.
        self._waiters: deque[ParkingLot] = deque()
        # Lots that release() has woken with a real slot grant, so their
        # acquire() can tell a grant apart from an eviction-on-close.
        self._granted: set[ParkingLot] = set()
        self._blocked_sends = 0
        self._completed_sends = 0
        self._aborted_sends = 0

    def __repr__(self) -> str:
        return (
            f"<SendQuota max_blocking_sends={self._max_blocking_sends}, "
            f"blocked_sends={self._blocked_sends}, "
            f"tasks_waiting_quota={self.statistics().tasks_waiting_quota} "
            f"at {id(self):#x}>"
        )

    def statistics(self) -> SendQuotaStatistics:
        """Return a `SendQuotaStatistics` snapshot of this quota."""
        return SendQuotaStatistics(
            max_blocking_sends=self._max_blocking_sends,
            blocked_sends=self._blocked_sends,
            tasks_waiting_quota=sum(len(lot) for lot in self._waiters),
            completed_sends=self._completed_sends,
            aborted_sends=self._aborted_sends,
        )

    @enable_ki_protection
    def acquire_nowait(self) -> None:
        """Take a quota slot immediately, or raise `~trio.WouldBlock`.

        Raises:
          trio.WouldBlock: if every slot is currently held by a sender
            blocked on the channel.
        """
        if self._available > 0:
            self._available -= 1
            self._blocked_sends += 1
        else:
            raise trio.WouldBlock

    @enable_ki_protection
    async def acquire(self, lot: ParkingLot) -> bool:
        """Take a quota slot, parking ``lot`` in FIFO order if none are free.

        The caller owns ``lot`` and parks exactly one task on it.

        Returns:
          bool: ``True`` if a slot was granted and the caller now owns it,
          or ``False`` if the task was woken by `evict` because its clone
          was closed. On ``False`` no counters changed and the caller holds
          nothing, so it should raise `~trio.ClosedResourceError`.
        """
        await trio.lowlevel.checkpoint_if_cancelled()
        try:
            self.acquire_nowait()
        except trio.WouldBlock:
            self._waiters.append(lot)
            try:
                await lot.park()
            except trio.Cancelled:
                self._discard_lot(lot)
                raise
            self._discard_lot(lot)
            if lot not in self._granted:
                # Woken by evict() on close, without a slot.
                return False
            self._granted.discard(lot)
            # release() granted the slot directly instead of returning it to
            # the free pool, so account for the now-blocked sender.
            self._blocked_sends += 1
            return True
        else:
            await trio.lowlevel.cancel_shielded_checkpoint()
            return True

    @enable_ki_protection
    def evict(self, lot: ParkingLot) -> None:
        """Wake a clone's parked task without granting it a slot.

        Used when the clone is closed. The lot is not added to the grant set,
        so its `acquire` reports failure and the clone raises
        `~trio.ClosedResourceError`. Only this clone's lot is affected;
        waiters on every other clone keep their place in line and slot
        holders are completely untouched.
        """
        if lot in self._waiters:
            lot.unpark()

    def _discard_lot(self, lot: ParkingLot) -> bool:
        try:
            self._waiters.remove(lot)
        except ValueError:
            return False
        return True

    @enable_ki_protection
    def release(self, *, completed: bool) -> None:
        """Return a held slot, waking the next waiter if there is one.

        Args:
          completed (bool): ``True`` when the held slot's send handed its
            value off to the channel, ``False`` when the send was aborted
            without handing anything over (cancellation or a closed/broken
            handle).
        """
        if completed:
            self._completed_sends += 1
        else:
            self._aborted_sends += 1
        self._blocked_sends -= 1
        # Hand the slot to the head waiter while anyone is queued; only add
        # it back to the free pool once the queue is fully drained.
        if self._waiters:
            lot = self._waiters.popleft()
            self._granted.add(lot)
            lot.unpark()
        else:
            self._available += 1


@final
@attrs.define(eq=False, repr=False, slots=False)
class QuotaMemorySendChannel(SendChannel[SendType], metaclass=NoPublicConstructor):
    """A `MemorySendChannel` wrapper that enforces a group `SendQuota`.

    Instances are created by `open_quota_memory_channel` or
    :meth:`QuotaMemorySendChannel.clone` and cannot be instantiated
    directly. They forward every operation to an underlying
    `MemorySendChannel`, so receivers see an ordinary memory channel with
    its normal FIFO ordering and buffering -- the quota only restricts how
    many senders from this group are allowed to block on it.

    Cloning produces another handle to the *same* underlying channel that
    shares the same `SendQuota`. Closing a clone only closes that handle;
    other clones of the group keep working and the channel is not shut
    down until every underlying send handle is closed. Already-buffered
    data always stays readable.
    """

    _send_channel: MemorySendChannel[SendType]
    _quota: SendQuota
    _closed: bool = False
    # The parking lot of every send() currently queued for a slot on *this*
    # clone. Each blocked send gets its own lot, so closing this clone can
    # evict exactly those waiters without touching other clones.
    _quota_waiters: set[ParkingLot] = attrs.Factory(set)

    def __repr__(self) -> str:
        return (
            f"<quota send channel at {id(self):#x}, wrapping "
            f"{self._send_channel!r}, quota={self._quota!r}>"
        )

    def statistics(self) -> MemoryChannelStatistics:
        """Return the underlying memory channel's `MemoryChannelStatistics`."""
        return self._send_channel.statistics()

    def quota_statistics(self) -> SendQuotaStatistics:
        """Return this channel group's `SendQuotaStatistics`."""
        return self._quota.statistics()

    @enable_ki_protection
    def send_nowait(self, value: SendType) -> None:
        """Like `~trio.abc.SendChannel.send`, but never takes a quota slot.

        Raises:
          trio.WouldBlock: if the underlying channel's buffer is full and no
            receiver is waiting -- the quota is untouched in that case.
        """
        if self._closed:
            raise trio.ClosedResourceError
        self._send_channel.send_nowait(value)

    @enable_ki_protection
    async def send(self, value: SendType) -> None:
        """Send ``value``, taking a quota slot only if the send would block.

        Fast-path sends (buffer space available or a receiver waiting) go
        straight through without touching the quota. Blocking sends first
        acquire a group slot; if the group's budget is full this parks in
        FIFO order behind other waiters before entering the channel.

        Cancellation while waiting for a slot leaves the quota untouched;
        cancellation while blocked on the channel frees exactly this
        sender's slot so the next waiter can proceed.
        """
        if self._closed:
            raise trio.ClosedResourceError
        await trio.lowlevel.checkpoint_if_cancelled()
        try:
            self._send_channel.send_nowait(value)
        except trio.WouldBlock:
            pass
        else:
            await trio.lowlevel.cancel_shielded_checkpoint()
            return

        # A Cancelled while queued means we were removed before ever holding
        # a slot, so it propagates with the quota counters untouched.
        lot = ParkingLot()
        self._quota_waiters.add(lot)
        try:
            granted = await self._quota.acquire(lot)
        finally:
            self._quota_waiters.discard(lot)
        if not granted:
            # evict() woke us because this clone was closed; no slot is held.
            raise trio.ClosedResourceError
        try:
            await self._send_channel.send(value)
        except trio.Cancelled:
            self._quota.release(completed=False)
            raise
        except BaseException:
            # ClosedResourceError / BrokenResourceError: the send never
            # handed anything over, so its slot is simply returned.
            self._quota.release(completed=False)
            raise
        else:
            self._quota.release(completed=True)

    @enable_ki_protection
    def clone(self) -> QuotaMemorySendChannel[SendType]:
        """Clone this send channel, staying in the same quota group.

        The clone wraps a fresh clone of the underlying
        `MemorySendChannel` but shares this object's `SendQuota`, so the
        group's blocking-send budget is still enforced across both.

        Raises:
          trio.ClosedResourceError: if this channel is already closed.
        """
        if self._closed:
            raise trio.ClosedResourceError
        return QuotaMemorySendChannel._create(
            self._send_channel.clone(),
            self._quota,
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @enable_ki_protection
    def close(self) -> None:
        """Close just this send handle.

        Quota waiters on this clone are evicted with
        `~trio.ClosedResourceError`, and the underlying handle specific to
        this clone is closed. Because every clone owns its own underlying
        `MemorySendChannel`, a sender blocked on a sibling clone -- and the
        quota slot it holds -- is completely unaffected. The shared channel
        only finishes shutting down (and receivers see
        `~trio.EndOfChannel`) once the last clone's handle closes; buffered
        data stays readable until then.
        """
        if self._closed:
            return
        self._closed = True
        # Evict only this clone's quota waiters. They hold no slots, so the
        # group budget and every other clone are unaffected.
        for lot in tuple(self._quota_waiters):
            self._quota.evict(lot)
        self._quota_waiters.clear()
        # Closes just this clone's underlying handle; its blocked senders are
        # this clone's alone, so sibling clones keep their handles and slots.
        self._send_channel.close()

    @enable_ki_protection
    async def aclose(self) -> None:
        """Asynchronously close this send handle; see `close`."""
        self.close()
        await trio.lowlevel.checkpoint()


# written as a class so you can say open_quota_memory_channel[int](2, quota)
@final
class open_quota_memory_channel(
    tuple["QuotaMemorySendChannel[T]", "MemoryReceiveChannel[T]"],
):
    """Open a memory channel whose send side enforces a group `SendQuota`.

    This is the quota-aware counterpart of `open_memory_channel`. It takes
    the same ``max_buffer_size`` plus a `SendQuota` describing how many
    senders of this producer group may block at once. The returned receive
    channel is a plain `MemoryReceiveChannel`, so ordinary consumers keep
    using `~trio.abc.ReceiveChannel.receive` exactly as before and take
    items in the order they entered the channel.

    Build independent groups by passing a separate `SendQuota` to each
    call (or to clones made from each result); each group's budget is
    accounted for on its own even though all of them feed one channel.

    Args:
      max_buffer_size (int or math.inf): As for `open_memory_channel`.
      quota (SendQuota): The per-group budget for blocking sends.

    Returns:
      A pair ``(quota_send_channel, receive_channel)``.
    """

    def __new__(  # type: ignore[misc]
        cls,
        max_buffer_size: int | float,  # noqa: PYI041
        quota: SendQuota,
    ) -> tuple[QuotaMemorySendChannel[T], MemoryReceiveChannel[T]]:
        if not isinstance(quota, SendQuota):
            raise TypeError("quota must be a SendQuota")
        send_channel, receive_channel = open_memory_channel[T](max_buffer_size)
        return (
            QuotaMemorySendChannel[T]._create(send_channel, quota),
            receive_channel,
        )

    def __init__(
        self,
        max_buffer_size: int | float,  # noqa: PYI041
        quota: SendQuota,
    ) -> None:
        ...


@final
@attrs.define(eq=False, repr=False, slots=False)
class MemorySendChannel(SendChannel[SendType], metaclass=NoPublicConstructor):
    """A memory channel endpoint for sending Python objects.

    Instances of this class are created by
    :func:`open_memory_channel` and cannot be instantiated directly.
    """

    _state: MemoryChannelState[SendType]
    _closed: bool = False
    # This is just the tasks waiting on *this* object. As compared to
    # self._state.send_tasks, which includes tasks from this object and
    # all clones.
    _tasks: set[Task] = attrs.Factory(set)

    def __attrs_post_init__(self) -> None:
        self._state.open_send_channels += 1

    def __repr__(self) -> str:
        return f"<send channel at {id(self):#x}, using buffer at {id(self._state):#x}>"

    def statistics(self) -> MemoryChannelStatistics:
        """Returns a `MemoryChannelStatistics` for the memory channel this is
        associated with."""
        # XX should we also report statistics specific to this object?
        return self._state.statistics()

    @enable_ki_protection
    def send_nowait(self, value: SendType) -> None:
        """Like `~trio.abc.SendChannel.send`, but if the channel's buffer is
        full, raises `WouldBlock` instead of blocking.

        """
        if self._closed:
            raise trio.ClosedResourceError
        if self._state.open_receive_channels == 0:
            raise trio.BrokenResourceError
        if self._state.receive_tasks:
            assert not self._state.data
            task, _ = self._state.receive_tasks.popitem(last=False)
            task.custom_sleep_data._tasks.remove(task)
            trio.lowlevel.reschedule(task, Value(value))
        elif len(self._state.data) < self._state.max_buffer_size:
            self._state.data.append(value)
            self._state.peak_buffer_used = max(
                self._state.peak_buffer_used,
                len(self._state.data),
            )
        else:
            raise trio.WouldBlock

    @enable_ki_protection
    async def send(self, value: SendType) -> None:
        """See `SendChannel.send <trio.abc.SendChannel.send>`.

        Memory channels allow multiple tasks to call `send` at the same time.

        """
        await trio.lowlevel.checkpoint_if_cancelled()
        try:
            self.send_nowait(value)
        except trio.WouldBlock:
            pass
        else:
            await trio.lowlevel.cancel_shielded_checkpoint()
            return

        task = trio.lowlevel.current_task()
        self._tasks.add(task)
        self._state.send_tasks[task] = value
        task.custom_sleep_data = self

        def abort_fn(_: RaiseCancelT) -> Abort:
            self._tasks.remove(task)
            del self._state.send_tasks[task]
            return trio.lowlevel.Abort.SUCCEEDED

        await trio.lowlevel.wait_task_rescheduled(abort_fn)

    # Return type must be stringified or use a TypeVar
    @enable_ki_protection
    def clone(self) -> MemorySendChannel[SendType]:
        """Clone this send channel object.

        This returns a new `MemorySendChannel` object, which acts as a
        duplicate of the original: sending on the new object does exactly the
        same thing as sending on the old object. (If you're familiar with
        `os.dup`, then this is a similar idea.)

        However, closing one of the objects does not close the other, and
        receivers don't get `EndOfChannel` until *all* clones have been
        closed.

        This is useful for communication patterns that involve multiple
        producers all sending objects to the same destination. If you give
        each producer its own clone of the `MemorySendChannel`, and then make
        sure to close each `MemorySendChannel` when it's finished, receivers
        will automatically get notified when all producers are finished. See
        :ref:`channel-mpmc` for examples.

        Raises:
          trio.ClosedResourceError: if you already closed this
              `MemorySendChannel` object.

        """
        if self._closed:
            raise trio.ClosedResourceError
        return MemorySendChannel._create(self._state)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @enable_ki_protection
    def close(self) -> None:
        """Close this send channel object synchronously.

        All channel objects have an asynchronous `~.AsyncResource.aclose` method.
        Memory channels can also be closed synchronously. This has the same
        effect on the channel and other tasks using it, but `close` is not a
        trio checkpoint. This simplifies cleaning up in cancelled tasks.

        Using ``with send_channel:`` will close the channel object on leaving
        the with block.

        """
        if self._closed:
            return
        self._closed = True
        for task in self._tasks:
            trio.lowlevel.reschedule(task, Error(trio.ClosedResourceError()))
            del self._state.send_tasks[task]
        self._tasks.clear()
        self._state.open_send_channels -= 1
        if self._state.open_send_channels == 0:
            assert not self._state.send_tasks
            for task in self._state.receive_tasks:
                task.custom_sleep_data._tasks.remove(task)
                trio.lowlevel.reschedule(task, Error(trio.EndOfChannel()))
            self._state.receive_tasks.clear()

    @enable_ki_protection
    async def aclose(self) -> None:
        """Close this send channel object asynchronously.

        See `MemorySendChannel.close`."""
        self.close()
        await trio.lowlevel.checkpoint()


@final
@attrs.define(eq=False, repr=False, slots=False)
class MemoryReceiveChannel(ReceiveChannel[ReceiveType], metaclass=NoPublicConstructor):
    """A memory channel endpoint for receiving Python objects.

    Instances of this class are created by
    :func:`open_memory_channel` and cannot be instantiated directly.
    """

    _state: MemoryChannelState[ReceiveType]
    _closed: bool = False
    _tasks: set[trio._core._run.Task] = attrs.Factory(set)

    def __attrs_post_init__(self) -> None:
        self._state.open_receive_channels += 1

    def statistics(self) -> MemoryChannelStatistics:
        """Returns a `MemoryChannelStatistics` for the memory channel this is
        associated with."""
        return self._state.statistics()

    def __repr__(self) -> str:
        return (
            f"<receive channel at {id(self):#x}, using buffer at {id(self._state):#x}>"
        )

    @enable_ki_protection
    def receive_nowait(self) -> ReceiveType:
        """Like `~trio.abc.ReceiveChannel.receive`, but if there's nothing
        ready to receive, raises `WouldBlock` instead of blocking.

        """
        if self._closed:
            raise trio.ClosedResourceError
        if self._state.send_tasks:
            task, value = self._state.send_tasks.popitem(last=False)
            task.custom_sleep_data._tasks.remove(task)
            trio.lowlevel.reschedule(task)
            self._state.data.append(value)
            # Fall through
        if self._state.data:
            return self._state.data.popleft()
        if not self._state.open_send_channels:
            raise trio.EndOfChannel
        raise trio.WouldBlock

    @enable_ki_protection
    async def receive(self) -> ReceiveType:
        """See `ReceiveChannel.receive <trio.abc.ReceiveChannel.receive>`.

        Memory channels allow multiple tasks to call `receive` at the same
        time. The first task will get the first item sent, the second task
        will get the second item sent, and so on.

        """
        await trio.lowlevel.checkpoint_if_cancelled()
        try:
            value = self.receive_nowait()
        except trio.WouldBlock:
            pass
        else:
            await trio.lowlevel.cancel_shielded_checkpoint()
            return value

        task = trio.lowlevel.current_task()
        self._tasks.add(task)
        self._state.receive_tasks[task] = None
        task.custom_sleep_data = self

        def abort_fn(_: RaiseCancelT) -> Abort:
            self._tasks.remove(task)
            del self._state.receive_tasks[task]
            return trio.lowlevel.Abort.SUCCEEDED

        # Not strictly guaranteed to return ReceiveType, but will do so unless
        # you intentionally reschedule with a bad value.
        return await trio.lowlevel.wait_task_rescheduled(abort_fn)  # type: ignore[no-any-return]

    @enable_ki_protection
    def clone(self) -> MemoryReceiveChannel[ReceiveType]:
        """Clone this receive channel object.

        This returns a new `MemoryReceiveChannel` object, which acts as a
        duplicate of the original: receiving on the new object does exactly
        the same thing as receiving on the old object.

        However, closing one of the objects does not close the other, and the
        underlying channel is not closed until all clones are closed. (If
        you're familiar with `os.dup`, then this is a similar idea.)

        This is useful for communication patterns that involve multiple
        consumers all receiving objects from the same underlying channel. See
        :ref:`channel-mpmc` for examples.

        .. warning:: The clones all share the same underlying channel.
           Whenever a clone :meth:`receive`\\s a value, it is removed from the
           channel and the other clones do *not* receive that value. If you
           want to send multiple copies of the same stream of values to
           multiple destinations, like :func:`itertools.tee`, then you need to
           find some other solution; this method does *not* do that.

        Raises:
          trio.ClosedResourceError: if you already closed this
              `MemoryReceiveChannel` object.

        """
        if self._closed:
            raise trio.ClosedResourceError
        return MemoryReceiveChannel._create(self._state)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @enable_ki_protection
    def close(self) -> None:
        """Close this receive channel object synchronously.

        All channel objects have an asynchronous `~.AsyncResource.aclose` method.
        Memory channels can also be closed synchronously. This has the same
        effect on the channel and other tasks using it, but `close` is not a
        trio checkpoint. This simplifies cleaning up in cancelled tasks.

        Using ``with receive_channel:`` will close the channel object on
        leaving the with block.

        """
        if self._closed:
            return
        self._closed = True
        for task in self._tasks:
            trio.lowlevel.reschedule(task, Error(trio.ClosedResourceError()))
            del self._state.receive_tasks[task]
        self._tasks.clear()
        self._state.open_receive_channels -= 1
        if self._state.open_receive_channels == 0:
            assert not self._state.receive_tasks
            for task in self._state.send_tasks:
                task.custom_sleep_data._tasks.remove(task)
                trio.lowlevel.reschedule(task, Error(trio.BrokenResourceError()))
            self._state.send_tasks.clear()
            self._state.data.clear()

    @enable_ki_protection
    async def aclose(self) -> None:
        """Close this receive channel object asynchronously.

        See `MemoryReceiveChannel.close`."""
        self.close()
        await trio.lowlevel.checkpoint()


class RecvChanWrapper(ReceiveChannel[T]):
    def __init__(
        self, recv_chan: MemoryReceiveChannel[T], send_semaphore: trio.Semaphore
    ) -> None:
        self._recv_chan = recv_chan
        self._send_semaphore = send_semaphore

    async def receive(self) -> T:
        self._send_semaphore.release()
        return await self._recv_chan.receive()

    async def aclose(self) -> None:
        await self._recv_chan.aclose()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._recv_chan.close()


def as_safe_channel(
    fn: Callable[P, AsyncGenerator[T, None]],
) -> Callable[P, AbstractAsyncContextManager[ReceiveChannel[T]]]:
    """Decorate an async generator function to make it cancellation-safe.

    The ``yield`` keyword offers a very convenient way to write iterators...
    which makes it really unfortunate that async generators are so difficult
    to call correctly.  Yielding from the inside of a cancel scope or a nursery
    to the outside `violates structured concurrency <https://xkcd.com/292/>`_
    with consequences explained in :pep:`789`.  Even then, resource cleanup
    errors remain common (:pep:`533`) unless you wrap every call in
    :func:`~contextlib.aclosing`.

    This decorator gives you the best of both worlds: with careful exception
    handling and a background task we preserve structured concurrency by
    offering only the safe interface, and you can still write your iterables
    with the convenience of ``yield``.  For example::

        @as_safe_channel
        async def my_async_iterable(arg, *, kwarg=True):
            while ...:
                item = await ...
                yield item

        async with my_async_iterable(...) as recv_chan:
            async for item in recv_chan:
                ...

    While the combined async-with-async-for can be inconvenient at first,
    the context manager is indispensable for both correctness and for prompt
    cleanup of resources.
    """
    # Perhaps a future PEP will adopt `async with for` syntax, like
    # https://coconut.readthedocs.io/en/master/DOCS.html#async-with-for

    @asynccontextmanager
    @wraps(fn)
    async def context_manager(
        *args: P.args, **kwargs: P.kwargs
    ) -> AsyncGenerator[trio._channel.RecvChanWrapper[T], None]:
        send_chan, recv_chan = trio.open_memory_channel[T](0)
        try:
            async with trio.open_nursery(strict_exception_groups=True) as nursery:
                agen = fn(*args, **kwargs)
                send_semaphore = trio.Semaphore(0)
                # `nursery.start` to make sure that we will clean up send_chan & agen
                # If this errors we don't close `recv_chan`, but the caller
                # never gets access to it, so that's not a problem.
                await nursery.start(
                    _move_elems_to_channel, agen, send_chan, send_semaphore
                )
                # `async with recv_chan` could eat exceptions, so use sync cm
                with RecvChanWrapper(recv_chan, send_semaphore) as wrapped_recv_chan:
                    yield wrapped_recv_chan
                # User has exited context manager, cancel to immediately close the
                # abandoned generator if it's still alive.
                nursery.cancel_scope.cancel(
                    "exited trio.as_safe_channel context manager"
                )
        except BaseExceptionGroup as eg:
            try:
                raise_single_exception_from_group(eg)
            except MultipleExceptionError:
                # In case user has except* we make it possible for them to handle the
                # exceptions.
                if sys.version_info >= (3, 11):
                    eg.add_note(
                        "Encountered exception during cleanup of generator object, as "
                        "well as exception in the contextmanager body - unable to unwrap."
                    )

                raise eg from None

    async def _move_elems_to_channel(
        agen: AsyncGenerator[T, None],
        send_chan: trio.MemorySendChannel[T],
        send_semaphore: trio.Semaphore,
        task_status: trio.TaskStatus,
    ) -> None:
        # `async with send_chan` will eat exceptions,
        # see https://github.com/python-trio/trio/issues/1559
        with send_chan:
            # replace try-finally with contextlib.aclosing once python39 is
            # dropped:
            try:
                task_status.started()
                while True:
                    # wait for receiver to call next on the aiter
                    await send_semaphore.acquire()
                    if not send_chan._state.open_receive_channels:
                        # skip the possibly-expensive computation in the generator,
                        # if we know it will be impossible to send the result.
                        break
                    try:
                        value = await agen.__anext__()
                    except StopAsyncIteration:
                        return
                    # Send the value to the channel
                    try:
                        await send_chan.send(value)
                    except BrokenResourceError:
                        break  # closed since we checked above
            finally:
                # work around `.aclose()` not suppressing GeneratorExit in an
                # ExceptionGroup:
                # TODO: make an issue on CPython about this
                try:
                    await agen.aclose()
                except BaseExceptionGroup as exceptions:
                    removed, narrowed_exceptions = exceptions.split(GeneratorExit)

                    # TODO: extract a helper to flatten exception groups
                    removed_exceptions: list[BaseException | None] = [removed]
                    genexits_seen = 0
                    for e in removed_exceptions:
                        if isinstance(e, BaseExceptionGroup):
                            removed_exceptions.extend(e.exceptions)  # noqa: B909
                        else:
                            genexits_seen += 1

                    if genexits_seen > 1:
                        exc = AssertionError("More than one GeneratorExit found.")
                        if narrowed_exceptions is None:
                            narrowed_exceptions = exceptions.derive([exc])
                        else:
                            narrowed_exceptions = narrowed_exceptions.derive(
                                [*narrowed_exceptions.exceptions, exc]
                            )
                    if narrowed_exceptions is not None:
                        raise narrowed_exceptions from None

    return context_manager
