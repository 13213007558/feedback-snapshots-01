from __future__ import annotations

import asyncio
import collections.abc as c
import gc
import sys
import typing as t

import pytest

from blinker import Signal


def collect_acyclic_refs() -> None:
    # cpython releases these immediately without a collection
    if sys.implementation.name == "pypy":
        gc.collect()


class OrderedSet(set[t.Any]):
    """A small insertion-ordered set for deterministic dispatch in tests."""

    def __init__(self, iterable: t.Iterable[t.Any] = ()) -> None:
        super().__init__()
        self._order: dict[t.Any, None] = {}

        for item in iterable:
            self.add(item)

    def add(self, item: t.Any) -> None:
        if item not in self:
            super().add(item)
            self._order[item] = None

    def discard(self, item: t.Any) -> None:
        if item in self:
            super().discard(item)
            self._order.pop(item, None)

    def __iter__(self) -> t.Iterator[t.Any]:
        return iter(list(self._order))

    def copy(self) -> OrderedSet:
        return OrderedSet(self._order)

    def __or__(self, other: t.Iterable[t.Any]) -> OrderedSet:
        result = self.copy()

        for item in other:
            result.add(item)

        return result


class OrderedSignal(Signal):
    set_class = OrderedSet


def test_temp_connection() -> None:
    sig = Signal()

    canary = []

    def receiver(sender: t.Any) -> None:
        canary.append(sender)

    sig.send(1)
    with sig.connected_to(receiver):
        sig.send(2)
    sig.send(3)

    assert canary == [2]
    assert not sig.receivers


def test_temp_connection_for_sender() -> None:
    sig = Signal()

    canary = []

    def receiver(sender: t.Any) -> None:
        canary.append(sender)

    with sig.connected_to(receiver, sender=2):
        sig.send(1)
        sig.send(2)

    assert canary == [2]
    assert not sig.receivers


class Failure(Exception):
    pass


class BaseFailure(BaseException):
    pass


@pytest.mark.parametrize("exc_type", [Failure, BaseFailure])
def test_temp_connection_failure(exc_type: type[BaseException]) -> None:
    sig = Signal()

    canary = []

    def receiver(sender: t.Any) -> None:
        canary.append(sender)

    with pytest.raises(exc_type):
        sig.send(1)
        with sig.connected_to(receiver):
            sig.send(2)
            raise exc_type
        sig.send(3)

    assert canary == [2]
    assert not sig.receivers


def test_temp_connection_keeps_existing_and_new_subscriptions() -> None:
    sig = Signal()
    calls: list[tuple[str, t.Any]] = []

    def receiver(sender: t.Any) -> None:
        calls.append(("receiver", sender))

    def permanent(sender: t.Any) -> None:
        calls.append(("permanent", sender))

    sig.connect(permanent, sender="a", weak=False)
    sig.connect(permanent, weak=False)
    sig.connect(receiver, sender="a", weak=False)

    with sig.connected_to(receiver, sender="a"):
        sig.send("a")

    sig.send("a")

    # The permanent subscriptions and the one that existed before the
    # temporary scope all remain. Only the scope's own subscription exits.
    assert calls == [
        ("permanent", "a"),
        ("receiver", "a"),
        ("permanent", "a"),
        ("receiver", "a"),
    ]


def test_temp_connection_same_receiver_immediately_reused() -> None:
    sig = Signal()
    calls: list[tuple[str, t.Any]] = []

    def receiver(sender: t.Any) -> None:
        calls.append(("receiver", sender))

    with sig.connected_to(receiver, sender="first"):
        sig.send("first")

    # The same process can register the same function for another request
    # before the previous request's temporary listener has been cleaned up.
    with sig.connected_to(receiver, sender="second"):
        sig.send("second")

    assert calls == [("receiver", "first"), ("receiver", "second")]


def test_temp_connection_nested() -> None:
    sig = Signal()
    calls: list[tuple[str, t.Any]] = []

    def receiver(sender: t.Any) -> None:
        calls.append(("receiver", sender))

    with sig.connected_to(receiver, sender="a"):
        with sig.connected_to(receiver, sender="a"):
            sig.send("a")

        # The inner scope exits but the outer scope still holds a
        # subscription, so the receiver is still called.
        sig.send("a")

    sig.send("a")

    assert calls == [
        ("receiver", "a"),
        ("receiver", "a"),
    ]


def test_temp_connection_does_not_disconnect_permanent_any_sender() -> None:
    sig = Signal()
    calls: list[t.Any] = []

    def receiver(sender: t.Any) -> None:
        calls.append(sender)

    sig.connect(receiver, sender="a", weak=False)

    with sig.connected_to(receiver, sender="a"):
        sig.send("a")

    # A plain disconnect(receiver) would drop the permanent subscription for
    # "a" as well. The temporary scope must only remove its own subscription.
    sig.send("a")
    assert calls == ["a", "a"]


def test_temp_connection_disconnect_notification_matches_subscription() -> None:
    sig = Signal()
    notifications: list[tuple[c.Callable[..., t.Any], t.Any]] = []

    def note(signal: t.Any, **kw: t.Any) -> None:
        notifications.append((kw["receiver"], kw["sender"]))

    sig.receiver_disconnected.connect(note, weak=False)

    def receiver(sender: t.Any) -> None:
        pass

    with sig.connected_to(receiver, sender="a"):
        pass

    assert notifications == [(receiver, "a")]

    del notifications[:]
    sig.connect(receiver, sender="a", weak=False)
    sig.connect(receiver, weak=False)

    with sig.connected_to(receiver, sender="a"):
        pass

    # Only the scope's own subscription reports a disconnect.
    assert notifications == [(receiver, "a")]

    # The permanent subscriptions are still active.
    sig.send("a")
    assert sig.has_receivers_for("a")


def _sync_wrapper(func: t.Callable[..., t.Any]) -> c.Callable[..., t.Any]:
    async def inner(*args: t.Any, **kwargs: t.Any) -> t.Any:
        return func(*args, **kwargs)

    return inner


async def test_temp_connection_exits_during_async_send() -> None:
    sig = OrderedSignal()
    events: list[tuple[str, t.Any]] = []
    first_started = asyncio.Event()
    release_first = asyncio.Event()

    async def first(sender: t.Any) -> str:
        events.append(("first", sender))
        first_started.set()
        await release_first.wait()
        events.append(("first-done", sender))
        return "first"

    def permanent(sender: t.Any) -> None:
        events.append(("permanent", sender))

    def temporary(sender: t.Any) -> None:
        events.append(("temporary", sender))

    sig.connect(first, sender="request", weak=False)
    sig.connect(permanent, sender="request", weak=False)

    with sig.connected_to(temporary, sender="request"):
        task = asyncio.create_task(
            sig.send_async("request", _sync_wrapper=_sync_wrapper)
        )
        await first_started.wait()

    # first has started, and is allowed to finish. The temporary listener has
    # not started, and must not receive the restricted event after the scope
    # exits. The permanent receiver still receives it.
    release_first.set()
    results = await task

    assert events == [
        ("first", "request"),
        ("first-done", "request"),
        ("permanent", "request"),
    ]
    assert [receiver for receiver, _ in results] == [first, permanent]

    await sig.send_async("request", _sync_wrapper=_sync_wrapper)
    assert events[-3:] == [
        ("first", "request"),
        ("first-done", "request"),
        ("permanent", "request"),
    ]


async def test_new_registration_while_old_send_continues() -> None:
    sig = OrderedSignal()
    events: list[tuple[str, t.Any]] = []
    first_started = asyncio.Event()
    release_first = asyncio.Event()

    async def first(sender: t.Any) -> None:
        events.append(("first", sender))
        first_started.set()
        await release_first.wait()

    def temporary(sender: t.Any) -> None:
        events.append(("temporary", sender))

    sig.connect(first, sender="request", weak=False)

    with sig.connected_to(temporary, sender="request"):
        task = asyncio.create_task(
            sig.send_async("request", _sync_wrapper=_sync_wrapper)
        )
        await first_started.wait()

    # The old send is still in progress. Register the same function for
    # another request immediately, before the old send finishes.
    with sig.connected_to(temporary, sender="next"):
        release_first.set()
        await task

        # The old send must not leak into the new subscription.
        assert events == [("first", "request")]

        await sig.send_async("next", _sync_wrapper=_sync_wrapper)
        assert events == [
            ("first", "request"),
            ("temporary", "next"),
        ]


async def test_reregister_same_sender_while_old_send_continues() -> None:
    sig = OrderedSignal()
    events: list[tuple[str, t.Any]] = []
    first_started = asyncio.Event()
    release_first = asyncio.Event()

    async def first(sender: t.Any) -> None:
        events.append(("first", sender))
        first_started.set()
        await release_first.wait()

    def temporary(sender: t.Any) -> None:
        events.append(("temporary", sender))

    sig.connect(first, sender="request", weak=False)

    with sig.connected_to(temporary, sender="request"):
        task = asyncio.create_task(
            sig.send_async("request", _sync_wrapper=_sync_wrapper)
        )
        await first_started.wait()

    with sig.connected_to(temporary, sender="request"):
        release_first.set()
        await task

        # The old send snapshotted the old subscription, not this one.
        assert events == [("first", "request")]

        await sig.send_async("request", _sync_wrapper=_sync_wrapper)
        assert events == [
            ("first", "request"),
            ("first", "request"),
            ("temporary", "request"),
        ]


async def test_temp_connection_running_receiver_finishes_after_exit() -> None:
    sig = OrderedSignal()
    events: list[str] = []
    started = asyncio.Event()
    release = asyncio.Event()

    async def temporary(sender: t.Any) -> str:
        events.append("temporary-start")
        started.set()
        await release.wait()
        events.append("temporary-done")
        return "temporary"

    def permanent(sender: t.Any) -> None:
        events.append("permanent")

    scope = sig.connected_to(temporary, sender="request")
    scope.__enter__()
    sig.connect(permanent, sender="request", weak=False)

    task = asyncio.create_task(sig.send_async("request", _sync_wrapper=_sync_wrapper))
    await started.wait()

    # The temporary listener is already running. It must be allowed to
    # finish, while the scope is no longer accepting new restricted events.
    scope.__exit__(None, None, None)
    release.set()
    results = await task

    assert events == ["temporary-start", "temporary-done", "permanent"]
    assert [receiver for receiver, _ in results] == [temporary, permanent]

    await sig.send_async("request", _sync_wrapper=_sync_wrapper)
    assert events == [
        "temporary-start",
        "temporary-done",
        "permanent",
        "permanent",
    ]


def test_temp_connection_exits_reentrantly_during_send() -> None:
    sig = OrderedSignal()
    events: list[str] = []
    scope = None

    def permanent(sender: t.Any) -> None:
        events.append("permanent")
        assert scope is not None
        scope.__exit__(None, None, None)

    def temporary(sender: t.Any) -> None:
        events.append("temporary")

    sig.connect(permanent, sender="request", weak=False)

    scope = sig.connected_to(temporary, sender="request")
    scope.__enter__()

    sig.send("request")

    # permanent exits the scope before temporary's turn. temporary was in the
    # dispatch snapshot but must not be called. permanent still completes and
    # remains connected for later sends.
    assert events == ["permanent"]

    sig.send("request")
    assert events == ["permanent", "permanent"]


def test_temp_connection_preserves_weak_receiver() -> None:
    sig = Signal()
    calls: list[t.Any] = []

    def receiver(sender: t.Any) -> None:
        calls.append(sender)

    sig.connect(receiver, weak=True)

    with sig.connected_to(receiver, sender="a"):
        pass

    # The temporary connection used a strong reference, but exiting it must
    # not turn the existing weak connection into a permanent one.
    del receiver
    collect_acyclic_refs()
    sig.send("a")
    assert calls == []
    assert not sig.receivers
