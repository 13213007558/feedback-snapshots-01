from __future__ import annotations

import asyncio
import collections.abc as c
import gc
import sys
import threading
import typing as t

import pytest

import blinker


def collect_acyclic_refs() -> None:
    # cpython releases these immediately without a collection
    if sys.implementation.name == "pypy":
        gc.collect()


class Sentinel(list):  # type: ignore[type-arg]
    """A signal receipt accumulator."""

    def make_receiver(self, key: t.Any) -> c.Callable[..., t.Any]:
        """Return a generic signal receiver function logging as *key*

        When connected to a signal, appends (key, sender, kw) to the Sentinel.

        """

        def receiver(*sentby: t.Any, **kw: t.Any) -> None:
            self.append((key, sentby[0], kw))

        return receiver


def _test_signal_signals(sender: t.Any) -> None:
    sentinel = Sentinel()
    sig = blinker.Signal()

    connected = sentinel.make_receiver("receiver_connected")
    disconnected = sentinel.make_receiver("receiver_disconnected")
    receiver1 = sentinel.make_receiver("receiver1")
    receiver2 = sentinel.make_receiver("receiver2")

    assert not sig.receiver_connected.receivers
    assert not sig.receiver_disconnected.receivers
    sig.receiver_connected.connect(connected)
    sig.receiver_disconnected.connect(disconnected)

    assert sig.receiver_connected.receivers
    assert not sentinel

    for receiver, weak in [(receiver1, True), (receiver2, False)]:
        sig.connect(receiver, sender=sender, weak=weak)

        expected = (
            "receiver_connected",
            sig,
            {"receiver": receiver, "sender": sender, "weak": weak},
        )

        assert sentinel[-1] == expected

    # disconnect from explicit sender
    sig.disconnect(receiver1, sender=sender)

    expected = ("receiver_disconnected", sig, {"receiver": receiver1, "sender": sender})
    assert sentinel[-1] == expected

    # disconnect from ANY and all senders (implicit disconnect signature)
    sig.disconnect(receiver2)
    assert sentinel[-1] == (
        "receiver_disconnected",
        sig,
        {"receiver": receiver2, "sender": blinker.ANY},
    )


def test_signal_signals_any_sender() -> None:
    _test_signal_signals(blinker.ANY)


def test_signal_signals_strong_sender() -> None:
    _test_signal_signals("squiznart")


def test_signal_weak_receiver_vanishes() -> None:
    # non-edge-case path for weak receivers is exercised in the ANY sender
    # test above.
    sentinel = Sentinel()
    sig = blinker.Signal()

    connected = sentinel.make_receiver("receiver_connected")
    disconnected = sentinel.make_receiver("receiver_disconnected")
    receiver1 = sentinel.make_receiver("receiver1")
    receiver2 = sentinel.make_receiver("receiver2")

    sig.receiver_connected.connect(connected)
    sig.receiver_disconnected.connect(disconnected)

    # explicit disconnect on a weak does emit the signal
    sig.connect(receiver1, weak=True)
    sig.disconnect(receiver1)

    assert len(sentinel) == 2
    assert sentinel[-1][2]["receiver"] is receiver1

    del sentinel[:]
    sig.connect(receiver2, weak=True)
    assert len(sentinel) == 1

    del sentinel[:]  # holds a ref to receiver2
    del receiver2
    collect_acyclic_refs()

    # no disconnect signal is fired
    assert len(sentinel) == 0

    # and everything really is disconnected
    sig.send("abc")
    assert len(sentinel) == 0


def test_signal_signals_weak_sender() -> None:
    sentinel = Sentinel()
    sig = blinker.Signal()

    connected = sentinel.make_receiver("receiver_connected")
    disconnected = sentinel.make_receiver("receiver_disconnected")
    receiver1 = sentinel.make_receiver("receiver1")
    receiver2 = sentinel.make_receiver("receiver2")

    class Sender:
        """A weakref-able object."""

    sig.receiver_connected.connect(connected)
    sig.receiver_disconnected.connect(disconnected)

    sender1 = Sender()
    sig.connect(receiver1, sender=sender1, weak=False)
    # regular disconnect of weak-able sender works fine
    sig.disconnect(receiver1, sender=sender1)

    assert len(sentinel) == 2

    del sentinel[:]
    sender2 = Sender()
    sig.connect(receiver2, sender=sender2, weak=False)

    # force sender2 to go out of scope
    del sender2
    collect_acyclic_refs()

    # no disconnect signal is fired
    assert len(sentinel) == 1

    # and everything really is disconnected
    sig.send("abc")
    assert len(sentinel) == 1


def test_empty_bucket_growth() -> None:
    def senders() -> tuple[int, int]:
        return (
            len(sig._by_sender),
            sum(len(i) for i in sig._by_sender.values()),
        )

    def receivers() -> tuple[int, int]:
        return (
            len(sig._by_receiver),
            sum(len(i) for i in sig._by_receiver.values()),
        )

    sentinel = Sentinel()
    sig = blinker.Signal()
    receiver1 = sentinel.make_receiver("receiver1")
    receiver2 = sentinel.make_receiver("receiver2")

    class Sender:
        """A weakref-able object."""

    sender = Sender()
    sig.connect(receiver1, sender=sender)
    sig.connect(receiver2, sender=sender)

    assert senders() == (1, 2)
    assert receivers() == (2, 2)

    sig.disconnect(receiver1, sender=sender)

    assert senders() == (1, 1)
    assert receivers() == (2, 1)

    sig.disconnect(receiver2, sender=sender)

    assert senders() == (1, 0)
    assert receivers() == (2, 0)

    sig._cleanup_bookkeeping()
    assert senders() == (0, 0)
    assert receivers() == (0, 0)


def test_namespace() -> None:
    ns = blinker.Namespace()
    assert not ns
    s1 = ns.signal("abc")
    assert s1 is ns.signal("abc")
    assert s1 is not ns.signal("def")
    assert "abc" in ns

    del s1
    collect_acyclic_refs()

    assert "def" in ns
    assert "abc" in ns


def test_weak_receiver() -> None:
    sentinel = []

    def received(sender: t.Any, **kw: t.Any) -> None:
        sentinel.append(kw)

    sig = blinker.Signal()

    sig.connect(received, weak=True)

    del received
    collect_acyclic_refs()

    assert not sentinel
    sig.send()
    assert not sentinel
    assert not sig.receivers
    values_are_empty_sets_(sig._by_receiver)
    values_are_empty_sets_(sig._by_sender)


def test_strong_receiver() -> None:
    sentinel = []

    def received(sender: t.Any) -> None:
        sentinel.append(sender)

    fn_id = id(received)

    sig = blinker.Signal()
    sig.connect(received, weak=False)

    del received
    collect_acyclic_refs()

    assert not sentinel
    sig.send()
    assert sentinel
    assert [id(fn) for fn in sig.receivers.values()] == [fn_id]


async def test_async_receiver() -> None:
    sentinel = []

    async def received_async(sender: t.Any) -> None:
        sentinel.append(sender)

    def received(sender: t.Any) -> None:
        sentinel.append(sender)

    def wrapper(func: c.Callable[..., t.Any]) -> c.Callable[..., None]:
        async def inner(*args: t.Any, **kwargs: t.Any) -> None:
            func(*args, **kwargs)

        return inner  # type: ignore[return-value]

    sig = blinker.Signal()
    sig.connect(received)
    sig.connect(received_async)

    await sig.send_async(_sync_wrapper=wrapper)  # type: ignore[arg-type]
    assert len(sentinel) == 2

    with pytest.raises(RuntimeError):
        sig.send()


def test_instancemethod_receiver() -> None:
    sentinel: list[t.Any] = []

    class Receiver:
        def __init__(self, bucket: list[t.Any]) -> None:
            self.bucket = bucket

        def received(self, sender: t.Any) -> None:
            self.bucket.append(sender)

    receiver = Receiver(sentinel)

    sig = blinker.Signal()
    sig.connect(receiver.received)

    assert not sentinel
    sig.send()
    assert sentinel
    del receiver
    collect_acyclic_refs()

    sig.send()
    assert len(sentinel) == 1


def test_filtered_receiver() -> None:
    sentinel = []

    def received(sender: t.Any) -> None:
        sentinel.append(sender)

    sig = blinker.Signal()

    sig.connect(received, 123)

    assert not sentinel
    sig.send()
    assert not sentinel
    sig.send(123)
    assert sentinel == [123]
    sig.send()
    assert sentinel == [123]

    sig.disconnect(received, 123)
    sig.send(123)
    assert sentinel == [123]

    sig.connect(received, 123)
    sig.send(123)
    assert sentinel == [123, 123]

    sig.disconnect(received)
    sig.send(123)
    assert sentinel == [123, 123]


def test_filtered_receiver_weakref() -> None:
    sentinel = []

    def received(sender: t.Any) -> None:
        sentinel.append(sender)

    class Object:
        pass

    obj = Object()

    sig = blinker.Signal()
    sig.connect(received, obj)

    assert not sentinel
    sig.send(obj)
    assert sentinel == [obj]
    del sentinel[:]
    del obj
    collect_acyclic_refs()

    # general index isn't cleaned up
    assert sig.receivers
    # but receiver/sender pairs are
    values_are_empty_sets_(sig._by_receiver)
    values_are_empty_sets_(sig._by_sender)


def test_decorated_receiver() -> None:
    sentinel = []

    class Object:
        pass

    obj = Object()

    sig = blinker.Signal()

    @sig.connect_via(obj)
    def receiver(sender: t.Any, **kw: t.Any) -> None:
        sentinel.append(kw)

    assert not sentinel
    sig.send()
    assert not sentinel
    sig.send(1)
    assert not sentinel
    sig.send(obj)
    assert sig.receivers

    del receiver
    collect_acyclic_refs()
    assert sig.receivers


def test_no_double_send() -> None:
    sentinel = []

    def received(sender: t.Any) -> None:
        sentinel.append(sender)

    sig = blinker.Signal()

    sig.connect(received, 123)
    sig.connect(received)

    assert not sentinel
    sig.send()
    assert sentinel == [None]
    sig.send(123)
    assert sentinel == [None, 123]
    sig.send()
    assert sentinel == [None, 123, None]


def test_has_receivers() -> None:
    def received(_: t.Any) -> None:
        return None

    sig = blinker.Signal()
    assert not sig.has_receivers_for(None)
    assert not sig.has_receivers_for(blinker.ANY)

    sig.connect(received, "xyz")
    assert not sig.has_receivers_for(None)
    assert not sig.has_receivers_for(blinker.ANY)
    assert sig.has_receivers_for("xyz")

    class Object:
        pass

    o = Object()

    sig.connect(received, o)
    assert sig.has_receivers_for(o)

    del received
    collect_acyclic_refs()

    assert not sig.has_receivers_for("xyz")
    assert list(sig.receivers_for("xyz")) == []
    assert list(sig.receivers_for(o)) == []

    sig.connect(lambda sender: None, weak=False)
    assert sig.has_receivers_for("xyz")
    assert sig.has_receivers_for(o)
    assert sig.has_receivers_for(None)
    assert sig.has_receivers_for(blinker.ANY)
    assert sig.has_receivers_for("xyz")


def test_instance_doc() -> None:
    sig = blinker.Signal(doc="x")
    assert sig.__doc__ == "x"

    sig = blinker.Signal("x")
    assert sig.__doc__ == "x"


def test_named_blinker() -> None:
    sig = blinker.NamedSignal("squiznart")
    assert "squiznart" in repr(sig)


def test_mute_signal() -> None:
    sentinel = []

    def received(sender: t.Any) -> None:
        sentinel.append(sender)

    sig = blinker.Signal()
    sig.connect(received)

    sig.send(123)
    assert 123 in sentinel

    with sig.muted():
        sig.send(456)
    assert 456 not in sentinel


def values_are_empty_sets_(dictionary: dict[t.Any, t.Any]) -> None:
    for val in dictionary.values():
        assert val == set()


def test_int_sender() -> None:
    count = 0

    def received(sender: t.Any) -> None:
        nonlocal count
        count += 1

    sig = blinker.Signal()
    sig.connect(received, sender=123456789)
    sig.send(123456789)  # Python compiler uses same instance for same literal value.
    assert count == 1
    sig.send(int("123456789"))  # Force different instance with same value.
    assert count == 2


def test_receiver_view_limits_fields() -> None:
    sentinel = Sentinel()
    sig = blinker.Signal()
    sender = object()
    audit = sentinel.make_receiver("audit")
    support = sentinel.make_receiver("support")

    sig.connect(audit, sender=sender, weak=False, view={"status", "risk"})
    sig.connect(support, sender=sender, weak=False, view={"status"})
    sig.send(sender, status="pending", risk="internal", note="secret")

    records = {key: kw for key, _, kw in sentinel}
    assert records["audit"] == {"status": "pending", "risk": "internal"}
    assert records["support"] == {"status": "pending"}


def test_receiver_view_accepts_string_and_callable() -> None:
    sentinel = Sentinel()
    sig = blinker.Signal()
    sender = object()

    single = sentinel.make_receiver("single")

    def view(sender: t.Any, **payload: t.Any) -> dict[str, t.Any]:
        return {"summary": payload["status"].upper()}

    derived = sentinel.make_receiver("derived")

    sig.connect(single, sender=sender, weak=False, view="status")
    sig.connect(derived, sender=sender, weak=False, view=view)
    sig.send(sender, status="pending", risk="internal")

    records = {key: kw for key, _, kw in sentinel}
    assert records["single"] == {"status": "pending"}
    assert records["derived"] == {"summary": "PENDING"}


def test_receiver_view_specific_sender_wins_but_calls_once() -> None:
    sig = blinker.Signal()
    internal = object()
    calls: list[tuple[t.Any, dict[str, t.Any]]] = []

    def support(sender: t.Any, **payload: t.Any) -> None:
        calls.append((sender, payload))

    sig.connect(support, weak=False, view={"status"})
    sig.connect(support, sender=internal, weak=False, view={"status", "message"})

    sig.send(internal, status="pending", message="internal")
    assert calls == [(internal, {"status": "pending", "message": "internal"})]

    del calls[:]
    other = object()
    sig.send(other, status="pending", message="internal")
    assert calls == [(other, {"status": "pending"})]


def test_receiver_view_none_sees_all_fields() -> None:
    sentinel = Sentinel()
    sig = blinker.Signal()
    receiver = sentinel.make_receiver("full")
    sig.connect(receiver, weak=False, view=None)
    sig.send(None, status="pending", risk="internal")

    assert sentinel[0][2] == {"status": "pending", "risk": "internal"}


def test_receiver_view_does_not_share_mutable_payload() -> None:
    sig = blinker.Signal()
    internal = object()
    event = {"status": "pending", "message": {"notes": ["original"]}}
    seen: list[t.Any] = []

    def audit(sender: t.Any, **payload: t.Any) -> None:
        payload["message"]["notes"].append("audit edit")

    def notify(sender: t.Any, **payload: t.Any) -> t.Any:
        seen.append(payload)
        return sender, payload["status"], list(payload["message"]["notes"])

    sig.connect(audit, sender=internal, weak=False, view=None)
    sig.connect(notify, sender=internal, weak=False, view={"status", "message"})

    sig.send(internal, **event)

    assert event["message"]["notes"] == ["original"]
    assert seen[0]["message"]["notes"] == ["original"]

    seen.clear()
    sig.send(internal, **event)
    assert event["message"]["notes"] == ["original"]
    assert seen[0]["message"]["notes"] == ["original"]


async def test_receiver_view_send_async_isolates_and_pauses() -> None:
    sig = blinker.Signal()
    internal = object()
    event = {"status": "pending", "message": {"notes": ["original"]}}
    seen: list[t.Any] = []

    async def audit(sender: t.Any, **payload: t.Any) -> None:
        await asyncio.sleep(0)
        payload["message"]["notes"].append("audit edit")

    async def notify(sender: t.Any, **payload: t.Any) -> t.Any:
        await asyncio.sleep(0)
        seen.append(payload)
        return payload["status"], list(payload["message"]["notes"])

    sig.connect(audit, sender=internal, weak=False, view=None)
    sig.connect(notify, sender=internal, weak=False, view={"status", "message"})

    await sig.send_async(internal, **event)

    assert event["message"]["notes"] == ["original"]
    assert seen[0]["message"]["notes"] == ["original"]


def test_receiver_view_send_waits_for_paused_receiver() -> None:
    sig = blinker.Signal()
    internal = object()
    event = {"status": "pending", "message": {"notes": ["original"]}}
    started = threading.Event()
    release = threading.Event()
    seen: list[t.Any] = []

    def paused(sender: t.Any, **payload: t.Any) -> None:
        started.set()
        release.wait()
        payload["message"]["notes"].append("paused edit")

    def notify(sender: t.Any, **payload: t.Any) -> t.Any:
        seen.append(payload)
        return payload["status"], list(payload["message"]["notes"])

    sig.connect(paused, sender=internal, weak=False, view=None)
    sig.connect(notify, sender=internal, weak=False, view={"status", "message"})

    worker = threading.Thread(target=sig.send, args=(internal,), kwargs=event)
    worker.start()

    try:
        assert started.wait(5)
        assert not notify_done(seen)
        assert event["message"]["notes"] == ["original"]
    finally:
        release.set()
        worker.join(5)

    assert not worker.is_alive()
    assert event["message"]["notes"] == ["original"]
    assert seen[0]["message"]["notes"] == ["original"]


def notify_done(seen: list[t.Any]) -> bool:
    return bool(seen)


def test_receiver_view_cleared_on_disconnect() -> None:
    sig = blinker.Signal()
    sender = object()
    seen: list[dict[str, t.Any]] = []

    def receiver(sender: t.Any, **payload: t.Any) -> None:
        seen.append(payload)

    sig.connect(receiver, sender=sender, weak=False, view={"status"})
    assert sig._receiver_views

    sig.disconnect(receiver, sender=sender)
    assert not sig._receiver_views

    sig.send(sender, status="pending")
    assert not seen


def test_receiver_view_cleared_with_weak_sender() -> None:
    class Sender:
        pass

    sig = blinker.Signal()
    sender = Sender()

    def receiver(sender: t.Any, **payload: t.Any) -> None:
        pass

    sig.connect(receiver, sender=sender, weak=False, view={"status"})
    assert sig._receiver_views

    del sender
    collect_acyclic_refs()
    assert not sig._receiver_views


def test_connected_to_uses_view() -> None:
    sig = blinker.Signal()
    sender = object()
    seen: list[dict[str, t.Any]] = []

    def receiver(sender: t.Any, **payload: t.Any) -> None:
        seen.append(payload)

    with sig.connected_to(receiver, sender=sender, view={"status"}):
        sig.send(sender, status="pending", risk="internal")

    assert seen == [{"status": "pending"}]
    assert not sig.receivers
    assert not sig._receiver_views
