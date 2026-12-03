from __future__ import annotations

import sys
from typing import TYPE_CHECKING

import pytest

import trio
from trio import EndOfChannel, as_safe_channel, open_memory_channel, open_quota_memory_channel

from ..testing import assert_checkpoints, wait_all_tasks_blocked

if sys.version_info < (3, 11):
    from exceptiongroup import ExceptionGroup

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator


async def test_channel() -> None:
    with pytest.raises(TypeError):
        open_memory_channel(1.0)
    with pytest.raises(ValueError, match=r"^max_buffer_size must be >= 0$"):
        open_memory_channel(-1)

    s, r = open_memory_channel[int | str | None](2)
    repr(s)  # smoke test
    repr(r)  # smoke test

    s.send_nowait(1)
    with assert_checkpoints():
        await s.send(2)
    with pytest.raises(trio.WouldBlock):
        s.send_nowait(None)

    with assert_checkpoints():
        assert await r.receive() == 1
    assert r.receive_nowait() == 2
    with pytest.raises(trio.WouldBlock):
        r.receive_nowait()

    s.send_nowait("last")
    await s.aclose()
    with pytest.raises(trio.ClosedResourceError):
        await s.send("too late")
    with pytest.raises(trio.ClosedResourceError):
        s.send_nowait("too late")
    with pytest.raises(trio.ClosedResourceError):
        s.clone()
    await s.aclose()

    assert r.receive_nowait() == "last"
    with pytest.raises(EndOfChannel):
        await r.receive()
    await r.aclose()
    with pytest.raises(trio.ClosedResourceError):
        await r.receive()
    with pytest.raises(trio.ClosedResourceError):
        r.receive_nowait()
    await r.aclose()


async def test_553(autojump_clock: trio.abc.Clock) -> None:
    s, r = open_memory_channel[str](1)
    with trio.move_on_after(10) as timeout_scope:
        await r.receive()
    assert timeout_scope.cancelled_caught
    await s.send("Test for PR #553")


async def test_channel_multiple_producers() -> None:
    async def producer(send_channel: trio.MemorySendChannel[int], i: int) -> None:
        # We close our handle when we're done with it
        async with send_channel:
            for j in range(3 * i, 3 * (i + 1)):
                await send_channel.send(j)

    send_channel, receive_channel = open_memory_channel[int](0)
    async with trio.open_nursery() as nursery:
        # We hand out clones to all the new producers, and then close the
        # original.
        async with send_channel:
            for i in range(10):
                nursery.start_soon(producer, send_channel.clone(), i)

        got = [value async for value in receive_channel]

        got.sort()
        assert got == list(range(30))


async def test_channel_multiple_consumers() -> None:
    successful_receivers = set()
    received = []

    async def consumer(receive_channel: trio.MemoryReceiveChannel[int], i: int) -> None:
        async for value in receive_channel:
            successful_receivers.add(i)
            received.append(value)

    async with trio.open_nursery() as nursery:
        send_channel, receive_channel = trio.open_memory_channel[int](1)
        async with send_channel:
            for i in range(5):
                nursery.start_soon(consumer, receive_channel, i)
            await wait_all_tasks_blocked()
            for i in range(10):
                await send_channel.send(i)

    assert successful_receivers == set(range(5))
    assert len(received) == 10
    assert set(received) == set(range(10))


async def test_close_basics() -> None:
    async def send_block(
        s: trio.MemorySendChannel[None],
        expect: type[BaseException],
    ) -> None:
        with pytest.raises(expect):
            await s.send(None)

    # closing send -> other send gets ClosedResourceError
    s, r = open_memory_channel[None](0)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(send_block, s, trio.ClosedResourceError)
        await wait_all_tasks_blocked()
        await s.aclose()

    # and it's persistent
    with pytest.raises(trio.ClosedResourceError):
        s.send_nowait(None)
    with pytest.raises(trio.ClosedResourceError):
        await s.send(None)

    # and receive gets EndOfChannel
    with pytest.raises(EndOfChannel):
        r.receive_nowait()
    with pytest.raises(EndOfChannel):
        await r.receive()

    # closing receive -> send gets BrokenResourceError
    s, r = open_memory_channel[None](0)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(send_block, s, trio.BrokenResourceError)
        await wait_all_tasks_blocked()
        await r.aclose()

    # and it's persistent
    with pytest.raises(trio.BrokenResourceError):
        s.send_nowait(None)
    with pytest.raises(trio.BrokenResourceError):
        await s.send(None)

    # closing receive -> other receive gets ClosedResourceError
    async def receive_block(r: trio.MemoryReceiveChannel[int]) -> None:
        with pytest.raises(trio.ClosedResourceError):
            await r.receive()

    _s2, r2 = open_memory_channel[int](0)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(receive_block, r2)
        await wait_all_tasks_blocked()
        await r2.aclose()

    # and it's persistent
    with pytest.raises(trio.ClosedResourceError):
        r2.receive_nowait()
    with pytest.raises(trio.ClosedResourceError):
        await r2.receive()


async def test_close_sync() -> None:
    async def send_block(
        s: trio.MemorySendChannel[None],
        expect: type[BaseException],
    ) -> None:
        with pytest.raises(expect):
            await s.send(None)

    # closing send -> other send gets ClosedResourceError
    s, r = open_memory_channel[None](0)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(send_block, s, trio.ClosedResourceError)
        await wait_all_tasks_blocked()
        s.close()

    # and it's persistent
    with pytest.raises(trio.ClosedResourceError):
        s.send_nowait(None)
    with pytest.raises(trio.ClosedResourceError):
        await s.send(None)

    # and receive gets EndOfChannel
    with pytest.raises(EndOfChannel):
        r.receive_nowait()
    with pytest.raises(EndOfChannel):
        await r.receive()

    # closing receive -> send gets BrokenResourceError
    s, r = open_memory_channel[None](0)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(send_block, s, trio.BrokenResourceError)
        await wait_all_tasks_blocked()
        r.close()

    # and it's persistent
    with pytest.raises(trio.BrokenResourceError):
        s.send_nowait(None)
    with pytest.raises(trio.BrokenResourceError):
        await s.send(None)

    # closing receive -> other receive gets ClosedResourceError
    async def receive_block(r: trio.MemoryReceiveChannel[None]) -> None:
        with pytest.raises(trio.ClosedResourceError):
            await r.receive()

    s, r = open_memory_channel[None](0)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(receive_block, r)
        await wait_all_tasks_blocked()
        r.close()

    # and it's persistent
    with pytest.raises(trio.ClosedResourceError):
        r.receive_nowait()
    with pytest.raises(trio.ClosedResourceError):
        await r.receive()


async def test_receive_channel_clone_and_close() -> None:
    s, r = open_memory_channel[None](10)

    r2 = r.clone()
    r3 = r.clone()

    s.send_nowait(None)
    await r.aclose()
    with r2:
        pass

    with pytest.raises(trio.ClosedResourceError):
        r.clone()

    with pytest.raises(trio.ClosedResourceError):
        r2.clone()

    # Can still send, r3 is still open
    s.send_nowait(None)

    await r3.aclose()

    # But now the receiver is really closed
    with pytest.raises(trio.BrokenResourceError):
        s.send_nowait(None)


async def test_close_multiple_send_handles() -> None:
    # With multiple send handles, closing one handle only wakes senders on
    # that handle, but others can continue just fine
    s1, r = open_memory_channel[str](0)
    s2 = s1.clone()

    async def send_will_close() -> None:
        with pytest.raises(trio.ClosedResourceError):
            await s1.send("nope")

    async def send_will_succeed() -> None:
        await s2.send("ok")

    async with trio.open_nursery() as nursery:
        nursery.start_soon(send_will_close)
        nursery.start_soon(send_will_succeed)
        await wait_all_tasks_blocked()
        await s1.aclose()
        assert await r.receive() == "ok"


async def test_close_multiple_receive_handles() -> None:
    # With multiple receive handles, closing one handle only wakes receivers on
    # that handle, but others can continue just fine
    s, r1 = open_memory_channel[str](0)
    r2 = r1.clone()

    async def receive_will_close() -> None:
        with pytest.raises(trio.ClosedResourceError):
            await r1.receive()

    async def receive_will_succeed() -> None:
        assert await r2.receive() == "ok"

    async with trio.open_nursery() as nursery:
        nursery.start_soon(receive_will_close)
        nursery.start_soon(receive_will_succeed)
        await wait_all_tasks_blocked()
        await r1.aclose()
        await s.send("ok")


async def test_inf_capacity() -> None:
    send, receive = open_memory_channel[int](float("inf"))

    # It's accepted, and we can send all day without blocking
    with send:
        for i in range(10):
            send.send_nowait(i)

    got = [i async for i in receive]
    assert got == list(range(10))


async def test_statistics() -> None:
    s, r = open_memory_channel[None](2)

    assert s.statistics() == r.statistics()
    stats = s.statistics()
    assert stats.current_buffer_used == 0
    assert stats.max_buffer_size == 2
    assert stats.open_send_channels == 1
    assert stats.open_receive_channels == 1
    assert stats.tasks_waiting_send == 0
    assert stats.tasks_waiting_receive == 0
    assert stats.peak_buffer_used == 0

    s.send_nowait(None)
    assert s.statistics().current_buffer_used == 1
    assert s.statistics().peak_buffer_used == 1

    s2 = s.clone()
    assert s.statistics().open_send_channels == 2
    await s.aclose()
    assert s2.statistics().open_send_channels == 1

    r2 = r.clone()
    assert s2.statistics().open_receive_channels == 2
    await r2.aclose()
    assert s2.statistics().open_receive_channels == 1

    async with trio.open_nursery() as nursery:
        s2.send_nowait(None)  # fill up the buffer
        assert s.statistics().current_buffer_used == 2
        assert s.statistics().peak_buffer_used == 2
        nursery.start_soon(s2.send, None)
        nursery.start_soon(s2.send, None)
        await wait_all_tasks_blocked()
        assert s.statistics().tasks_waiting_send == 2
        nursery.cancel_scope.cancel()
    assert s.statistics().tasks_waiting_send == 0

    # empty out the buffer again
    try:
        while True:
            r.receive_nowait()
    except trio.WouldBlock:
        pass

    # draining the buffer doesn't reset the high-water mark
    assert s.statistics().current_buffer_used == 0
    assert s.statistics().peak_buffer_used == 2

    async with trio.open_nursery() as nursery:
        nursery.start_soon(r.receive)
        await wait_all_tasks_blocked()
        assert s.statistics().tasks_waiting_receive == 1
        nursery.cancel_scope.cancel()
    assert s.statistics().tasks_waiting_receive == 0


async def test_channel_fairness() -> None:
    # We can remove an item we just sent, and send an item back in after, if
    # no-one else is waiting.
    s, r = open_memory_channel[int | None](1)
    s.send_nowait(1)
    assert r.receive_nowait() == 1
    s.send_nowait(2)
    assert r.receive_nowait() == 2

    # But if someone else is waiting to receive, then they "own" the item we
    # send, so we can't receive it (even though we run first):

    result: int | None = None

    async def do_receive(r: trio.MemoryReceiveChannel[int | None]) -> None:
        nonlocal result
        result = await r.receive()

    async with trio.open_nursery() as nursery:
        nursery.start_soon(do_receive, r)
        await wait_all_tasks_blocked()
        s.send_nowait(2)
        with pytest.raises(trio.WouldBlock):
            r.receive_nowait()
    assert result == 2

    # And the analogous situation for send: if we free up a space, we can't
    # immediately send something in it if someone is already waiting to do
    # that
    s, r = open_memory_channel[int | None](1)
    s.send_nowait(1)
    with pytest.raises(trio.WouldBlock):
        s.send_nowait(None)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(s.send, 2)
        await wait_all_tasks_blocked()
        assert r.receive_nowait() == 1
        with pytest.raises(trio.WouldBlock):
            s.send_nowait(3)
        assert (await r.receive()) == 2


async def test_unbuffered() -> None:
    s, r = open_memory_channel[int](0)
    with pytest.raises(trio.WouldBlock):
        r.receive_nowait()
    with pytest.raises(trio.WouldBlock):
        s.send_nowait(1)

    async def do_send(s: trio.MemorySendChannel[int], v: int) -> None:
        with assert_checkpoints():
            await s.send(v)

    async with trio.open_nursery() as nursery:
        nursery.start_soon(do_send, s, 1)
        with assert_checkpoints():
            assert await r.receive() == 1
    with pytest.raises(trio.WouldBlock):
        r.receive_nowait()


async def test_as_safe_channel_exhaust() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[int]:
        yield 1

    async with agen() as recv_chan:
        async for x in recv_chan:
            assert x == 1


async def test_as_safe_channel_broken_resource() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[int]:
        yield 1
        yield 2  # pragma: no cover

    async with agen() as recv_chan:
        assert await recv_chan.__anext__() == 1

        # close the receiving channel
        await recv_chan.aclose()

        # trying to get the next element errors
        with pytest.raises(trio.ClosedResourceError):
            await recv_chan.__anext__()

        # but we don't get an error on exit of the cm


async def test_as_safe_channel_cancelled() -> None:
    with trio.CancelScope() as cs:

        @as_safe_channel
        async def agen() -> AsyncGenerator[None]:  # pragma: no cover
            raise AssertionError(
                "cancel before consumption means generator should not be iterated"
            )
            yield  # indicate that we're an iterator

        async with agen():
            cs.cancel()


async def test_as_safe_channel_no_race() -> None:
    # this previously led to a race condition due to
    # https://github.com/python-trio/trio/issues/1559
    @as_safe_channel
    async def agen() -> AsyncGenerator[int]:
        yield 1
        raise ValueError("oae")

    with pytest.raises(ValueError, match=r"^oae$"):
        async with agen() as recv_chan:
            async for x in recv_chan:
                assert x == 1


async def test_as_safe_channel_buffer_size_too_small(
    autojump_clock: trio.testing.MockClock,
) -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[int]:
        yield 1
        raise AssertionError(
            "buffer size 0 means we shouldn't be asked for another value"
        )  # pragma: no cover

    with trio.move_on_after(5):
        async with agen() as recv_chan:
            async for x in recv_chan:  # pragma: no branch
                assert x == 1
                await trio.sleep_forever()


async def test_as_safe_channel_no_interleave() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[int]:
        yield 1
        raise AssertionError  # pragma: no cover

    async with agen() as recv_chan:
        assert await recv_chan.__anext__() == 1
        await trio.lowlevel.checkpoint()


async def test_as_safe_channel_genexit_finally() -> None:
    @as_safe_channel
    async def agen(events: list[str]) -> AsyncGenerator[int]:
        try:
            yield 1
        except BaseException as e:
            events.append(repr(e))
            raise
        finally:
            events.append("finally")
            raise ValueError("agen")

    events: list[str] = []
    with pytest.RaisesGroup(
        pytest.RaisesExc(ValueError, match="^agen$"),
        pytest.RaisesExc(TypeError, match="^iterator$"),
    ) as g:
        async with agen(events) as recv_chan:
            async for i in recv_chan:  # pragma: no branch
                assert i == 1
                raise TypeError("iterator")

    if sys.version_info >= (3, 11):
        assert g.value.__notes__ == [
            "Encountered exception during cleanup of generator object, as "
            "well as exception in the contextmanager body - unable to unwrap."
        ]

    assert events == ["GeneratorExit()", "finally"]


async def test_as_safe_channel_nested_loop() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[int]:
        for i in range(2):
            yield i

    ii = 0
    async with agen() as recv_chan1:
        async for i in recv_chan1:
            async with agen() as recv_chan:
                jj = 0
                async for j in recv_chan:
                    assert (i, j) == (ii, jj)
                    jj += 1
            ii += 1


async def test_as_safe_channel_doesnt_leak_cancellation() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[None]:
        yield
        with trio.CancelScope() as cscope:
            cscope.cancel()
            yield

    with pytest.raises(AssertionError):
        async with agen() as recv_chan:
            async for _ in recv_chan:
                pass
        raise AssertionError("should be reachable")


async def test_as_safe_channel_dont_unwrap_user_exceptiongroup() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[None]:
        raise NotImplementedError("not entered")
        yield  # pragma: no cover

    with pytest.RaisesGroup(pytest.RaisesExc(ValueError, match="bar"), match="foo"):
        async with agen() as _:
            raise ExceptionGroup("foo", [ValueError("bar")])


async def test_as_safe_channel_multiple_receiver() -> None:
    event = trio.Event()

    @as_safe_channel
    async def agen() -> AsyncGenerator[int]:
        await event.wait()
        yield 0
        yield 1

    async def handle_value(
        recv_chan: trio.abc.ReceiveChannel[int],
        value: int,
        task_status: trio.TaskStatus,
    ) -> None:
        task_status.started()
        assert await recv_chan.receive() == value

    async with agen() as recv_chan:
        async with trio.open_nursery() as nursery:
            await nursery.start(handle_value, recv_chan, 0)
            await nursery.start(handle_value, recv_chan, 1)
            event.set()


async def test_as_safe_channel_multi_cancel() -> None:
    @as_safe_channel
    async def agen(events: list[str]) -> AsyncGenerator[None]:
        try:
            yield
        finally:
            # this will give a warning of ASYNC120, although it's not technically a
            # problem of swallowing existing exceptions
            try:
                await trio.lowlevel.checkpoint()
            except trio.Cancelled:
                events.append("agen cancel")
                raise

    events: list[str] = []
    with trio.CancelScope() as cs:
        with pytest.raises(trio.Cancelled):
            async with agen(events) as recv_chan:
                async for _ in recv_chan:  # pragma: no branch
                    cs.cancel()
                    try:
                        await trio.lowlevel.checkpoint()
                    except trio.Cancelled:
                        events.append("body cancel")
                        raise
    assert events == ["body cancel", "agen cancel"]


async def test_as_safe_channel_genexit_exception_group() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[None]:
        try:
            async with trio.open_nursery():
                yield
        except BaseException as e:
            assert pytest.RaisesGroup(GeneratorExit).matches(e)  # noqa: PT017
            raise

    async with agen() as g:
        async for _ in g:
            break


async def test_as_safe_channel_does_not_suppress_nested_genexit() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[None]:
        yield

    with pytest.RaisesGroup(GeneratorExit):
        async with agen() as g, trio.open_nursery():
            await g.receive()  # this is for coverage reasons
            raise GeneratorExit


async def test_as_safe_channel_genexit_filter() -> None:
    async def wait_then_raise() -> None:
        try:
            await trio.sleep_forever()
        except trio.Cancelled:
            raise ValueError from None

    @as_safe_channel
    async def agen() -> AsyncGenerator[None]:
        async with trio.open_nursery() as nursery:
            nursery.start_soon(wait_then_raise)
            yield

    with pytest.RaisesGroup(ValueError):
        async with agen() as g:
            async for _ in g:
                break


async def test_as_safe_channel_swallowing_extra_exceptions() -> None:
    async def wait_then_raise(ex: type[BaseException]) -> None:
        try:
            await trio.sleep_forever()
        except trio.Cancelled:
            raise ex from None

    @as_safe_channel
    async def agen(ex: type[BaseException]) -> AsyncGenerator[None]:
        async with trio.open_nursery() as nursery:
            nursery.start_soon(wait_then_raise, ex)
            nursery.start_soon(wait_then_raise, GeneratorExit)
            yield

    with pytest.RaisesGroup(AssertionError):
        async with agen(GeneratorExit) as g:
            async for _ in g:
                break

    with pytest.RaisesGroup(ValueError, AssertionError):
        async with agen(ValueError) as g:
            async for _ in g:
                break


async def test_as_safe_channel_close_between_iteration() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[None]:
        while True:
            yield

    async with agen() as chan, trio.open_nursery() as nursery:

        async def close_channel() -> None:
            await trio.lowlevel.checkpoint()
            await chan.aclose()

        nursery.start_soon(close_channel)
        with pytest.raises(trio.ClosedResourceError):
            async for _ in chan:
                pass


async def test_as_safe_channel_close_before_iteration() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[None]:
        raise AssertionError("should be unreachable")  # pragma: no cover
        yield  # pragma: no cover

    async with agen() as chan:
        await chan.aclose()
        with pytest.raises(trio.ClosedResourceError):
            await chan.receive()


async def test_as_safe_channel_close_during_iteration() -> None:
    @as_safe_channel
    async def agen() -> AsyncGenerator[None]:
        yield
        await chan.aclose()
        while True:
            yield

    async with agen() as chan:
        with pytest.raises(trio.ClosedResourceError):
            async for _ in chan:
                pass

        # This is necessary to ensure that `chan` has been sent
        # to. Otherwise, this test sometimes passes on a broken
        # version of trio.
        await trio.testing.wait_all_tasks_blocked()


# ---------------------------------------------------------------------------
# SendQuota / open_quota_memory_channel
# ---------------------------------------------------------------------------


async def test_send_quota_validation() -> None:
    with pytest.raises(TypeError):
        trio.SendQuota(1.0)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"^max_blocking_sends must be >= 1$"):
        trio.SendQuota(0)

    with pytest.raises(TypeError):
        trio.open_quota_memory_channel[int](1, "not a quota")  # type: ignore[arg-type]


async def test_send_quota_fast_path_does_not_consume_slots() -> None:
    quota = trio.SendQuota(1)
    send, recv = open_quota_memory_channel[int](5, quota)
    # Buffered sends go through without ever touching the quota.
    for value in range(5):
        send.send_nowait(value)
    stats = quota.statistics()
    assert stats.blocked_sends == 0
    assert stats.tasks_waiting_quota == 0
    assert stats.completed_sends == 0
    assert [recv.receive_nowait() for _ in range(5)] == list(range(5))


async def test_send_quota_caps_blocking_senders_and_is_fifo() -> None:
    quota = trio.SendQuota(1)
    send, recv = trio.open_quota_memory_channel[int](0, quota)
    second = send.clone()
    entered: list[str] = []

    async def blocking_send(
        name: str,
        handle: trio.QuotaMemorySendChannel[int],
        value: int,
    ) -> None:
        await handle.send(value)
        entered.append(name)

    async with trio.open_nursery() as nursery:
        nursery.start_soon(blocking_send, "first", send, 1)
        await wait_all_tasks_blocked()
        assert quota.statistics().blocked_sends == 1

        # The second sender must queue on the quota, never reaching the channel.
        nursery.start_soon(blocking_send, "second", second, 2)
        await wait_all_tasks_blocked()
        q = quota.statistics()
        assert q.blocked_sends == 1
        assert q.tasks_waiting_quota == 1
        assert send.statistics().tasks_waiting_send == 1

        # Completing the first handoff frees the slot and promotes the waiter.
        assert await recv.receive() == 1
        await wait_all_tasks_blocked()
        assert entered == ["first"]
        assert quota.statistics().blocked_sends == 1
        assert quota.statistics().tasks_waiting_quota == 0
        assert quota.statistics().completed_sends == 1

        assert await recv.receive() == 2
        await wait_all_tasks_blocked()
        assert entered == ["first", "second"]
        assert quota.statistics().completed_sends == 2
        assert quota.statistics().blocked_sends == 0


async def test_send_quota_cancelling_holder_frees_only_its_slot() -> None:
    quota = trio.SendQuota(1)
    send, recv = trio.open_quota_memory_channel[int](0, quota)
    holder = send.clone()
    waiter = send.clone()

    async def scoped_send(
        scope: trio.CancelScope,
        handle: trio.QuotaMemorySendChannel[int],
        value: int,
        outcome: dict[str, str],
        name: str,
    ) -> None:
        with scope:
            try:
                await handle.send(value)
            except trio.Cancelled:
                outcome[name] = "cancelled"
                raise
            else:
                outcome[name] = "sent"

    holder_scope = trio.CancelScope()
    waiter_scope = trio.CancelScope()
    outcome: dict[str, str] = {}
    async with trio.open_nursery() as nursery:
        nursery.start_soon(scoped_send, holder_scope, holder, 1, outcome, "holder")
        await wait_all_tasks_blocked()
        nursery.start_soon(scoped_send, waiter_scope, waiter, 2, outcome, "waiter")
        await wait_all_tasks_blocked()
        assert quota.statistics().blocked_sends == 1
        assert quota.statistics().tasks_waiting_quota == 1

        holder_scope.cancel()
        # The holder's slot is released and the waiter is promoted into it.
        while quota.statistics().aborted_sends != 1:
            await wait_all_tasks_blocked()
        assert outcome["holder"] == "cancelled"
        q = quota.statistics()
        assert q.blocked_sends == 1
        assert q.tasks_waiting_quota == 0
        assert q.aborted_sends == 1

        # The promoted waiter now completes normally and preserves FIFO data.
        assert await recv.receive() == 2
        await wait_all_tasks_blocked()
        assert outcome["waiter"] == "sent"
        assert quota.statistics().completed_sends == 1
        nursery.cancel_scope.cancel()


async def test_send_quota_cancelling_waiter_holds_no_slot() -> None:
    quota = trio.SendQuota(1)
    send, _recv = trio.open_quota_memory_channel[int](0, quota)
    holder = send.clone()
    waiter = send.clone()
    holder_scope = trio.CancelScope()
    waiter_scope = trio.CancelScope()

    async def scoped_send(
        scope: trio.CancelScope,
        handle: trio.QuotaMemorySendChannel[int],
    ) -> None:
        with scope:
            await handle.send(0)

    async with trio.open_nursery() as nursery:
        nursery.start_soon(scoped_send, holder_scope, holder)
        await wait_all_tasks_blocked()
        nursery.start_soon(scoped_send, waiter_scope, waiter)
        await wait_all_tasks_blocked()
        before = quota.statistics()
        assert before.blocked_sends == 1 and before.tasks_waiting_quota == 1

        waiter_scope.cancel()
        await wait_all_tasks_blocked()
        after = quota.statistics()
        # A pure quota waiter never held a slot: nothing is released or counted.
        assert after.blocked_sends == 1
        assert after.tasks_waiting_quota == 0
        assert after.aborted_sends == 0
        assert after.completed_sends == 0
        nursery.cancel_scope.cancel()


async def test_send_quota_clone_close_evicts_only_its_waiters() -> None:
    quota = trio.SendQuota(1)
    send, recv = trio.open_quota_memory_channel[int](1, quota)
    holder = send.clone()  # will own the single slot
    victim = send.clone()  # will wait on the quota, then be closed
    survivor = send.clone()  # another group clone that must keep working
    send.send_nowait(99)  # fill the buffer; no slot used
    result: dict[str, str] = {}

    async def track(
        handle: trio.QuotaMemorySendChannel[int],
        name: str,
        value: int,
    ) -> None:
        try:
            await handle.send(value)
        except trio.ClosedResourceError:
            result[name] = "closed"
        except trio.Cancelled:
            result[name] = "cancelled"
            raise
        else:
            result[name] = "sent"

    async with trio.open_nursery() as nursery:
        nursery.start_soon(track, holder, "holder", 1)
        await wait_all_tasks_blocked()
        nursery.start_soon(track, victim, "victim", 2)
        await wait_all_tasks_blocked()
        assert quota.statistics().tasks_waiting_quota == 1

        victim.close()
        while "victim" not in result:
            await wait_all_tasks_blocked()
        assert result["victim"] == "closed"
        assert quota.statistics().tasks_waiting_quota == 0
        # The holder on a different clone is untouched and still parked.
        assert quota.statistics().blocked_sends == 1
        assert "holder" not in result

        # Buffered data survives; the survivor clone can still send afterwards.
        assert recv.receive_nowait() == 99
        nursery.start_soon(track, survivor, "survivor", 3)
        await wait_all_tasks_blocked()
        # Draining the holder first, then the survivor, in channel FIFO order.
        assert await recv.receive() == 1
        assert await recv.receive() == 3
        await wait_all_tasks_blocked()
        assert result == {
            "victim": "closed",
            "holder": "sent",
            "survivor": "sent",
        }


async def test_send_quota_groups_are_independent() -> None:
    quota_a = trio.SendQuota(1)
    quota_b = trio.SendQuota(2)
    send_a, recv = trio.open_quota_memory_channel[int](0, quota_a)
    # Second independent group wraps another handle of the same channel.
    send_b = trio.QuotaMemorySendChannel._create(
        send_a._send_channel.clone(),
        quota_b,
    )

    async def send_value(handle: trio.QuotaMemorySendChannel[int], value: int) -> None:
        await handle.send(value)

    async with trio.open_nursery() as nursery:
        # Group A can block one sender; group B independently allows two.
        nursery.start_soon(send_value, send_a, 1)
        nursery.start_soon(send_value, send_b, 2)
        nursery.start_soon(send_value, send_b.clone(), 3)
        await wait_all_tasks_blocked()
        assert quota_a.statistics().blocked_sends == 1
        assert quota_b.statistics().blocked_sends == 2
        assert recv.statistics().tasks_waiting_send == 3

        # A fourth sender in B queues on B's quota, while A is unaffected.
        extra_b = send_b.clone()
        nursery.start_soon(send_value, extra_b, 4)
        await wait_all_tasks_blocked()
        assert quota_b.statistics().tasks_waiting_quota == 1
        assert quota_a.statistics().tasks_waiting_quota == 0
        nursery.cancel_scope.cancel()


async def test_send_quota_clone_shares_budget_but_close_is_local() -> None:
    quota = trio.SendQuota(1)
    send, recv = trio.open_quota_memory_channel[int](0, quota)
    clone = send.clone()
    assert send.quota_statistics() is not clone.quota_statistics()  # snapshots
    assert send.quota_statistics().max_blocking_sends == 1
    assert send.statistics().open_send_channels == 2

    # Closing one clone closes its own underlying handle, but the other
    # clone keeps its own handle and stays fully functional.
    clone.close()
    with pytest.raises(trio.ClosedResourceError):
        clone.send_nowait(1)
    with pytest.raises(trio.ClosedResourceError):
        clone.clone()
    assert send.statistics().open_send_channels == 1

    async with trio.open_nursery() as nursery:
        nursery.start_soon(send.send, 7)
        await wait_all_tasks_blocked()
        assert quota.statistics().blocked_sends == 1
        assert await recv.receive() == 7
    assert quota.statistics().blocked_sends == 0
    assert quota.statistics().completed_sends == 1

    # Closing the last clone closes the final handle, shutting the channel.
    send.close()
    assert send.statistics().open_send_channels == 0
    with pytest.raises(EndOfChannel):
        await recv.receive()


async def test_send_quota_concurrent_senders_on_one_clone() -> None:
    quota = trio.SendQuota(2)
    send, recv = trio.open_quota_memory_channel[int](0, quota)
    total = 5

    async def producer(value: int) -> None:
        await send.send(value)

    async with trio.open_nursery() as nursery:
        for value in range(total):
            nursery.start_soon(producer, value)
        await wait_all_tasks_blocked()
        # Only the quota's budget may be blocked on the channel at once.
        assert quota.statistics().blocked_sends == 2
        assert quota.statistics().tasks_waiting_quota == total - 2
        got = [await recv.receive() for _ in range(total)]
        await wait_all_tasks_blocked()

    assert sorted(got) == list(range(total))
    final = quota.statistics()
    assert final.blocked_sends == 0
    assert final.tasks_waiting_quota == 0
    assert final.completed_sends == total
