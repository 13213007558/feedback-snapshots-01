from __future__ import annotations

import asyncio
import gc
import inspect
import logging
import threading
import time
import weakref
from threading import Event, Thread, get_ident
from unittest import mock

import pytest

from dramatiq import actor, threading
from dramatiq.asyncio import (
    EventLoopThread,
    JobState,
    async_to_sync,
    get_event_loop_thread,
    set_event_loop_thread,
)
from dramatiq.broker import MessageProxy
from dramatiq.brokers.stub import StubBroker
from dramatiq.logging import get_logger
from dramatiq.middleware import CurrentMessage
from dramatiq.middleware.asyncio import AsyncIO

from ..common import worker


@pytest.fixture
def started_thread():
    thread = EventLoopThread(logger=get_logger(__name__))
    thread.start()
    set_event_loop_thread(thread)
    yield thread
    thread.stop()
    set_event_loop_thread(None)


@pytest.fixture
def supervised_thread():
    thread = EventLoopThread(
        logger=get_logger(__name__),
        supervisor_interval=0.05,
        cancel_grace_period=0.5,
        monitor_interval=0.05,
    )
    thread.start()
    set_event_loop_thread(thread)
    yield thread
    thread.stop()
    set_event_loop_thread(None)


def test_event_loop_thread_start():
    thread = EventLoopThread(logger=get_logger(__name__))
    try:
        thread.start(timeout=1.0)
        assert isinstance(thread.loop, asyncio.BaseEventLoop)
        assert thread.loop.is_running()
    finally:
        thread.stop()
        thread.join()


def test_event_loop_thread_start_timeout():
    thread = EventLoopThread(logger=get_logger(__name__))
    loop_mock = mock.Mock()
    # Store the original thread loop and replace it with a mock.
    original_loop = thread.loop
    thread.loop = loop_mock
    with pytest.raises(RuntimeError, match="Event loop failed to start"):
        thread.start(timeout=0.1)
    # Close the original event loop to prevent a ResourceWarning.
    original_loop.close()


def test_event_loop_thread_run_coroutine(started_thread: EventLoopThread):
    result = {}

    async def get_thread_id():
        return get_ident()

    result = started_thread.run_coroutine(get_thread_id())

    # the coroutine executed in the event loop thread
    assert result == started_thread.ident


def test_event_loop_thread_run_coroutine_exception(started_thread: EventLoopThread):
    async def raise_actual_error():
        raise TypeError("bla")

    async def raise_error():
        await raise_actual_error()

    coro = raise_error()

    with pytest.raises(TypeError, match="bla") as e:
        started_thread.run_coroutine(coro)

    # the error has the correct traceback
    assert e.traceback[-2].name == "raise_error"
    assert e.traceback[-1].name == "raise_actual_error"


def test_event_loop_thread_run_coroutine_timeout_exception(started_thread: EventLoopThread):
    """Test that TimeoutError in coroutine doesn't lead to infinite loop.

    Regression test for https://github.com/Bogdanp/dramatiq/issues/791
    """

    async def raise_actual_error():
        raise TimeoutError("something took too long")

    async def raise_error():
        await raise_actual_error()

    coro = raise_error()

    with pytest.raises(TimeoutError, match="something took too long"):
        started_thread.run_coroutine(coro)


@pytest.mark.skipif(
    threading.current_platform not in threading.supported_platforms,
    reason="Threading not supported on this platform.",
)
@pytest.mark.skipif(threading.is_gevent_active(), reason="Thread exceptions not supported with gevent.")
def test_event_loop_thread_run_coroutine_interrupted(started_thread: EventLoopThread):
    """Test that when EventLoopThread.run_coroutine() is interrupted,
    the coroutine cleanup is allowed to run.

    Note: in this test the main test thread calls EventLoopThread.run_coroutine()
    AND is interrupted with a threading.Interrupt exception.
    This simulates how the Worker threads call EventLoopThread.run_coroutine()
    and are interrupted by TimeLimit/Shutdown middleware.
    """
    side_effect_target = {"cleanup": False}
    ready_for_interrupt = Event()

    # Set up a thread to interrupt the "worker thread" (i.e. the main test thread)
    # This simulates TimeLimit/Shutdown middleware.
    def interrupter(*, worker_thread_id: int):
        ready_for_interrupt.wait()
        threading.raise_thread_exception(worker_thread_id, threading.Interrupt)

    test_thread_id = get_ident()
    interrupter_thread = Thread(target=interrupter, kwargs={"worker_thread_id": test_thread_id})
    interrupter_thread.start()

    # This will be canceled when the interrupt happens.
    # This cleanup code in the 'finally' block should run.
    async def sleeper():
        try:
            ready_for_interrupt.set()
            while True:
                await asyncio.sleep(0.01)
        finally:
            await asyncio.sleep(0.01)
            side_effect_target["cleanup"] = True

    with pytest.raises(threading.Interrupt):
        started_thread.run_coroutine(sleeper())

    # The Interrupt propagates promptly; the coroutine's cleanup runs
    # asynchronously on the event loop, so wait for it rather than
    # assuming it has already completed on a loaded machine.
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not side_effect_target["cleanup"]:
        time.sleep(0.02)

    # Assert cleanup code was run
    assert side_effect_target["cleanup"]

    # ensure interrupter thread has finished.
    interrupter_thread.join(timeout=1)
    assert not interrupter_thread.is_alive()


@mock.patch("dramatiq.middleware.asyncio.EventLoopThread")
def test_async_middleware_before_worker_boot(EventLoopThreadMock):
    middleware = AsyncIO()
    try:
        middleware.before_worker_boot(None, None)
        assert get_event_loop_thread() is EventLoopThreadMock.return_value
    finally:
        set_event_loop_thread(None)


def test_async_middleware_after_worker_shutdown():
    middleware = AsyncIO()
    event_loop_thread = mock.Mock()
    set_event_loop_thread(event_loop_thread)
    try:
        middleware.after_worker_shutdown(None, None)
        assert get_event_loop_thread() is None
    finally:
        set_event_loop_thread(None)


@mock.patch("dramatiq.asyncio.get_event_loop_thread")
def test_async_to_sync(get_event_loop_thread_mocked):
    mock_async_function = mock.Mock()
    thread = get_event_loop_thread_mocked()
    set_event_loop_thread(thread)

    # Check that a callable sync function is returned.
    fn = async_to_sync(mock_async_function)
    assert callable(fn) and inspect.isfunction(fn) and not inspect.iscoroutinefunction(fn)

    # Call the sync function
    actual = fn(2, foo="bar")
    try:
        # Check that the (kw)args were passed through to the async function.
        mock_async_function.assert_called_once_with(2, foo="bar")

        # Check that run_coroutine was called once with return value from async function
        thread.run_coroutine.assert_called_once_with(mock_async_function.return_value)
        assert actual is thread.run_coroutine.return_value

    finally:
        set_event_loop_thread(None)


async def async_fn(value: int = 2) -> int:
    return value + 1


def test_async_to_sync_with_actual_thread(started_thread):
    assert async_to_sync(async_fn)(2) == 3


def test_async_to_sync_no_thread():
    with pytest.raises(RuntimeError):
        async_to_sync(async_fn)(2)


def test_anyio_currrent_message_middleware_exposes_the_current_message(stub_broker):
    # Given that I have a CurrentMessage middleware
    stub_broker.add_middleware(AsyncIO())
    stub_broker.add_middleware(CurrentMessage())

    with worker(stub_broker, worker_timeout=100, worker_threads=1):
        # And an actor that accesses the current message
        sent_messages = []
        received_messages = []

        @actor
        async def accessor(x):
            message_proxy = CurrentMessage.get_current_message()
            received_messages.append(message_proxy._message)

        # When I send it a couple messages
        sent_messages.append(accessor.send(1))
        sent_messages.append(accessor.send(2))

        # And wait for it to finish its work
        stub_broker.join(accessor.queue_name)

        # Then the sent messages and the received messages should be the same
        assert sorted(sent_messages) == sorted(received_messages)

        # When I try to access the current message from a non-worker thread
        # Then I should get back None
        assert CurrentMessage.get_current_message() is None


def test_exception_from_async_actor_doesnt_leak(
    stub_broker: StubBroker,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test that an Exception raised from an async Actor doesn't leak.

    Specifically, test that the Exception is not caught in a reference cycle,
    which would prevent it from being promptly destroyed/deallocated.

    An Exception caught in a reference cycle should still be eventually destroyed
    when the cyclic garbage collector runs (See https://docs.python.org/3/library/gc.html),
    but relying on this is not ideal since memory will be held for longer than needed.

    How does an Exception get caught in a reference cycle?
    This typically happens because the Exception has a Traceback object, which holds a
    reference to each Frame in the stack, which hold references to the local variables
    in each Frame.
    So if any local variable in any Frame references the Exception,
    this creates a reference cycle.
    """

    # Add AsyncIO middleware being tested
    stub_broker.add_middleware(AsyncIO())

    # Disable log capturing to prevent pytest from holding exception references
    # via captured LogRecord.exc_info
    caplog.set_level(logging.CRITICAL)

    # Keep a weakref to each CustomError object created
    weak_refs: list[weakref.ref[CustomError]] = []

    # Custom Error class for this test
    class CustomError(Exception):
        def __init__(self, *args) -> None:
            super().__init__(*args)
            weak_refs.append(weakref.ref(self))

    # Actor that will raise exception and fail and retry once.
    @actor(max_retries=1, max_backoff=1)
    async def failing_actor():
        raise CustomError()

    try:
        # Disable cyclic GC during the test so that Exceptions caught in reference cycles
        # definitely WON'T be collected / deallocated.
        gc.disable()

        with (
            # Reinstate regular clear_exeption() method
            # so exceptions are not caught in reference cycles.
            mock.patch(
                "dramatiq.brokers.stub._StubMessageProxy.clear_exception",
                new=MessageProxy.clear_exception,
            ),
            worker(stub_broker, worker_timeout=10, worker_threads=1) as stub_worker,
        ):
            # Run async actor that will raise an Exception
            failing_actor.send()
            stub_broker.join(failing_actor.queue_name, fail_fast=False)
            stub_worker.join()

        # Check expected number of exception were collected (first run + 1 retry)
        assert len(weak_refs) == 2
        # Check that all CustomErrors raised were deallocated.
        # Because the cyclic Garbage collector is disabled (gc.disable()),
        # ff the error is deallocated, it means it must NOT be in any reference cycles.
        for i, weak_ref in enumerate(weak_refs):
            assert weak_ref() is None, f"CustomError object #{i} still alive"

    finally:
        # Re-enable GC after test is finished.
        gc.enable()


def _start_interrupted_worker(event_loop_thread, coro_factory):
    """Run ``coro_factory`` on a worker thread that gets Interrupt-ed.

    Returns the thread and an event the coroutine sets once it is
    running and ready to be interrupted.
    """
    ready = Event()
    worker_errors = []

    def worker():
        try:
            event_loop_thread.run_coroutine(coro_factory(ready))
        except BaseException as exc:  # noqa: B036
            worker_errors.append(exc)

    thread = Thread(target=worker)
    thread.start()
    return thread, ready, worker_errors


def _interrupt(thread):
    threading.raise_thread_exception(thread.ident, threading.Interrupt)


def _wait_for_loop_to_drain(event_loop_thread, timeout=15.0):
    """Wait until no task (including detached ones) remains on the loop."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not asyncio.all_tasks(event_loop_thread.loop):
            return
        time.sleep(0.05)
    assert asyncio.all_tasks(event_loop_thread.loop) == set()


def _wait_until(predicate, timeout=15.0, interval=0.05):
    """Poll ``predicate`` until it is true or the timeout elapses."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


@pytest.mark.skipif(
    threading.current_platform not in threading.supported_platforms,
    reason="Threading not supported on this platform.",
)
@pytest.mark.skipif(threading.is_gevent_active(), reason="Thread exceptions not supported with gevent.")
def test_interrupted_job_is_drained_from_event_loop(supervised_thread: EventLoopThread):
    """A job whose coroutine swallows CancelledError must still be
    reaped: after the grace period it leaves the tracked registry and
    stops counting as active work, all without restarting the process.
    """

    async def stubborn(ready):
        # Ignore cancellation for longer than the 0.5s grace period so
        # abandonment triggers regardless of machine speed.
        ready.set()
        swallow_until = time.monotonic() + 1.0
        while True:
            try:
                await asyncio.sleep(0.01)
            except asyncio.CancelledError:
                if time.monotonic() >= swallow_until:
                    raise

    worker_thread, ready, worker_errors = _start_interrupted_worker(supervised_thread, stubborn)
    assert ready.wait(timeout=2.0)
    assert len(supervised_thread.jobs()) == 1

    _interrupt(worker_thread)
    worker_thread.join(timeout=5.0)
    assert not worker_thread.is_alive()
    assert isinstance(worker_errors[0], threading.Interrupt)

    # The supervisor abandons the stubborn job and unblocks the loop.
    assert _wait_until(lambda: supervised_thread.jobs() == [])
    assert supervised_thread.loop_stats()["active_job_count"] == 0

    history = [event for _, _, event in supervised_thread.event_history()]
    assert "interrupted" in history
    assert "cancel_requested" in history
    assert "abandoned_after_grace_period" in history


@pytest.mark.skipif(
    threading.current_platform not in threading.supported_platforms,
    reason="Threading not supported on this platform.",
)
@pytest.mark.skipif(threading.is_gevent_active(), reason="Thread exceptions not supported with gevent.")
def test_batch_cancel_returns_loop_to_idle(supervised_thread: EventLoopThread):
    """After a batch cancellation, monitor wakeups return to the idle
    baseline and later healthy jobs still record terminal states.
    """

    async def cancellable(ready):
        # Well-behaved coroutine that performs cleanup on cancellation,
        # so every task deterministically drains once cancelled.
        ready.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.01)

    # Record the idle wakeup baseline on this same event loop/thread.
    supervised_thread.loop_stats()
    time.sleep(0.3)
    baseline_wakeups = supervised_thread.loop_stats()["wakeups"]

    worker_threads = []
    readies = []
    for _ in range(4):
        worker_thread, ready, _ = _start_interrupted_worker(supervised_thread, cancellable)
        worker_threads.append(worker_thread)
        readies.append(ready)
    for ready in readies:
        assert ready.wait(timeout=2.0)

    for worker_thread in worker_threads:
        _interrupt(worker_thread)
    for worker_thread in worker_threads:
        worker_thread.join(timeout=10.0)

    # All cancelled jobs finish their cleanup and leave the loop.
    _wait_for_loop_to_drain(supervised_thread)
    assert supervised_thread.jobs() == []

    # Idle loop: the monitor wakeup rate returns to the baseline.
    supervised_thread.loop_stats()
    time.sleep(0.3)
    stats = supervised_thread.loop_stats()
    assert stats["active_job_count"] == 0
    # Allow generous scheduling slack on loaded CI machines.
    assert stats["wakeups"] <= baseline_wakeups + 6

    # Healthy jobs afterwards run normally and keep full terminal state.
    async def healthy():
        await asyncio.sleep(0.001)
        return "ok"

    for _ in range(10):
        assert supervised_thread.run_coroutine(healthy()) == "ok"

    completed = [event for _, _, event in supervised_thread.event_history() if event == "completed"]
    assert len(completed) == 10
    assert asyncio.all_tasks(supervised_thread.loop) == set()


def test_healthy_job_records_full_lifecycle(supervised_thread: EventLoopThread):
    async def successful():
        await asyncio.sleep(0.001)
        return 42

    assert supervised_thread.run_coroutine(successful()) == 42

    history = supervised_thread.event_history()
    kinds = [event for _, _, event in history]
    assert kinds == ["registered", "scheduled", "completed"]
    assert supervised_thread.jobs() == []


def test_failed_job_records_failed_terminal_state(supervised_thread: EventLoopThread):
    async def failing():
        await asyncio.sleep(0.001)
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        supervised_thread.run_coroutine(failing())

    kinds = [event for _, _, event in supervised_thread.event_history()]
    assert kinds == ["registered", "scheduled", "failed"]
    assert supervised_thread.jobs() == []


def test_job_registry_maps_thread_occupancy(supervised_thread: EventLoopThread):
    entered = Event()
    release = Event()

    async def tracked():
        entered.set()
        release.wait(0.05)
        await asyncio.sleep(0.05)

    worker_thread = Thread(target=lambda: supervised_thread.run_coroutine(tracked()))
    worker_thread.start()
    assert entered.wait(timeout=2.0)

    try:
        jobs = supervised_thread.jobs()
        assert len(jobs) == 1
        snapshot = jobs[0]
        assert snapshot["state"] == JobState.RUNNING.value
        assert snapshot["worker_thread_id"] == worker_thread.ident
        assert snapshot["event_loop_thread_id"] == supervised_thread.ident
        assert snapshot["name"].endswith("tracked")
    finally:
        release.set()
        worker_thread.join(timeout=5.0)

    assert supervised_thread.jobs() == []


def test_loop_stats_reports_wakeups_and_lag(supervised_thread: EventLoopThread):
    stats = supervised_thread.loop_stats()
    assert stats["running"] is True
    assert stats["event_loop_thread_id"] == supervised_thread.ident
    assert stats["active_job_count"] == 0
    first_total = stats["total_wakeups"]

    time.sleep(0.15)
    next_stats = supervised_thread.loop_stats()
    assert next_stats["total_wakeups"] > first_total
    assert next_stats["lag_seconds"] >= 0.0
    assert next_stats["lag_seconds_max"] >= 0.0


def test_event_history_attributes_every_event_to_a_job(supervised_thread: EventLoopThread):
    async def first():
        return 1

    async def second():
        return 2

    supervised_thread.run_coroutine(first())
    supervised_thread.run_coroutine(second())

    history = supervised_thread.event_history()
    job_ids = {job_id for _, job_id, _ in history}
    assert len(job_ids) == 2
    for timestamp, _, event in history:
        assert isinstance(timestamp, float)
        assert event

    per_job = {}
    for _, job_id, event in history:
        per_job.setdefault(job_id, []).append(event)
    for events in per_job.values():
        assert events[0] == "registered"
        assert events[-1] == "completed"


@pytest.mark.skipif(
    threading.current_platform not in threading.supported_platforms,
    reason="Threading not supported on this platform.",
)
@pytest.mark.skipif(threading.is_gevent_active(), reason="Thread exceptions not supported with gevent.")
def test_interrupt_is_not_masked_by_cleanup_timeout(supervised_thread: EventLoopThread):
    """Regression: a slow cleanup must surface the original Interrupt
    rather than a RuntimeError, and must not block the worker thread
    past the grace period.
    """

    async def slow_cleanup(ready):
        try:
            ready.set()
            await asyncio.Event().wait()
        finally:
            # Cleanup that takes longer than the old hard-coded 1s.
            await asyncio.sleep(1.5)

    worker_thread, ready, worker_errors = _start_interrupted_worker(supervised_thread, slow_cleanup)
    assert ready.wait(timeout=2.0)

    start = time.monotonic()
    _interrupt(worker_thread)
    worker_thread.join(timeout=10.0)
    elapsed = time.monotonic() - start

    assert not worker_thread.is_alive()
    assert isinstance(worker_errors[0], threading.Interrupt)
    # The worker only waits on the bounded grace period (0.5s here).
    assert elapsed < 1.5


@pytest.mark.skipif(
    threading.current_platform not in threading.supported_platforms,
    reason="Threading not supported on this platform.",
)
@pytest.mark.skipif(threading.is_gevent_active(), reason="Thread exceptions not supported with gevent.")
def test_immortal_detached_job_keeps_loop_responsive(supervised_thread: EventLoopThread):
    """A job that truly never honours cancellation is abandoned and
    detached; the event loop must stay responsive and stop() must not
    hang, even though the detached task itself may remain scheduled.
    """

    async def immortal(ready):
        ready.set()
        while True:
            try:
                await asyncio.sleep(0.01)
            except asyncio.CancelledError:
                pass

    worker_thread, ready, worker_errors = _start_interrupted_worker(supervised_thread, immortal)
    assert ready.wait(timeout=2.0)
    _interrupt(worker_thread)
    worker_thread.join(timeout=10.0)
    assert not worker_thread.is_alive()
    assert isinstance(worker_errors[0], threading.Interrupt)

    # The job is no longer tracked as active work.
    assert _wait_until(lambda: supervised_thread.jobs() == [])

    # Healthy jobs still run promptly on the same event loop.
    async def healthy():
        await asyncio.sleep(0.001)
        return "ok"

    assert supervised_thread.run_coroutine(healthy()) == "ok"
    assert supervised_thread.loop_stats()["active_job_count"] == 0

    # Stopping does not wait on the immortal, detached task.
    supervised_thread.stop()
    assert not supervised_thread.is_alive()


def test_stop_cancels_in_flight_jobs_without_leaving_tasks(supervised_thread: EventLoopThread):
    entered = Event()
    worker_errors = []

    async def long_running():
        entered.set()
        await asyncio.Event().wait()

    def worker():
        try:
            supervised_thread.run_coroutine(long_running())
        except BaseException as exc:  # noqa: B036
            worker_errors.append(exc)

    worker_thread = Thread(target=worker)
    worker_thread.start()
    assert entered.wait(timeout=2.0)

    supervised_thread.stop()
    worker_thread.join(timeout=5.0)
    assert not worker_thread.is_alive()
    assert not supervised_thread.is_alive()
    # The worker wait is cancelled as part of the cooperative shutdown.
    assert worker_errors
    assert "CancelledError" in type(worker_errors[0]).__name__
