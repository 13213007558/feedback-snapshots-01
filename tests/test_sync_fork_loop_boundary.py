"""Regression coverage for the sync/async bridge after a process fork.

A pre-forked service may inherit an event loop reference from the process that
forked it. That loop must never receive work in the new process. In the same
process, only a loop that is currently running may be reused; stopped and
closed loops must fall back to a loop local to the call. In either case, a
thread-sensitive sync validator called from the async side must return to the
sync thread that is waiting for the bridge.

The records below deliberately include process identity, event loop identity,
thread identity, dispatch attempts, and the request ID carried in a context
variable.
"""

import asyncio
import contextvars
import multiprocessing
import os
import threading
import traceback
from collections.abc import Callable
from typing import Any

import pytest
from multiprocessing.connection import Connection

from asgiref.sync import SyncToAsync, async_to_sync, sync_to_async

request_id: "contextvars.ContextVar[str]" = contextvars.ContextVar("request_id")


class RecordingLoop:
    """Record thread-safe dispatch attempts while delegating to a real loop."""

    def __init__(
        self, loop: asyncio.AbstractEventLoop, attempts: list[Any]
    ) -> None:
        self._loop = loop
        self.attempts = attempts

    def is_running(self) -> bool:
        return self._loop.is_running()

    def is_closed(self) -> bool:
        return self._loop.is_closed()

    def call_soon_threadsafe(self, callback: Any, *args: Any) -> Any:
        self.attempts.append(callback)
        return self._loop.call_soon_threadsafe(callback, *args)

    def create_task(self, coroutine: Any) -> "asyncio.Task[Any]":
        return self._loop.create_task(coroutine)


def nested_validator(record: dict[str, Any]) -> None:
    """A thread-sensitive validator reached from the async side."""
    record["nested_thread_ident"] = threading.get_ident()
    record["nested_pid"] = os.getpid()
    record["nested_request_id"] = request_id.get(None)


async def async_probe(
    record: dict[str, Any], incoming_request_id: str, *, fail: bool = False
) -> None:
    """Record the real loop and call a thread-sensitive sync validator."""
    record["async_loop"] = asyncio.get_running_loop()
    record["async_loop_id"] = id(record["async_loop"])
    record["async_pid"] = os.getpid()
    record["async_thread_ident"] = threading.get_ident()
    record["seen_request_id"] = request_id.get(None)
    request_id.set(incoming_request_id)
    await sync_to_async(nested_validator)(record)
    record["request_id_after_nested"] = request_id.get(None)
    if fail:
        raise ValueError(f"request {incoming_request_id} failed")


def run_sync_probe(
    entry: Callable[..., Any],
    loop: Any,
    incoming_request_id: str,
    attempts: list[Any],
    **kwargs: Any,
) -> dict[str, Any]:
    """Point the bridge at *loop* and call the async probe from this thread."""
    record = {
        "caller_thread_ident": threading.get_ident(),
        "caller_pid": os.getpid(),
    }
    SyncToAsync.threadlocal.main_event_loop = RecordingLoop(loop, attempts)
    SyncToAsync.threadlocal.main_event_loop_pid = os.getpid()
    try:
        entry(record, incoming_request_id, **kwargs)
    except BaseException as exc:
        record["exception"] = f"{type(exc).__name__}: {exc}"
    return record


def fork_child_entry(connection: Connection) -> None:
    """Run the bridge in a forked process with the parent's loop inherited."""
    record: dict[str, Any] = {
        "caller_thread_ident": threading.get_ident(),
        "pid": os.getpid(),
    }
    inherited_loop = SyncToAsync.threadlocal.main_event_loop
    record["inherited_loop_id"] = id(inherited_loop)
    record["inherited_loop_pid"] = getattr(
        SyncToAsync.threadlocal, "main_event_loop_pid", None
    )
    record["dispatch_attempts_before"] = len(getattr(inherited_loop, "attempts", []))
    try:
        async_to_sync(async_probe)(record, "request-child")
    except BaseException:
        record["exception"] = traceback.format_exc()
    finally:
        record["async_loop_is_inherited"] = (
            record.get("async_loop") is inherited_loop
        )
        record["dispatch_attempts"] = len(getattr(inherited_loop, "attempts", []))
        record.pop("async_loop", None)
        connection.send(record)
        connection.close()


def failure_then_retry(
    live_loop: Any,
    closed_loop: Any,
    closed_attempts: list[Any],
    live_attempts: list[Any],
) -> dict[str, Any]:
    """Call the same sync entry twice, first through the fallback path."""
    entry = async_to_sync(async_probe)
    request_id.set("outer")
    first = run_sync_probe(
        entry, closed_loop, "request-failed", closed_attempts, fail=True
    )
    first_context = request_id.get(None)
    second = run_sync_probe(entry, live_loop, "request-next", live_attempts)
    second_context = request_id.get(None)
    return {
        "first": first,
        "second": second,
        "first_context": first_context,
        "second_context": second_context,
    }


@pytest.mark.asyncio
async def test_same_process_loop_eligibility() -> None:
    """Only a running loop in this process may receive bridge work."""
    live_loop = asyncio.get_running_loop()
    stopped_loop = asyncio.new_event_loop()
    closed_loop = asyncio.new_event_loop()
    closed_loop.close()
    try:
        cases = [
            ("live", live_loop, 1),
            ("stopped", stopped_loop, 0),
            ("closed", closed_loop, 0),
        ]
        entry = async_to_sync(async_probe)
        for label, loop, expected_attempts in cases:
            attempts: list[Any] = []
            record = await sync_to_async(run_sync_probe)(
                entry, loop, f"request-{label}", attempts
            )
            assert record["caller_pid"] == os.getpid()
            assert record["async_pid"] == os.getpid()
            assert record["nested_pid"] == os.getpid()
            assert len(attempts) == expected_attempts
            if label == "live":
                assert record["async_loop"] is live_loop
            else:
                assert record["async_loop"] is not loop
                assert record["async_loop"] is not live_loop
            assert record["nested_thread_ident"] == record["caller_thread_ident"]
            assert record["nested_request_id"] == f"request-{label}"
    finally:
        stopped_loop.close()


def test_forked_process_never_dispatches_to_inherited_loop() -> None:
    """A loop left behind by the parent process is not used by the child."""
    parent_loop = asyncio.new_event_loop()
    loop_ready = threading.Event()

    def run_parent_loop() -> None:
        asyncio.set_event_loop(parent_loop)
        parent_loop.call_soon(loop_ready.set)
        parent_loop.run_forever()

    loop_thread = threading.Thread(target=run_parent_loop, daemon=True)
    loop_thread.start()
    assert loop_ready.wait(5)

    attempts: list[Any] = []
    SyncToAsync.threadlocal.main_event_loop = RecordingLoop(parent_loop, attempts)
    SyncToAsync.threadlocal.main_event_loop_pid = os.getpid()

    context = multiprocessing.get_context("fork")
    parent_connection, child_connection = context.Pipe(duplex=False)
    process = context.Process(target=fork_child_entry, args=(child_connection,))
    process.start()
    child_connection.close()
    try:
        assert parent_connection.poll(10), "forked child did not report"
        record = parent_connection.recv()
        process.join(10)
        assert not process.is_alive()
        assert process.exitcode == 0
    finally:
        if process.is_alive():
            process.terminate()
            process.join(5)
            if process.is_alive():
                process.kill()
                process.join(5)
        parent_connection.close()
        process.close()
        SyncToAsync.threadlocal.main_event_loop = None
        SyncToAsync.threadlocal.main_event_loop_pid = None
        parent_loop.call_soon_threadsafe(parent_loop.stop)
        loop_thread.join(5)
        parent_loop.close()

    assert "exception" not in record
    assert record["pid"] != os.getpid()
    assert record["inherited_loop_pid"] == os.getpid()
    assert record["dispatch_attempts_before"] == 0
    assert record["dispatch_attempts"] == 0
    assert len(attempts) == 0
    assert record["async_loop_is_inherited"] is False
    assert record["async_loop_id"] != record["inherited_loop_id"]
    assert record["async_pid"] == record["pid"]
    assert record["nested_pid"] == record["pid"]
    assert record["nested_thread_ident"] == record["caller_thread_ident"]
    assert record["nested_request_id"] == "request-child"


@pytest.mark.asyncio
async def test_fallback_error_is_isolated_and_next_call_reuses_live_loop() -> None:
    """A failed fallback call must not leak context into the next call."""
    live_loop = asyncio.get_running_loop()
    closed_loop = asyncio.new_event_loop()
    closed_loop.close()
    closed_attempts: list[Any] = []
    live_attempts: list[Any] = []

    result = await sync_to_async(failure_then_retry)(
        live_loop, closed_loop, closed_attempts, live_attempts
    )
    first = result["first"]
    second = result["second"]

    assert first["exception"] == "ValueError: request request-failed failed"
    assert len(closed_attempts) == 0
    assert first["async_loop"] is not closed_loop
    assert first["nested_thread_ident"] == first["caller_thread_ident"]
    assert first["nested_request_id"] == "request-failed"
    assert result["first_context"] == "outer"

    assert len(live_attempts) == 1
    assert second["async_loop"] is live_loop
    assert second["seen_request_id"] == "outer"
    assert second["nested_thread_ident"] == second["caller_thread_ident"]
    assert second["nested_request_id"] == "request-next"
    assert result["second_context"] == "request-next"
