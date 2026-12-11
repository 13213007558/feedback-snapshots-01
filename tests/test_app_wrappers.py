from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable
from functools import partial
from typing import Any

import pytest
import trio

from hypercorn.app_wrappers import _build_environ, InvalidPathError, WSGIWrapper
from hypercorn.typing import ASGIReceiveEvent, ASGISendEvent, ConnectionState, HTTPScope


def echo_body(environ: dict, start_response: Callable) -> list[bytes]:
    status = "200 OK"
    output = environ["wsgi.input"].read()
    headers = [
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Length", str(len(output))),
    ]
    start_response(status, headers)
    return [output]


@pytest.mark.trio
async def test_wsgi_trio() -> None:
    app = WSGIWrapper(echo_body, 2**16)
    scope: HTTPScope = {
        "http_version": "1.1",
        "asgi": {},
        "method": "GET",
        "headers": [],
        "path": "/",
        "root_path": "/",
        "query_string": b"a=b",
        "raw_path": b"/",
        "scheme": "http",
        "type": "http",
        "client": ("localhost", 80),
        "server": None,
        "extensions": {},
        "state": ConnectionState({}),
    }
    send_channel, receive_channel = trio.open_memory_channel[ASGIReceiveEvent](1)
    await send_channel.send({"type": "http.request"})  # type: ignore

    messages = []

    async def _send(message: ASGISendEvent) -> None:
        messages.append(message)

    await app(scope, receive_channel.receive, _send, trio.to_thread.run_sync, trio.from_thread.run)
    assert messages == [
        {
            "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", b"0")],
            "status": 200,
            "type": "http.response.start",
        },
        {"body": bytearray(b""), "type": "http.response.body", "more_body": True},
        {"body": bytearray(b""), "type": "http.response.body", "more_body": False},
    ]


async def _run_app(app: WSGIWrapper, scope: HTTPScope, body: bytes = b"") -> list[ASGISendEvent]:
    queue: asyncio.Queue = asyncio.Queue()
    await queue.put({"type": "http.request", "body": body})

    messages = []

    async def _send(message: ASGISendEvent) -> None:
        messages.append(message)

    event_loop = asyncio.get_running_loop()

    def _call_soon(func: Callable, *args: Any) -> Any:
        future = asyncio.run_coroutine_threadsafe(func(*args), event_loop)
        return future.result()

    await app(scope, queue.get, _send, partial(event_loop.run_in_executor, None), _call_soon)
    return messages


@pytest.mark.asyncio
async def test_wsgi_asyncio() -> None:
    app = WSGIWrapper(echo_body, 2**16)
    scope: HTTPScope = {
        "http_version": "1.1",
        "asgi": {},
        "method": "GET",
        "headers": [],
        "path": "/",
        "root_path": "/",
        "query_string": b"a=b",
        "raw_path": b"/",
        "scheme": "http",
        "type": "http",
        "client": ("localhost", 80),
        "server": None,
        "extensions": {},
        "state": ConnectionState({}),
    }
    messages = await _run_app(app, scope)
    assert messages == [
        {
            "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", b"0")],
            "status": 200,
            "type": "http.response.start",
        },
        {"body": bytearray(b""), "type": "http.response.body", "more_body": True},
        {"body": bytearray(b""), "type": "http.response.body", "more_body": False},
    ]


@pytest.mark.asyncio
async def test_max_body_size() -> None:
    app = WSGIWrapper(echo_body, 4)
    scope: HTTPScope = {
        "http_version": "1.1",
        "asgi": {},
        "method": "GET",
        "headers": [],
        "path": "/",
        "root_path": "/",
        "query_string": b"a=b",
        "raw_path": b"/",
        "scheme": "http",
        "type": "http",
        "client": ("localhost", 80),
        "server": None,
        "extensions": {},
        "state": ConnectionState({}),
    }
    messages = await _run_app(app, scope, b"abcde")
    assert messages == [
        {"headers": [], "status": 400, "type": "http.response.start"},
        {"body": bytearray(b""), "type": "http.response.body", "more_body": False},
    ]


def no_start_response(environ: dict, start_response: Callable) -> list[bytes]:
    return [b"result"]


@pytest.mark.asyncio
async def test_no_start_response() -> None:
    app = WSGIWrapper(no_start_response, 2**16)
    scope: HTTPScope = {
        "http_version": "1.1",
        "asgi": {},
        "method": "GET",
        "headers": [],
        "path": "/",
        "root_path": "/",
        "query_string": b"a=b",
        "raw_path": b"/",
        "scheme": "http",
        "type": "http",
        "client": ("localhost", 80),
        "server": None,
        "extensions": {},
        "state": ConnectionState({}),
    }
    with pytest.raises(RuntimeError):
        await _run_app(app, scope)


def test_build_environ_encoding() -> None:
    scope: HTTPScope = {
        "http_version": "1.0",
        "asgi": {},
        "method": "GET",
        "headers": [],
        "path": "/中/文",
        "root_path": "/中",
        "query_string": b"bar=baz",
        "raw_path": "/中/文".encode(),
        "scheme": "http",
        "type": "http",
        "client": ("localhost", 80),
        "server": None,
        "extensions": {},
        "state": ConnectionState({}),
    }
    environ = _build_environ(scope, b"")
    assert environ["SCRIPT_NAME"] == "/中".encode().decode("latin-1")
    assert environ["PATH_INFO"] == "/文".encode().decode("latin-1")


def test_build_environ_root_path() -> None:
    scope: HTTPScope = {
        "http_version": "1.0",
        "asgi": {},
        "method": "GET",
        "headers": [],
        "path": "/中文",
        "root_path": "/中国",
        "query_string": b"bar=baz",
        "raw_path": "/中文".encode(),
        "scheme": "http",
        "type": "http",
        "client": ("localhost", 80),
        "server": None,
        "extensions": {},
        "state": ConnectionState({}),
    }
    with pytest.raises(InvalidPathError):
        _build_environ(scope, b"")


def _scope() -> HTTPScope:
    return {
        "http_version": "1.1",
        "asgi": {},
        "method": "GET",
        "headers": [],
        "path": "/",
        "root_path": "/",
        "query_string": b"",
        "raw_path": b"/",
        "scheme": "http",
        "type": "http",
        "client": ("localhost", 80),
        "server": None,
        "extensions": {},
        "state": ConnectionState({}),
    }


class SlowDownload:
    """An ASGI client that stops reading, then resumes."""

    def __init__(self, pause_after: int = 1) -> None:
        self.pause_after = pause_after
        self.bodies: list[bytes] = []
        self.gate = asyncio.Event()
        self.paused = asyncio.Event()
        self.writes = 0
        self.sequences: list[int] = []

    async def send(self, message: ASGISendEvent) -> None:
        if message["type"] != "http.response.body":
            return
        if self.writes == self.pause_after:
            self.paused.set()
            await self.gate.wait()
        self.writes += 1
        self.bodies.append(bytes(message.get("body", b"")))


def chunked_report(chunks: int, size: int = 4096) -> Callable:
    def app(environ: dict, start_response: Callable) -> list[bytes]:
        start_response("200 OK", [("Content-Type", "application/octet-stream")])
        return [bytes([index % 251]) * size for index in range(chunks)]

    return app


@pytest.mark.asyncio
async def test_wsgi_slow_download_resumes_without_duplicates() -> None:
    app = WSGIWrapper(chunked_report(24), 2**16)
    client = SlowDownload(pause_after=2)

    received = False

    async def _receive() -> ASGIReceiveEvent:
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.sleep(3600)
        return {}  # pragma: no cover

    loop = asyncio.get_running_loop()
    task = asyncio.ensure_future(
        app(
            _scope(),
            _receive,
            client.send,
            partial(loop.run_in_executor, None),
            lambda func, *args: asyncio.run_coroutine_threadsafe(func(*args), loop).result(),
        )
    )
    await client.paused.wait()
    # While the client is not reading, exactly one worker is parked and no
    # responses are being handed to the loop.
    assert WSGIWrapper.active_workers == 1
    await asyncio.sleep(0.05)
    stopped_at = len(client.bodies)
    await asyncio.sleep(0.05)
    assert len(client.bodies) == stopped_at
    client.gate.set()
    await task

    body = b"".join(client.bodies)
    expected = b"".join(bytes([index % 251]) * 4096 for index in range(24))
    assert body == expected
    state = app.last_state
    assert state is not None
    assert state.delivered == state.received == len(expected)


@pytest.mark.asyncio
async def test_wsgi_cancelled_request_leaves_no_worker() -> None:
    release = threading.Event()

    def stalled(environ: dict, start_response: Callable) -> list[bytes]:
        start_response("200 OK", [("Content-Type", "text/plain")])
        release.wait(2)
        return [b"x"]

    app = WSGIWrapper(stalled, 2**16)
    loop = asyncio.get_running_loop()
    received = False

    async def _receive() -> ASGIReceiveEvent:
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.sleep(3600)
        return {}  # pragma: no cover

    async def _send(message: ASGISendEvent) -> None:
        pass

    task = asyncio.ensure_future(
        app(
            _scope(),
            _receive,
            _send,
            partial(loop.run_in_executor, None),
            lambda func, *args: asyncio.run_coroutine_threadsafe(func(*args), loop).result(),
        )
    )
    while WSGIWrapper.active_workers == 0:
        await asyncio.sleep(0.001)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    deadline = time.monotonic() + 2
    while WSGIWrapper.active_workers:
        assert time.monotonic() < deadline
        await asyncio.sleep(0.005)


@pytest.mark.asyncio
async def test_wsgi_cancelled_download_does_not_touch_socket() -> None:
    def endless(environ: dict, start_response: Callable):
        start_response("200 OK", [("Content-Type", "application/octet-stream")])
        for _ in range(100):
            yield b"y" * 4096

    app = WSGIWrapper(endless, 2**16)
    loop = asyncio.get_running_loop()
    sent = 0
    received = False

    async def _receive() -> ASGIReceiveEvent:
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.sleep(3600)
        return {}  # pragma: no cover

    async def _send(message: ASGISendEvent) -> None:
        nonlocal sent
        if message["type"] == "http.response.body" and message.get("body"):
            sent += 1
            await asyncio.sleep(0.01)

    task = asyncio.ensure_future(
        app(
            _scope(),
            _receive,
            _send,
            partial(loop.run_in_executor, None),
            lambda func, *args: asyncio.run_coroutine_threadsafe(func(*args), loop).result(),
        )
    )
    while sent < 2:
        await asyncio.sleep(0.005)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    after = sent
    await asyncio.sleep(0.05)
    assert sent == after
    deadline = time.monotonic() + 2
    while WSGIWrapper.active_workers:
        assert time.monotonic() < deadline
        await asyncio.sleep(0.005)


@pytest.mark.asyncio
async def test_wsgi_slow_download_does_not_delay_probe() -> None:
    """A parked report download must not add latency to ordinary probes."""
    report = WSGIWrapper(chunked_report(40), 2**16)
    client = SlowDownload(pause_after=1)
    loop = asyncio.get_running_loop()
    received = False

    async def _report_receive() -> ASGIReceiveEvent:
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.sleep(3600)
        return {}  # pragma: no cover

    download = asyncio.ensure_future(
        report(
            _scope(),
            _report_receive,
            client.send,
            partial(loop.run_in_executor, None),
            lambda func, *args: asyncio.run_coroutine_threadsafe(func(*args), loop).result(),
        )
    )
    await client.paused.wait()

    async def probe_receive() -> ASGIReceiveEvent:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def probe_send(message: ASGISendEvent) -> None:
        await asyncio.sleep(0)

    def tiny_app(environ: dict, start_response: Callable) -> list[bytes]:
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    tiny = WSGIWrapper(tiny_app, 2**16)

    samples = []
    for _ in range(50):
        start = time.perf_counter()
        await tiny(
            _scope(),
            probe_receive,
            probe_send,
            partial(loop.run_in_executor, None),
            lambda func, *args: asyncio.run_coroutine_threadsafe(func(*args), loop).result(),
        )
        samples.append(time.perf_counter() - start)
    samples.sort()
    p99 = samples[int(len(samples) * 0.99) - 1]
    assert p99 < 0.030

    client.gate.set()
    await download


@pytest.mark.trio
async def test_wsgi_trio_cancel_leaves_no_worker() -> None:
    release = threading.Event()

    def stalled(environ: dict, start_response: Callable) -> list[bytes]:
        start_response("200 OK", [("Content-Type", "text/plain")])
        release.wait(2)
        return [b"x"]

    app = WSGIWrapper(stalled, 2**16)
    send_channel, receive_channel = trio.open_memory_channel[ASGIReceiveEvent](1)
    await send_channel.send({"type": "http.request"})  # type: ignore
    messages: list[ASGISendEvent] = []

    async def _send(message: ASGISendEvent) -> None:
        messages.append(message)

    async with trio.open_nursery() as nursery:
        nursery.start_soon(
            app, _scope(), receive_channel.receive, _send, trio.to_thread.run_sync,
            trio.from_thread.run,
        )
        while WSGIWrapper.active_workers == 0:
            await trio.sleep(0.001)
        nursery.cancel_scope.cancel()
        release.set()
    release.set()
    deadline = time.monotonic() + 2
    while WSGIWrapper.active_workers:
        assert time.monotonic() < deadline
        await trio.sleep(0.005)
    assert WSGIWrapper.active_workers == 0
