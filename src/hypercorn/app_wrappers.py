from __future__ import annotations

import asyncio
import contextlib
import queue
import sys
import threading
from collections.abc import Callable
from io import BytesIO

from .typing import (
    ASGIFramework,
    ASGIReceiveCallable,
    ASGISendCallable,
    HTTPScope,
    Scope,
    WSGIFramework,
)


class InvalidPathError(Exception):
    pass


class ClientDisconnectedError(Exception):
    """Raised when a response message is produced after the client is gone."""


class WSGIResponseState:
    """Tracks delivery of a single WSGI response.

    ``received`` counts bytes produced by the application, ``delivered``
    counts bytes accepted by the ASGI transport. Recovery or retry paths
    must resume from ``delivered`` so bytes already written to the client
    are never emitted a second time. ``transfer`` records a monotonic
    sequence for every body write, which makes gaps or repeats visible.
    """

    def __init__(self) -> None:
        self.cancelled = threading.Event()
        self.disconnected = False
        self.start_sent = False
        self.status: int | None = None
        self.headers: list[tuple[bytes, bytes]] = []
        self.received = 0
        self.delivered = 0
        self.sequence = 0
        self.last_transfer: tuple[int, int, int] | None = None
        self.failure: tuple[type | None, BaseException | None, object] | None = None

    def cancel(self) -> None:
        self.cancelled.set()

    def transfer(self, start: int, end: int) -> int:
        sequence = self.sequence
        self.sequence += 1
        self.last_transfer = (sequence, start, end)
        return sequence


class _Start:
    __slots__ = ("headers", "status")

    def __init__(self, status: int, headers: list[tuple[bytes, bytes]]) -> None:
        self.status = status
        self.headers = headers


class _Chunk:
    __slots__ = ("data", "end", "start")

    def __init__(self, start: int, data: bytes) -> None:
        self.start = start
        self.data = data
        self.end = start + len(data)


_DONE = object()

# Bounded handoff between the WSGI thread and the event loop. The bound
# is in chunks (each at most WSGI_CHUNK_SIZE), so a stalled download
# holds a bounded amount of memory and one worker thread rather than a
# growing backlog of scheduled callbacks.
WSGI_QUEUE_SIZE = 8
WSGI_CHUNK_SIZE = 2**16


class ASGIWrapper:
    def __init__(self, app: ASGIFramework) -> None:
        self.app = app

    async def __call__(
        self,
        scope: Scope,
        receive: ASGIReceiveCallable,
        send: ASGISendCallable,
        sync_spawn: Callable,
        call_soon: Callable,
    ) -> None:
        await self.app(scope, receive, send)


class WSGIWrapper:
    """Run a blocking WSGI app for an ASGI server.

    The WSGI app is consumed on a worker thread while the response is
    written on the event loop. The two sides meet at a bounded queue, so
    a client that stops reading parks one worker instead of accumulating
    pending callbacks, and cancellation closes the WSGI iterable without
    leaving a background task behind.
    """

    active_workers = 0
    _workers_lock = threading.Lock()

    def __init__(
        self,
        app: WSGIFramework,
        max_body_size: int,
        *,
        queue_size: int = WSGI_QUEUE_SIZE,
        chunk_size: int = WSGI_CHUNK_SIZE,
    ) -> None:
        self.app = app
        self.max_body_size = max_body_size
        self.queue_size = queue_size
        self.chunk_size = chunk_size
        #: Delivery state of the most recent request, for in-process probes.
        self.last_state: WSGIResponseState | None = None

    async def __call__(
        self,
        scope: Scope,
        receive: ASGIReceiveCallable,
        send: ASGISendCallable,
        sync_spawn: Callable,
        call_soon: Callable,
    ) -> None:
        if scope["type"] == "http":
            await self.handle_http(scope, receive, send, sync_spawn, call_soon)
        elif scope["type"] == "websocket":
            await send({"type": "websocket.close"})  # type: ignore
        elif scope["type"] == "lifespan":
            return
        else:
            raise Exception(f"Unknown scope type, {scope['type']}")

    async def handle_http(
        self,
        scope: HTTPScope,
        receive: ASGIReceiveCallable,
        send: ASGISendCallable,
        sync_spawn: Callable,
        call_soon: Callable,
    ) -> None:
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                # Nobody is waiting for the response; do not start a worker.
                return
            body.extend(message.get("body", b""))  # type: ignore
            if len(body) > self.max_body_size:
                await send({"type": "http.response.start", "status": 400, "headers": []})
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            if not message.get("more_body"):
                break

        try:
            environ = _build_environ(scope, bytes(body))
        except InvalidPathError:
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
            return

        state = WSGIResponseState()
        self.last_state = state
        if _is_asyncio():
            await self._pump_asyncio(environ, receive, send, sync_spawn, state)
        else:
            await self._pump_trio(environ, receive, send, sync_spawn, state)

    async def _pump_asyncio(
        self,
        environ: dict,
        receive: ASGIReceiveCallable,
        send: ASGISendCallable,
        sync_spawn: Callable,
        state: WSGIResponseState,
    ) -> None:
        loop = asyncio.get_running_loop()
        items: queue.Queue[object] = queue.Queue(self.queue_size)
        finished = threading.Event()
        wake = asyncio.Event()

        def _notify() -> None:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(wake.set)

        worker = asyncio.ensure_future(
            sync_spawn(self._produce, environ, items, finished, state, _notify, self._consume)
        )

        async def _watch() -> None:
            message = await receive()
            if message["type"] == "http.disconnect":
                state.disconnected = True
                state.cancel()
                _notify()

        watcher = asyncio.ensure_future(_watch())
        try:
            while True:
                item = self._take(items)
                if item is None:
                    if finished.is_set():
                        item = self._take(items)
                        if item is None:
                            break
                    else:
                        wake.clear()
                        item = self._take(items)
                        if item is None:
                            await wake.wait()
                            continue
                if item is _DONE:
                    break
                await self._deliver(item, send, state)  # type: ignore[arg-type]
            if not state.disconnected:
                await self._finish(send, state)
        finally:
            watcher.cancel()
            worker.cancel()
            for task in (watcher, worker):
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
            state.cancel()
            await self._join(finished)

    async def _pump_trio(
        self,
        environ: dict,
        receive: ASGIReceiveCallable,
        send: ASGISendCallable,
        sync_spawn: Callable,
        state: WSGIResponseState,
    ) -> None:
        import trio

        token = trio.lowlevel.current_trio_token()
        items: queue.Queue[object] = queue.Queue(self.queue_size)
        finished = threading.Event()
        wake = trio.Event()

        def _notify() -> None:
            with contextlib.suppress(RuntimeError):
                token.run_sync_soon(wake.set)

        async def _worker() -> None:
            await sync_spawn(
                self._produce, environ, items, finished, state, _notify, self._consume
            )

        async def _watch() -> None:
            message = await receive()
            if message["type"] == "http.disconnect":
                state.disconnected = True
                state.cancel()
                _notify()

        async with trio.open_nursery() as nursery:
            nursery.start_soon(_worker)
            nursery.start_soon(_watch)
            try:
                while True:
                    item = self._take(items)
                    if item is None:
                        if finished.is_set():
                            item = self._take(items)
                            if item is None:
                                break
                        else:
                            wake = trio.Event()
                            item = self._take(items)
                            if item is None:
                                await wake.wait()
                                continue
                    if item is _DONE:
                        break
                    await self._deliver(item, send, state)  # type: ignore[arg-type]
                if not state.disconnected:
                    await self._finish(send, state)
            finally:
                nursery.cancel_scope.cancel()
                state.cancel()
        with trio.CancelScope(shield=True):
            await self._join_trio(finished)

    @staticmethod
    def _produce(
        environ: dict,
        items: queue.Queue[object],
        finished: threading.Event,
        state: WSGIResponseState,
        notify: Callable[[], None],
        consume: Callable[[dict, queue.Queue[object], WSGIResponseState, Callable[[], None]], None],
    ) -> None:
        with WSGIWrapper._workers_lock:
            WSGIWrapper.active_workers += 1
        try:
            consume(environ, items, state, notify)
        finally:
            finished.set()
            with contextlib.suppress(queue.Full):
                items.put_nowait(_DONE)
            notify()
            with WSGIWrapper._workers_lock:
                WSGIWrapper.active_workers -= 1

    def _consume(
        self,
        environ: dict,
        items: queue.Queue[object],
        state: WSGIResponseState,
        notify: Callable[[], None],
    ) -> None:
        def _put(item: object) -> None:
            # Runs on the worker thread. A full queue blocks here, which is
            # the backpressure keeping a stalled download to one parked
            # thread rather than a growing pile of loop callbacks.
            while not state.cancelled.is_set():
                try:
                    items.put(item, timeout=0.01)
                except queue.Full:
                    continue
                else:
                    notify()
                    return
            raise ClientDisconnectedError()

        try:
            self.run_app(environ, _put, state)
        except ClientDisconnectedError:
            pass
        except BaseException:
            state.failure = sys.exc_info()

    async def _finish(self, send: ASGISendCallable, state: WSGIResponseState) -> None:
        if state.failure is not None:
            error = state.failure[1]
            raise error if error is not None else RuntimeError("WSGI app failed")
        if not state.start_sent:
            if state.status is None:
                raise RuntimeError("WSGI app did not call start_response")
            await send(
                {"type": "http.response.start", "status": state.status, "headers": state.headers}
            )
            state.start_sent = True
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    @staticmethod
    async def _join(finished: threading.Event) -> None:
        # Wait briefly for the WSGI thread to observe the cancellation and
        # close its iterable; a request must not leave a worker running.
        deadline = asyncio.get_running_loop().time() + 0.5
        while not finished.is_set() and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.001)

    @staticmethod
    async def _join_trio(finished: threading.Event) -> None:
        import trio

        deadline = trio.current_time() + 0.5
        while not finished.is_set() and trio.current_time() < deadline:
            await trio.sleep(0.001)

    @staticmethod
    def _take(items: queue.Queue[object]) -> object | None:
        try:
            return items.get_nowait()
        except queue.Empty:
            return None

    async def _deliver(
        self, item: _Start | _Chunk, send: ASGISendCallable, state: WSGIResponseState
    ) -> None:
        if isinstance(item, _Start):
            await send(
                {"type": "http.response.start", "status": item.status, "headers": item.headers}
            )
            state.start_sent = True
        elif not item.data:
            # An empty chunk still marks a body write; it carries no bytes
            # and so cannot repeat content when resumed.
            await send({"type": "http.response.body", "body": b"", "more_body": True})
        elif item.end > state.delivered:
            # Deliver only bytes past the prefix the transport already
            # accepted, so a resumed or retried send is exactly once.
            start = max(item.start, state.delivered)
            data = item.data[start - item.start :]
            await send({"type": "http.response.body", "body": data, "more_body": True})
            state.delivered = item.end
            state.transfer(start, item.end)

    def run_app(
        self, environ: dict, send: Callable[[object], None], state: WSGIResponseState
    ) -> None:
        headers: list[tuple[bytes, bytes]]
        response_started = False
        status_code: int | None = None

        def start_response(
            status: str,
            response_headers: list[tuple[str, str]],
            exc_info: Exception | None = None,
        ) -> None:
            nonlocal headers, response_started, status_code

            raw, _ = status.split(" ", 1)
            status_code = int(raw)
            headers = [
                (name.lower().encode("latin-1"), value.encode("latin-1"))
                for name, value in response_headers
            ]
            response_started = True

        response_body = self.app(environ, start_response)

        try:
            first_chunk = True
            for output in response_body:
                if state.cancelled.is_set():
                    raise ClientDisconnectedError()
                if first_chunk:
                    if not response_started:
                        raise RuntimeError("WSGI app did not call start_response")

                    state.status = status_code
                    state.headers = headers
                    send(_Start(status_code, headers))  # type: ignore[arg-type]
                    first_chunk = False

                data = bytes(output)
                if not data:
                    send(_Chunk(state.received, b""))
                    continue
                for offset in range(0, len(data), self.chunk_size):
                    chunk = data[offset : offset + self.chunk_size]
                    start = state.received
                    state.received += len(chunk)
                    send(_Chunk(start, chunk))
            if first_chunk and response_started:
                # A response with no body still needs its headers.
                state.status = status_code
                state.headers = headers
        finally:
            if hasattr(response_body, "close"):
                response_body.close()


def _is_asyncio() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _build_environ(scope: HTTPScope, body: bytes) -> dict:
    server = scope.get("server") or ("localhost", 80)
    path = scope["path"]
    script_name = scope.get("root_path", "")
    if path.startswith(script_name):
        path = path[len(script_name) :]
        path = path if path != "" else "/"
    else:
        raise InvalidPathError()

    environ = {
        "REQUEST_METHOD": scope["method"],
        "SCRIPT_NAME": script_name.encode("utf8").decode("latin1"),
        "PATH_INFO": path.encode("utf8").decode("latin1"),
        "QUERY_STRING": scope["query_string"].decode("ascii"),
        "SERVER_NAME": server[0],
        "SERVER_PORT": server[1],
        "SERVER_PROTOCOL": "HTTP/%s" % scope["http_version"],
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": scope.get("scheme", "http"),
        "wsgi.input": BytesIO(body),
        "wsgi.errors": sys.stdout,
        "wsgi.multithread": True,
        "wsgi.multiprocess": True,
        "wsgi.run_once": False,
    }

    if scope.get("client") is not None:
        environ["REMOTE_ADDR"] = scope["client"][0]

    for raw_name, raw_value in scope.get("headers", []):
        name = raw_name.decode("latin1")
        if name == "content-length":
            corrected_name = "CONTENT_LENGTH"
        elif name == "content-type":
            corrected_name = "CONTENT_TYPE"
        else:
            corrected_name = "HTTP_%s" % name.upper().replace("-", "_")
        # HTTPbis say only ASCII chars are allowed in headers, but we latin1 just in case
        value = raw_value.decode("latin1")
        if corrected_name in environ:
            value = environ[corrected_name] + "," + value  # type: ignore
        environ[corrected_name] = value
    return environ
