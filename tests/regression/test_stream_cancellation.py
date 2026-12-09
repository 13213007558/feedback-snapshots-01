"""
Regression tests for streaming responses that are torn down before the body
has been fully read (notably when a batch of requests is cancelled).

The failure mode these guard against: when closing the underlying network
stream raises while a request is being cancelled, the connection pool used to
skip its bookkeeping and leave the connection checked out. Repeated
cancellations then exhausted the pool and made unrelated endpoints fail.

The contracts asserted here are:

* Closing a response always reaches its terminal state, exactly once.
* A failure while closing the underlying stream neither escapes nor leaks the
  pooled connection.
* Healthy requests keep working and long responses can still be read fully.
"""

from __future__ import annotations

import asyncio
import typing

import httpcore
import pytest

import httpx
from httpx._transports.default import AsyncResponseStream, ResponseStream


class FailingSyncByteStream(httpx.SyncByteStream):
    def __init__(self) -> None:
        self.close_count = 0

    def __iter__(self) -> typing.Iterator[bytes]:
        yield b"chunk-1"
        yield b"chunk-2"

    def close(self) -> None:
        self.close_count += 1
        raise OSError("simulated teardown failure")


class FailingAsyncByteStream(httpx.AsyncByteStream):
    def __init__(self) -> None:
        self.aclose_count = 0

    async def __aiter__(self) -> typing.AsyncIterator[bytes]:
        yield b"chunk-1"
        await asyncio.sleep(0)
        yield b"chunk-2"

    async def aclose(self) -> None:
        self.aclose_count += 1
        raise OSError("simulated teardown failure")


def test_sync_response_stream_swallows_close_failure() -> None:
    inner = FailingSyncByteStream()
    stream = ResponseStream(inner)

    # Must not raise: teardown errors must not break response finalisation.
    # (Idempotency of the *overall* close is owned by `Response.close` and the
    # underlying pool stream; this wrapper only guarantees the error is
    # contained so the rest of the teardown can run.)
    stream.close()

    assert inner.close_count == 1


@pytest.mark.anyio
async def test_async_response_stream_swallows_aclose_failure() -> None:
    inner = FailingAsyncByteStream()
    stream = AsyncResponseStream(inner)

    await stream.aclose()

    assert inner.aclose_count == 1


@pytest.mark.anyio
async def test_async_response_stream_still_raises_read_errors() -> None:
    class ReadFailingStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> typing.AsyncIterator[bytes]:
            raise httpx.ReadError("read failure")
            yield b""  # pragma: no cover

        async def aclose(self) -> None:
            return None

    stream = AsyncResponseStream(ReadFailingStream())
    with pytest.raises(httpx.ReadError):
        async for _ in stream:
            pass


@pytest.mark.anyio
async def test_pool_stream_releases_request_even_when_close_raises() -> None:
    """
    The pool must release its reservation even if the inner stream close
    raises. This is the exact leak that exhausted the pool after a cancelled
    batch of streaming requests.
    """
    pool = httpcore.AsyncConnectionPool(max_connections=5)
    request = httpcore.Request(
        b"GET", httpcore.URL(scheme=b"http", host=b"example.test", target=b"/")
    )
    pool_request = httpcore._async.connection_pool.AsyncPoolRequest(request)
    pool._requests.append(pool_request)

    inner = FailingAsyncByteStream()
    pool_stream = httpcore._async.connection_pool.PoolByteStream(
        stream=inner, pool_request=pool_request, pool=pool
    )

    with pytest.raises(OSError):
        await pool_stream.aclose()

    assert len(pool._requests) == 0

    # The stream's own guard makes a second close a no-op (single terminal).
    await pool_stream.aclose()
    assert inner.aclose_count == 1
    assert len(pool._requests) == 0


class MemoryNetworkStream(httpcore._backends.base.AsyncNetworkStream):
    def __init__(self, chunk_count: int) -> None:
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._closed = asyncio.Event()
        self._written = asyncio.Event()
        self._chunk_count = chunk_count

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        while not self._closed.is_set():
            try:
                return await asyncio.wait_for(self._queue.get(), timeout=0.05)
            except asyncio.TimeoutError:
                continue
        return b""

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._written.set()

    def push(self, data: bytes) -> None:
        self._queue.put_nowait(data)

    async def aclose(self) -> None:
        self._closed.set()

    def get_extra_info(self, info: str) -> typing.Any:
        return False if info == "is_readable" else None


class MemoryBackend(httpcore._backends.base.AsyncNetworkBackend):
    def __init__(self, chunk_count: int = 50) -> None:
        self.chunk_count = chunk_count
        self.streams: list[MemoryNetworkStream] = []
        self.tasks: list[asyncio.Task[None]] = []

    async def connect_tcp(
        self,
        host: bytes,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Any = None,
    ) -> MemoryNetworkStream:
        stream = MemoryNetworkStream(self.chunk_count)
        self.streams.append(stream)
        self.tasks.append(asyncio.create_task(self._serve(stream)))
        return stream

    async def _serve(self, stream: MemoryNetworkStream) -> None:
        try:
            await stream._written.wait()
            body = b"x" * 64 * stream._chunk_count
            stream.push(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                b"Connection: keep-alive\r\n\r\n"
            )
            for _ in range(stream._chunk_count):
                await asyncio.sleep(0.01)
                stream.push(b"x" * 64)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass


@pytest.mark.anyio
async def test_cancelled_batch_releases_connections_and_keeps_client_usable() -> None:
    backend = MemoryBackend(chunk_count=50)
    pool = httpcore.AsyncConnectionPool(
        network_backend=backend, max_connections=10, max_keepalive_connections=10
    )
    transport = httpx.AsyncHTTPTransport()
    transport._pool = pool
    url = "http://example.test/stream"

    terminal_states: list[bool] = []

    async def worker(client: httpx.AsyncClient, started: asyncio.Event) -> None:
        response = await client.send(client.build_request("GET", url), stream=True)
        started.set()
        try:
            async for _ in response.aiter_raw():
                await asyncio.sleep(0)
        finally:
            await response.aclose()
            terminal_states.append(response.is_closed)

    async with httpx.AsyncClient(transport=transport) as client:
        started = [asyncio.Event() for _ in range(8)]
        tasks = [asyncio.create_task(worker(client, ev)) for ev in started]
        for ev in started:
            await ev.wait()
        await asyncio.sleep(0.1)

        assert len(pool.connections) == 8
        for task in tasks:
            task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        assert all(isinstance(r, asyncio.CancelledError) for r in results)

        await asyncio.sleep(0.1)
        assert len(pool._requests) == 0
        assert len(terminal_states) == 8
        assert all(state is True for state in terminal_states)

        # A healthy request on the same client still completes and reads fully.
        healthy = await client.get(url)
        assert healthy.status_code == 200
        assert len(healthy.content) == 64 * 50

    for task in backend.tasks:
        task.cancel()


@pytest.mark.anyio
async def test_long_response_is_read_to_completion() -> None:
    """A normal, long streaming response must still be read fully (no early close)."""
    backend = MemoryBackend(chunk_count=200)
    pool = httpcore.AsyncConnectionPool(
        network_backend=backend, max_connections=10, max_keepalive_connections=10
    )
    transport = httpx.AsyncHTTPTransport()
    transport._pool = pool
    url = "http://example.test/stream"

    async with httpx.AsyncClient(transport=transport) as client:
        collected = bytearray()
        async with client.stream("GET", url) as response:
            async for chunk in response.aiter_raw():
                collected += chunk
            assert response.is_closed

    assert bytes(collected) == b"x" * 64 * 200


@pytest.mark.anyio
async def test_mixed_natural_and_cancelled_streams_have_single_terminal() -> None:
    """
    When some streams finish naturally while others are cancelled at the same
    time, every response must reach its closed terminal state exactly once.
    """
    # Short backends finish on their own; the long ones get cancelled below.
    backend = MemoryBackend(chunk_count=2)
    pool = httpcore.AsyncConnectionPool(
        network_backend=backend, max_connections=20, max_keepalive_connections=20
    )
    transport = httpx.AsyncHTTPTransport()
    transport._pool = pool
    url = "http://example.test/stream"

    close_counts: list[int] = []

    async def natural_worker(client: httpx.AsyncClient) -> None:
        response = await client.send(client.build_request("GET", url), stream=True)
        await response.aread()
        close_counts.append(int(response.is_closed))
        assert response.is_stream_consumed

    async def cancelled_worker(client: httpx.AsyncClient, started: asyncio.Event) -> None:
        response = await client.send(client.build_request("GET", url), stream=True)
        started.set()
        try:
            async for _ in response.aiter_raw():
                # Hold the stream open so the batch cancel catches it.
                await asyncio.sleep(10)
        finally:
            await response.aclose()
            close_counts.append(int(response.is_closed))

    async with httpx.AsyncClient(transport=transport) as client:
        natural_tasks = [asyncio.create_task(natural_worker(client)) for _ in range(4)]
        started = [asyncio.Event() for _ in range(4)]
        cancelled_tasks = [
            asyncio.create_task(cancelled_worker(client, ev)) for ev in started
        ]
        for ev in started:
            await ev.wait()

        for task in cancelled_tasks:
            task.cancel()
        cancelled_results = await asyncio.gather(
            *cancelled_tasks, return_exceptions=True
        )
        await asyncio.gather(*natural_tasks)

    assert all(isinstance(r, asyncio.CancelledError) for r in cancelled_results)
    # Exactly one terminal recorded per stream, all in the closed state.
    assert len(close_counts) == 8
    assert close_counts == [1] * 8
    assert len(pool._requests) == 0

    for task in backend.tasks:
        task.cancel()
