from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, call, Mock

import pytest
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, StreamReset

from hypercorn.asyncio.worker_context import EventWrapper, WorkerContext
from hypercorn.config import Config
from hypercorn.events import Closed, RawData, Updated
from hypercorn.protocol.events import Body, EndBody, Response, StreamClosed
from hypercorn.protocol.h2 import BUFFER_HIGH_WATER, BufferCompleteError, H2Protocol, StreamBuffer
from hypercorn.typing import ConnectionState


@pytest.mark.asyncio
async def test_stream_buffer_push_and_pop() -> None:
    event_loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()

    stream_buffer = StreamBuffer(EventWrapper)

    async def _push_over_limit() -> bool:
        await stream_buffer.push(b"a" * (BUFFER_HIGH_WATER + 1))
        return True

    task = event_loop.create_task(_push_over_limit())
    assert not task.done()  # Blocked as over high water
    await stream_buffer.pop(BUFFER_HIGH_WATER // 4)
    assert not task.done()  # Blocked as over low water
    await stream_buffer.pop(BUFFER_HIGH_WATER // 4)
    assert (await task) is True


@pytest.mark.asyncio
async def test_stream_buffer_drain() -> None:
    event_loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()

    stream_buffer = StreamBuffer(EventWrapper)
    await stream_buffer.push(b"a" * 10)

    async def _drain() -> bool:
        await stream_buffer.drain()
        return True

    task = event_loop.create_task(_drain())
    assert not task.done()  # Blocked
    await stream_buffer.pop(20)
    assert (await task) is True


@pytest.mark.asyncio
async def test_stream_buffer_closed() -> None:
    stream_buffer = StreamBuffer(EventWrapper)
    await stream_buffer.close()
    await stream_buffer._is_empty.wait()
    await stream_buffer._paused.wait()
    assert True
    with pytest.raises(BufferCompleteError):
        await stream_buffer.push(b"a")


@pytest.mark.asyncio
async def test_stream_buffer_complete() -> None:
    stream_buffer = StreamBuffer(EventWrapper)
    await stream_buffer.push(b"a" * 10)
    assert not stream_buffer.complete
    stream_buffer.set_complete()
    assert not stream_buffer.complete
    await stream_buffer.pop(20)
    assert stream_buffer.complete


@pytest.mark.asyncio
async def test_protocol_handle_protocol_error() -> None:
    protocol = H2Protocol(
        Mock(),
        Config(),
        WorkerContext(None),
        AsyncMock(),
        ConnectionState({}),
        False,
        None,
        None,
        AsyncMock(),
    )
    await protocol.handle(RawData(data=b"broken nonsense\r\n\r\n"))
    protocol.send.assert_awaited()  # type: ignore
    assert protocol.send.call_args_list == [call(Closed())]  # type: ignore


@pytest.mark.asyncio
async def test_protocol_keep_alive_max_requests() -> None:
    protocol = H2Protocol(
        Mock(),
        Config(),
        WorkerContext(None),
        AsyncMock(),
        ConnectionState({}),
        False,
        None,
        None,
        AsyncMock(),
    )
    protocol.config.keep_alive_max_requests = 0
    client = H2Connection()
    client.initiate_connection()
    headers = [
        (":method", "GET"),
        (":path", "/reqinfo"),
        (":authority", "hypercorn"),
        (":scheme", "https"),
    ]
    client.send_headers(1, headers, end_stream=True)
    await protocol.handle(RawData(data=client.data_to_send()))
    protocol.send.assert_awaited()  # type: ignore
    events = client.receive_data(protocol.send.call_args_list[1].args[0].data)  # type: ignore
    assert isinstance(events[-1], ConnectionTerminated)


def _h2_protocol() -> H2Protocol:
    config = Config()
    config.accesslog = None
    return H2Protocol(
        Mock(),
        config,
        WorkerContext(None),
        AsyncMock(),
        ConnectionState({}),
        False,
        None,
        None,
        AsyncMock(),
    )


async def _h2_client(protocol: H2Protocol) -> H2Connection:
    await protocol.initiate()
    client = H2Connection()
    client.initiate_connection()
    await protocol.handle(RawData(data=client.data_to_send()))
    headers = [
        (":method", "GET"),
        (":path", "/"),
        (":authority", "hypercorn"),
        (":scheme", "https"),
    ]
    client.send_headers(1, headers, end_stream=True)
    await protocol.handle(RawData(data=client.data_to_send()))
    return client


def _sent_events(client: H2Connection, protocol: H2Protocol) -> list:
    data = b"".join(
        sent.args[0].data for sent in protocol.send.call_args_list if isinstance(sent.args[0], RawData)
    )
    return client.receive_data(data)


@pytest.mark.asyncio
async def test_stream_closed_resets_incomplete_stream() -> None:
    # The app finishing before the response is complete must reset the
    # stream so the client receives a definite failure rather than
    # waiting for an end that will never arrive.
    protocol = _h2_protocol()
    client = await _h2_client(protocol)
    protocol.send.reset_mock()
    await protocol.stream_send(Response(stream_id=1, status_code=200, headers=[]))
    await protocol.stream_send(Body(stream_id=1, data=b"partial"))
    await protocol.stream_send(StreamClosed(stream_id=1))
    events = _sent_events(client, protocol)
    assert any(isinstance(event, StreamReset) and event.stream_id == 1 for event in events)
    assert 1 not in protocol.stream_buffers
    assert 1 not in protocol.streams


@pytest.mark.asyncio
async def test_stream_closed_complete_stream_not_reset() -> None:
    protocol = _h2_protocol()
    client = await _h2_client(protocol)
    protocol.send.reset_mock()
    await protocol.stream_send(Response(stream_id=1, status_code=200, headers=[]))
    task = asyncio.get_running_loop().create_task(protocol.stream_send(EndBody(stream_id=1)))
    await asyncio.sleep(0)
    await protocol.stream_buffers[1].pop(2**14)  # Drain as the send task would
    await task
    await protocol.stream_send(StreamClosed(stream_id=1))
    events = _sent_events(client, protocol)
    assert not any(isinstance(event, StreamReset) for event in events)


@pytest.mark.asyncio
async def test_stream_closed_unknown_stream_is_ignored() -> None:
    protocol = _h2_protocol()
    await _h2_client(protocol)
    protocol.send.reset_mock()
    await protocol.stream_send(StreamClosed(stream_id=3))
    protocol.send.assert_not_called()


@pytest.mark.asyncio
async def test_closed_wakes_blocked_sender() -> None:
    protocol = _h2_protocol()
    await _h2_client(protocol)
    await protocol.stream_send(Response(stream_id=1, status_code=200, headers=[]))

    async def _push() -> None:
        await protocol.stream_buffers[1].push(b"a" * (BUFFER_HIGH_WATER + 1))

    task = asyncio.get_running_loop().create_task(_push())
    await asyncio.sleep(0)
    assert not task.done()  # Blocked as over high water
    await protocol.handle(Closed())
    await asyncio.wait_for(task, 1)
    assert 1 not in protocol.stream_buffers
