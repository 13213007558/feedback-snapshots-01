import asyncio
from unittest import mock

import pytest

from engineio import async_server
from engineio import async_socket
from engineio import exceptions
from engineio import packet
from engineio import payload


class CountingQueue(asyncio.Queue):
    """asyncio.Queue routes get()/put() through the *_nowait primitives, so
    instrumenting those gives exactly one event per transferred item. Failed
    empty probes raise before the counter is touched."""
    def __init__(self):
        super().__init__()
        self.items_got = 0
        self.items_put = 0
        self.task_done_count = 0

    def get_nowait(self):
        item = super().get_nowait()
        self.items_got += 1
        return item

    def put_nowait(self, item):
        self.items_put += 1
        return super().put_nowait(item)

    def task_done(self):
        self.task_done_count += 1
        return super().task_done()


class MemoryAsyncAdapter:
    """An in-memory async Engine.IO adapter.

    It speaks the same environ/response contract as the ASGI driver but keeps
    everything in process memory and records every response.start event the
    adapter receives, so tests can tell whether a cancelled request ever
    reached the HTTP response handoff point.
    """
    def __init__(self):
        self.response_starts = []
        self.response_bodies = []
        # When set, make_response() blocks on this gate before sending
        # response.start, opening a deterministic window in which the request
        # has dequeued its batch but the adapter has not taken delivery yet.
        self.handoff_gate = None

    def enable_handoff_gate(self):
        self.handoff_gate = asyncio.Event()
        return self.handoff_gate

    def make_environ(self, sid=None, method='GET', body=b''):
        query_string = 'EIO=4&transport=polling'
        if sid:
            query_string += '&sid=' + sid

        class _Input:
            def __init__(self, data):
                self._data = data

            async def read(self, length=None):
                data, self._data = self._data, b''
                return data

        return {
            'REQUEST_METHOD': method,
            'QUERY_STRING': query_string,
            'CONTENT_LENGTH': str(len(body)),
            'wsgi.input': _Input(body),
            'asgi.send': self._send,
            'asgi.scope': {'type': 'http'},
        }

    async def _send(self, event):
        if event['type'] == 'http.response.start':
            self.response_starts.append(dict(event))
        elif event['type'] == 'http.response.body':
            self.response_bodies.append(event['body'])

    async def make_response(self, status, headers, body, environ):
        if self.handoff_gate is not None:
            await self.handoff_gate.wait()
        await environ['asgi.send']({
            'type': 'http.response.start',
            'status': int(status.split(' ')[0]),
            'headers': headers,
        })
        await environ['asgi.send']({
            'type': 'http.response.body',
            'body': body,
        })
        return body


def _mock_server(timeout=5.0):
    server = mock.Mock()
    server.ping_timeout = timeout
    server.ping_interval = timeout
    server.ping_interval_grace_period = 0.0
    server.async_handlers = False
    server.max_http_buffer_size = 128
    server.start_background_task = lambda target, *a, **k: \
        asyncio.ensure_future(target(*a, **k))
    server.create_queue = lambda *a, **k: CountingQueue()
    server.create_event = lambda *a, **k: asyncio.Event()
    server._trigger_event = mock.AsyncMock()
    server.reason.TRANSPORT_ERROR = 'transport error'
    server.reason.PING_TIMEOUT = 'ping timeout'
    server.reason.SERVER_DISCONNECT = 'server disconnect'
    server.reason.CLIENT_DISCONNECT = 'client disconnect'
    return server


def _message(data):
    return packet.Packet(packet.MESSAGE, data=data)


async def _get_with_build_gap(socket):
    """Mirror AsyncServer.handle_request's GET branch: an awaitable
    response-building gap separates poll() from the adapter handoff."""
    try:
        packets = await socket.handle_get_request({})
        await asyncio.sleep(0.02)
        socket.mark_response_handoff()
        return packets
    except asyncio.CancelledError:
        await socket.handle_poll_cancellation()
        raise


class TestPollCancellationControlPoints:
    async def test_cancel_while_waiting_keeps_queue_intact(self):
        server = _mock_server()
        s = async_socket.AsyncSocket(server, 'sid')
        task = asyncio.ensure_future(_get_with_build_gap(s))
        await s.poll_waiting.wait()
        assert not s.packets_dequeued.is_set()

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        queue = s.queue
        assert queue.items_got == 0
        assert queue.items_put == 0
        assert queue.task_done_count == 0
        assert queue.qsize() == 0

        await s.send(_message('a'))
        await s.send(_message('b'))
        batch = await _get_with_build_gap(s)
        assert [p.data for p in batch] == ['a', 'b']

    async def test_cancel_after_dequeue_requeues_in_order(self):
        server = _mock_server()
        s = async_socket.AsyncSocket(server, 'sid')
        await s.send(_message('a'))
        await s.send(_message('b'))
        await s.send(_message('c'))
        queue = s.queue
        puts_at_start = queue.items_put

        task = asyncio.ensure_future(_get_with_build_gap(s))
        await s.packets_dequeued.wait()
        assert not s.response_handoff.is_set()

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert queue.qsize() == 3
        assert queue.items_got == 3
        assert queue.items_put - puts_at_start == 3
        assert queue.task_done_count == 3
        assert queue._unfinished_tasks == 3

        await s.send(_message('d'))
        batch = await _get_with_build_gap(s)
        assert [p.data for p in batch] == ['a', 'b', 'c', 'd']
        assert queue.qsize() == 0
        await queue.join()

    async def test_cancel_after_handoff_keeps_known_state(self):
        server = _mock_server()
        s = async_socket.AsyncSocket(server, 'sid')
        await s.send(_message('a'))
        await s.send(_message('b'))

        task = asyncio.ensure_future(_get_with_build_gap(s))
        delivered = await task
        assert s.response_handoff.is_set()
        assert [p.data for p in delivered] == ['a', 'b']

        await s.handle_poll_cancellation()
        queue = s.queue
        assert queue.qsize() == 0
        assert s._in_flight_packets == []

        await s.send(_message('c'))
        batch = await _get_with_build_gap(s)
        assert [p.data for p in batch] == ['c']

    async def test_requeue_keeps_join_accounting_balanced(self):
        server = _mock_server()
        s = async_socket.AsyncSocket(server, 'sid')
        await s.send(_message('a'))
        await s.send(_message('b'))

        task = asyncio.ensure_future(_get_with_build_gap(s))
        await s.packets_dequeued.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # the requeued packets remain pending and are delivered by the next
        # poll; once consumed, join() must return without a task_done mismatch
        batch = await _get_with_build_gap(s)
        assert [p.data for p in batch] == ['a', 'b']
        await s.queue.join()

    async def test_poll_none_sentinel_still_returns_empty(self):
        server = _mock_server()
        s = async_socket.AsyncSocket(server, 'sid')
        await s.queue.put(None)
        assert await s.poll() == []
        assert s.packets_dequeued.is_set()

    async def test_timeout_still_raises_queue_empty(self):
        server = _mock_server(timeout=0.05)
        s = async_socket.AsyncSocket(server, 'sid')
        with pytest.raises(exceptions.QueueEmpty):
            await s.handle_get_request({})

    async def test_race_cancel_as_packet_arrives_does_not_lose_it(self):
        server = _mock_server()
        s = async_socket.AsyncSocket(server, 'sid')
        task = asyncio.ensure_future(_get_with_build_gap(s))
        await s.poll_waiting.wait()

        async def send_then_cancel():
            await s.send(_message('x'))
            await asyncio.sleep(0)
            task.cancel()

        await send_then_cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        batch = await _get_with_build_gap(s)
        assert [p.data for p in batch] == ['x']


class TestPollCancellationThroughServer:
    def _server(self, adapter):
        server = async_server.AsyncServer(
            async_mode='asgi', monitor_clients=False,
            ping_interval=25, ping_timeout=20)

        async def translate_request(environ):
            return environ

        server._async['translate_request'] = translate_request
        server._async['make_response'] = adapter.make_response
        # use the instrumented queue factory so transfer counts are visible
        server.create_queue = lambda *a, **k: CountingQueue()
        return server

    async def _open_sid(self, server, adapter):
        await server.handle_request(adapter.make_environ())
        body = adapter.response_bodies[-1].decode('utf-8')
        return payload.Payload(encoded_payload=body).packets[0].data['sid']

    async def test_cancel_while_waiting_then_new_request_delivers(self):
        adapter = MemoryAsyncAdapter()
        server = self._server(adapter)
        sid = await self._open_sid(server, adapter)
        sock = server.sockets[sid]
        starts_before = len(adapter.response_starts)

        task = asyncio.ensure_future(
            server.handle_request(adapter.make_environ(sid)))
        await sock.poll_waiting.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert len(adapter.response_starts) == starts_before
        await server.send(sid, 'a')
        await server.send(sid, 'b')
        await server.handle_request(adapter.make_environ(sid))
        received = payload.Payload(
            encoded_payload=adapter.response_bodies[-1].decode('utf-8'))
        assert [p.data for p in received.packets] == ['a', 'b']

    async def test_cancel_after_dequeue_requeues_for_next_request(self):
        adapter = MemoryAsyncAdapter()
        server = self._server(adapter)
        sid = await self._open_sid(server, adapter)
        sock = server.sockets[sid]
        queue = sock.queue
        # snapshot counters after the connect poll, which itself consumed the
        # OPEN packet from this same queue
        got_at_start = queue.items_got
        done_at_start = queue.task_done_count
        starts_before = len(adapter.response_starts)
        gate = adapter.enable_handoff_gate()

        await server.send(sid, 'a')
        await server.send(sid, 'b')
        # snapshot after enqueuing the two messages: from here the cancelled
        # poll must only add the two requeue puts, no more
        put_at_poll = queue.items_put
        task = asyncio.ensure_future(
            server.handle_request(adapter.make_environ(sid)))
        await sock.poll_waiting.wait()
        await sock.packets_dequeued.wait()
        # the batch is dequeued but make_response is parked on the gate, so
        # no response.start has been handed off yet
        assert not sock.response_handoff.is_set()
        assert len(adapter.response_starts) == starts_before
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        gate.set()

        assert len(adapter.response_starts) == starts_before
        assert queue.qsize() == 2
        assert queue.items_got - got_at_start == 2
        assert queue.items_put - put_at_poll == 2
        assert queue.task_done_count - done_at_start == 2

        await server.handle_request(adapter.make_environ(sid))
        received = payload.Payload(
            encoded_payload=adapter.response_bodies[-1].decode('utf-8'))
        assert [p.data for p in received.packets] == ['a', 'b']

    async def test_handoff_recorded_and_batch_not_resent(self):
        adapter = MemoryAsyncAdapter()
        server = self._server(adapter)
        sid = await self._open_sid(server, adapter)
        sock = server.sockets[sid]

        await server.send(sid, 'a')
        await server.send(sid, 'b')
        await server.handle_request(adapter.make_environ(sid))

        assert sock.response_handoff.is_set()
        assert len(adapter.response_starts) >= 1
        first_batch = payload.Payload(
            encoded_payload=adapter.response_bodies[-1].decode('utf-8'))
        assert [p.data for p in first_batch.packets] == ['a', 'b']
        assert sock.queue.qsize() == 0

        await server.send(sid, 'c')
        await server.handle_request(adapter.make_environ(sid))
        second_batch = payload.Payload(
            encoded_payload=adapter.response_bodies[-1].decode('utf-8'))
        assert [p.data for p in second_batch.packets] == ['c']
