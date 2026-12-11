"""Runtime switch/withdraw of the Prometheus metrics listener generations.

These tests exercise the embedded server's metrics manager with real loopback
HTTP connections. They are compatible with the initial-commit native extension
(which only provides the legacy exporter) via the manager's fallback path, and
exercise the drainable ``serve_generation`` path when the extension is rebuilt.
"""

import asyncio
import json
import socket

import pytest

from granian.constants import Interfaces
from granian.server.embed import Server as EmbeddedGranian


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _http_get(port: int, path: str = '/', timeout: float = 5.0):
    sock = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n'.encode())
        data = b''
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    head, _, body = data.partition(b'\r\n\r\n')
    status = int(head.split(b'\r\n', 1)[0].split()[1])
    headers = dict(line.split(b':', 1) for line in head.split(b'\r\n')[1:] if b':' in line)
    length = headers.get(b'content-length') or headers.get(b'Content-Length')
    if length is not None:
        body = body[: int(length)]
    return status, body


async def _wait_http(port: int, path: str, predicate, timeout: float = 15.0):
    deadline = asyncio.get_running_loop().time() + timeout
    last = None
    while asyncio.get_running_loop().time() < deadline:
        try:
            status, body = await asyncio.to_thread(_http_get, port, path)
            if predicate(status, body):
                return status, body
            last = (status, body[:120])
        except Exception as exc:
            last = repr(exc)
        await asyncio.sleep(0.05)
    raise AssertionError(f'HTTP {path} on {port} never matched: {last}')


async def _wait_refused(port: int, timeout: float = 3.0) -> bool:
    deadline = asyncio.get_running_loop().time() + timeout

    def connect():
        with socket.create_connection(('127.0.0.1', port), timeout=0.2):
            return False

    while asyncio.get_running_loop().time() < deadline:
        try:
            refused = await asyncio.to_thread(connect)
        except OSError:
            return True
        if refused:
            return False
        await asyncio.sleep(0.02)
    return False


async def _app(scope, receive, send):
    if scope['type'] == 'lifespan':
        while True:
            message = await receive()
            if message['type'] == 'lifespan.startup':
                await send({'type': 'lifespan.startup.complete'})
            elif message['type'] == 'lifespan.shutdown':
                await send({'type': 'lifespan.shutdown.complete'})
                return
        return
    if scope['type'] != 'http':
        return
    body = json.dumps({'ok': True, 'path': scope.get('path')}).encode()
    await send(
        {
            'type': 'http.response.start',
            'status': 200,
            'headers': [
                (b'content-type', b'application/json'),
                (b'content-length', str(len(body)).encode()),
            ],
        }
    )
    await send({'type': 'http.response.body', 'body': body})


@pytest.mark.asyncio
async def test_metrics_address_switch_overlap_and_withdraw():
    biz_port = _free_port()
    old_metrics = _free_port()
    new_metrics = _free_port()

    server = EmbeddedGranian(
        _app,
        address='127.0.0.1',
        port=biz_port,
        interface=Interfaces.ASGI,
        metrics_enabled=True,
        metrics_address='127.0.0.1',
        metrics_port=old_metrics,
        log_level='error',
    )
    server_task = asyncio.create_task(server.serve())
    try:
        await _wait_http(biz_port, '/', lambda status, _body: status == 200)
        await _wait_http(
            old_metrics,
            '/metrics',
            lambda status, body: status == 200 and b'granian_' in body,
        )

        receipt = server.metrics_switch('127.0.0.1', new_metrics)
        assert receipt.generation == 2
        assert receipt.port == new_metrics
        assert receipt.state == 'active'

        await _wait_http(
            new_metrics,
            '/metrics',
            lambda status, body: status == 200 and b'granian_' in body,
        )
        # The old address keeps serving during the overlap window.
        old_status, old_body = await asyncio.to_thread(_http_get, old_metrics, '/metrics')
        assert old_status == 200 and b'granian_' in old_body

        status = server.metrics_status()
        assert status['current'] == 2
        assert {item['port'] for item in status['generations']} == {old_metrics, new_metrics}

        withdrawn = server.metrics_withdraw('127.0.0.1', old_metrics)
        assert withdrawn.generation == 1
        assert withdrawn.state in ('draining', 'stopped')

        assert await _wait_refused(old_metrics)
        assert server.metrics_wait_drained(timeout=6.0)

        # The current metrics address and the business listener keep working.
        new_status, new_body = await asyncio.to_thread(_http_get, new_metrics, '/metrics')
        assert new_status == 200 and b'granian_' in new_body
        biz_status, biz_body = await asyncio.to_thread(_http_get, biz_port, '/')
        assert biz_status == 200 and json.loads(biz_body)['ok'] is True
    finally:
        server.stop()
        await asyncio.wait_for(server_task, timeout=10)


@pytest.mark.asyncio
async def test_metrics_withdraw_unknown_generation_raises():
    biz_port = _free_port()
    metrics_port = _free_port()
    server = EmbeddedGranian(
        _app,
        address='127.0.0.1',
        port=biz_port,
        interface=Interfaces.ASGI,
        metrics_enabled=True,
        metrics_address='127.0.0.1',
        metrics_port=metrics_port,
        log_level='error',
    )
    server_task = asyncio.create_task(server.serve())
    try:
        await _wait_http(biz_port, '/', lambda status, _body: status == 200)
        await _wait_http(
            metrics_port,
            '/metrics',
            lambda status, body: status == 200 and b'granian_' in body,
        )
        with pytest.raises(KeyError):
            server.metrics_withdraw(generation=999)
    finally:
        server.stop()
        await asyncio.wait_for(server_task, timeout=10)
