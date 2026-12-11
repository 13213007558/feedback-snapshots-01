"""Scenario ASGI application: counted short requests + a long stream.

The completion counter is process-local; the lab runs a single business worker
so the counter is the authoritative business completion count.
"""

import asyncio
import json
import os

COMPLETED = 0
STARTED = 0
LOCK = asyncio.Lock()

STREAM_CHUNKS = int(os.environ.get('SCENARIO_STREAM_CHUNKS', '20'))
STREAM_DELAY = float(os.environ.get('SCENARIO_STREAM_DELAY', '0.05'))


async def _send_json(send, payload, status=200):
    body = json.dumps(payload).encode()
    await send(
        {
            'type': 'http.response.start',
            'status': status,
            'headers': [
                (b'content-type', b'application/json'),
                (b'content-length', str(len(body)).encode()),
            ],
        }
    )
    await send({'type': 'http.response.body', 'body': body})


async def app(scope, receive, send):
    global COMPLETED, STARTED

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

    path = scope.get('path', '/')

    if path == '/count':
        await _send_json(send, {'completed': COMPLETED, 'started': STARTED, 'pid': os.getpid()})
        return

    if path == '/stream':
        await send(
            {
                'type': 'http.response.start',
                'status': 200,
                'headers': [
                    (b'content-type', b'text/plain'),
                    (b'cache-control', b'no-cache'),
                ],
            }
        )
        for idx in range(STREAM_CHUNKS):
            await send(
                {'type': 'http.response.body', 'body': f'chunk-{idx:02d}\n'.encode(), 'more_body': True}
            )
            await asyncio.sleep(STREAM_DELAY)
        await send({'type': 'http.response.body', 'body': b'stream-end\n', 'more_body': False})
        async with LOCK:
            COMPLETED += 1
        return

    if path in ('/ping', '/'):
        async with LOCK:
            STARTED += 1
            seq = STARTED
        await asyncio.sleep(0.002)
        async with LOCK:
            COMPLETED += 1
            done = COMPLETED
        await _send_json(send, {'ok': True, 'seq': seq, 'completed': done, 'pid': os.getpid()})
        return

    if path == '/echo':
        body = b''
        while True:
            message = await receive()
            body += message.get('body', b'')
            if not message.get('more_body'):
                break
        await send(
            {
                'type': 'http.response.start',
                'status': 200,
                'headers': [
                    (b'content-type', b'application/octet-stream'),
                    (b'content-length', str(len(body)).encode()),
                ],
            }
        )
        await send({'type': 'http.response.body', 'body': body})
        async with LOCK:
            COMPLETED += 1
        return

    await _send_json(send, {'error': 'not found', 'path': path}, status=404)
