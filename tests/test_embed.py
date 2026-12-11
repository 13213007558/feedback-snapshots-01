import asyncio

import httpx
import pytest

from granian._granian import BUILD_GIL
from granian.constants import Interfaces
from granian.server.embed import Server as EmbeddedGranian


async def app(scope, protocol):
    protocol.response_str(200, [], 'hello')


class ReloadState:
    def __init__(self):
        self.version = 1
        self.fail_startup = False
        self.startup_calls = []
        self.download_started = asyncio.Event()
        self.download_release = asyncio.Event()


class ReloadApp:
    def __init__(self, state):
        self.state = state

    async def _background(self, version):
        while True:
            await asyncio.sleep(0.01)

    async def _lifespan(self, scope, receive, send):
        self.state.startup_calls.append(self.state.version)
        version = self.state.version
        scope['state']['version'] = version
        await receive()
        asyncio.create_task(self._background(version), name=f'embed-bg-{version}')
        if self.state.fail_startup:
            await send({'type': 'lifespan.startup.failed', 'message': f'rejected v{version}'})
            while True:
                message = await receive()
                if message['type'] == 'lifespan.shutdown':
                    return
        await send({'type': 'lifespan.startup.complete'})
        while True:
            message = await receive()
            if message['type'] == 'lifespan.shutdown':
                await send({'type': 'lifespan.shutdown.complete'})
                return

    async def _http(self, scope, receive, send):
        version = scope['state']['version']
        if scope['path'] == '/download':
            self.state.download_started.set()
            await send({'type': 'http.response.start', 'status': 200, 'headers': [(b'content-length', b'10')]})
            await self.state.download_release.wait()
            for chunk in (b'01234', b'56789'):
                await send({'type': 'http.response.body', 'body': chunk, 'more_body': True})
            await send({'type': 'http.response.body', 'body': b'', 'more_body': False})
            return
        body = f'v{version}'.encode()
        await send(
            {'type': 'http.response.start', 'status': 200, 'headers': [(b'content-length', str(len(body)).encode())]}
        )
        await send({'type': 'http.response.body', 'body': body, 'more_body': False})

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            return await self._lifespan(scope, receive, send)
        if scope['type'] == 'http':
            return await self._http(scope, receive, send)
        raise AssertionError(f'unsupported scope: {scope["type"]}')


@pytest.fixture(scope='function')
def loop():
    return asyncio.new_event_loop()


@pytest.fixture(scope='function')
def embed_server(server_port):
    return EmbeddedGranian(app, port=server_port)


async def _wait_until(predicate, timeout=5.0):
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    assert predicate()


async def _get(port, path='/'):
    async with httpx.AsyncClient() as client:
        return await client.get(f'http://localhost:{port}{path}', timeout=2.0)


def _pending_names():
    current = asyncio.current_task()
    return {task.get_name() for task in asyncio.all_tasks() if task is not current and not task.done()}


def _run_embedded(server, port, scenario):
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    async def main():
        server_task = loop.create_task(server.serve())
        try:
            await _wait_until_responding(port, 'v1')
            await scenario(server, port)
        finally:
            server.stop()
            await asyncio.wait_for(server_task, timeout=10.0)

    loop.run_until_complete(main())
    loop.close()


async def _wait_until_responding(port, expected):
    async def _check():
        try:
            return (await _get(port)).text == expected
        except Exception:
            return False

    deadline = asyncio.get_event_loop().time() + 5.0
    while asyncio.get_event_loop().time() < deadline:
        if await _check():
            return
        await asyncio.sleep(0.02)
    assert await _check()


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_server(loop, server_port, embed_server):
    data = {}

    async def client():
        await asyncio.sleep(1.5)

        h = httpx.AsyncClient()
        try:
            data['res'] = await h.get(f'http://localhost:{server_port}')
        finally:
            embed_server.stop()

    server_task = loop.create_task(embed_server.serve())
    loop.run_until_complete(client())

    assert data['res'].status_code == 200
    assert data['res'].text == 'hello'

    loop.run_until_complete(server_task)


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_failed_reload_rolls_back_and_cleans_tasks(server_port):
    state = ReloadState()
    server = EmbeddedGranian(ReloadApp(state), interface=Interfaces.ASGI, port=server_port, log_enabled=False)
    server.respawn_interval = 0.05

    async def scenario(server, port):
        old_worker = server.wrks[0]
        baseline = _pending_names()

        for version in (2, 3):
            state.fail_startup = True
            state.version = version
            server.reload()
            await _wait_until(lambda v=version: v in state.startup_calls)
            await _wait_until(lambda: len(server.wrks) == 1 and server.wrks[0] is old_worker)

            assert (await _get(port)).text == 'v1'
            assert server.wrks == [old_worker]
            assert old_worker.is_alive()
            assert f'embed-bg-{version}' not in _pending_names()
            assert _pending_names() == baseline

        state.fail_startup = False
        state.version = 4
        server.reload()
        await asyncio.sleep(0.05)
        await _wait_until_responding(port, 'v4')
        await _wait_until(lambda: len(server.wrks) == 1 and server.wrks[0] is not old_worker)
        await _wait_until(lambda: 'embed-bg-1' not in _pending_names())

        assert state.startup_calls == [1, 2, 3, 4]
        assert (await _get(port)).text == 'v4'
        assert 'embed-bg-4' in _pending_names()

    _run_embedded(server, server_port, scenario)


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_failed_reload_keeps_inflight_response(server_port):
    state = ReloadState()
    server = EmbeddedGranian(ReloadApp(state), interface=Interfaces.ASGI, port=server_port, log_enabled=False)
    server.respawn_interval = 0.05
    server.workers_kill_timeout = 5

    async def scenario(server, port):
        async with httpx.AsyncClient() as client:
            download = asyncio.ensure_future(client.get(f'http://localhost:{port}/download', timeout=10.0))
            await asyncio.wait_for(state.download_started.wait(), timeout=5.0)

            state.fail_startup = True
            state.version = 2
            server.reload()
            await _wait_until(lambda: 2 in state.startup_calls)
            await _wait_until(lambda: len(server.wrks) == 1)

            state.download_release.set()
            response = await download

        assert response.status_code == 200
        assert response.content == b'0123456789'
        assert (await _get(port)).text == 'v1'

    _run_embedded(server, server_port, scenario)
