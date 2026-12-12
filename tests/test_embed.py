import asyncio
from functools import partial

import httpx
import pytest

from granian._granian import BUILD_GIL
from granian.constants import Interfaces
from granian.server.embed import Server as EmbeddedGranian


async def app(scope, protocol):
    protocol.response_str(200, [], 'hello')


class AppState:
    def __init__(self):
        # Every successful startup commits the next version; failed startups do not, so a retained
        # old worker keeps answering its own (lower) version and a later retry still gets the next one.
        self.committed_version = 1
        # Generation 1 is the initial worker: only later generations (reload candidates) are gated.
        self.generation = 0
        self.blocked_generations = set()
        self.generation_started = None
        self.fail_generations = set()
        self.download_gate = None
        self.downloads_started = 0


class LifespanApp:
    """Each worker build gets its own app instance with a fixed version."""

    def __init__(self, state, generation, is_initial):
        self.state = state
        self.generation = generation
        # The initial worker is version 1; candidates tentatively take committed + 1 until they succeed.
        self.version = 1 if is_initial else state.committed_version + 1

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            while True:
                message = await receive()
                if message['type'] == 'lifespan.startup':
                    if self.generation in self.state.blocked_generations:
                        # Signal that the candidate reached startup, then park until the test releases it.
                        if self.state.generation_started is not None:
                            self.state.generation_started.set()
                        await self.state.blocked_generations[self.generation].wait()
                    if self.generation in self.state.fail_generations:
                        if self.state.generation_started is not None:
                            self.state.generation_started.set()
                        await send({'type': 'lifespan.startup.failed', 'message': 'forced startup failure'})
                        return
                    self.state.committed_version = max(self.state.committed_version, self.version)
                    await send({'type': 'lifespan.startup.complete'})
                elif message['type'] == 'lifespan.shutdown':
                    await send({'type': 'lifespan.shutdown.complete'})
                    return
            return

        if scope['type'] == 'http':
            if scope['path'] == '/version':
                body = f'v{self.version}'.encode()
                await send({'type': 'http.response.start', 'status': 200, 'headers': []})
                await send({'type': 'http.response.body', 'body': body})
                return

            if scope['path'] == '/download':
                self.state.downloads_started += 1
                await receive()
                await send(
                    {'type': 'http.response.start', 'status': 200, 'headers': [(b'content-length', b'10')]}
                )
                for chunk in (b'01234', b'56789'):
                    if self.state.download_gate is not None:
                        await self.state.download_gate.wait()
                    await send({'type': 'http.response.body', 'body': chunk, 'more_body': True})
                await send({'type': 'http.response.body', 'body': b'', 'more_body': False})
                return

            await send({'type': 'http.response.start', 'status': 404, 'headers': []})
            await send({'type': 'http.response.body', 'body': b''})


def make_lifespan_app(state):
    state.generation += 1
    return LifespanApp(state, state.generation, is_initial=state.generation == 1)


class RsgiApp:
    def __init__(self, version):
        self.version = version

    async def __rsgi__(self, scope, protocol):
        if scope.path == '/version':
            protocol.response_str(200, [], f'v{self.version}')
            return
        protocol.response_str(404, [], '')


RSGI_VERSION = 0


def make_rsgi_app():
    global RSGI_VERSION
    RSGI_VERSION += 1
    return RsgiApp(RSGI_VERSION)


@pytest.fixture(scope='function')
def loop():
    return asyncio.new_event_loop()


@pytest.fixture(scope='function')
def embed_server(server_port):
    return EmbeddedGranian(app, port=server_port)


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


async def _wait_reload_settled(server, timeout=5.0):
    """Wait until a signalled reload has been fully processed by the serve loop."""
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        if not server.reload_signal and not server._reloading:
            return
        await asyncio.sleep(0.02)
    raise TimeoutError('reload did not settle in time')


async def _assert_workers_drained(server, replaced_workers, timeout=5.0):
    """Every replaced worker's serve task and watcher task must fully terminate after a settled reload."""
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        if all(worker._task.done() and (worker._wtask is None or worker._wtask.done()) for worker in replaced_workers):
            return
        await asyncio.sleep(0.05)
    hanging = [worker.idx for worker in replaced_workers if not worker._task.done()]
    raise AssertionError(f'replaced workers did not drain: {hanging!r}')


async def _wait_until_responds(port, timeout=5.0):
    deadline = asyncio.get_event_loop().time() + timeout
    last_exc = None
    async with httpx.AsyncClient() as client:
        while asyncio.get_event_loop().time() < deadline:
            try:
                return await client.get(f'http://localhost:{port}/version', timeout=1.0)
            except Exception as exc:
                last_exc = exc
                await asyncio.sleep(0.02)
    raise RuntimeError(f'server never became ready: {last_exc}')


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_reload_waits_for_slow_startup(loop, server_port):
    state = AppState()
    server = EmbeddedGranian(
        partial(make_lifespan_app, state), factory=True, interface=Interfaces.ASGI, port=server_port
    )

    async def scenario():
        server_task = asyncio.ensure_future(server.serve())
        await _wait_until_responds(server_port)

        replaced = list(server.wrks)

        # Block generation 2 (the reload candidate) until the gate is released.
        gate = asyncio.Event()
        state.blocked_generations = {2: gate}
        state.generation_started = asyncio.Event()
        server.reload()

        await asyncio.wait_for(state.generation_started.wait(), timeout=5.0)
        await asyncio.sleep(0.1)
        assert server._reloading
        # While the candidate is still starting, the old service must keep answering.
        async with httpx.AsyncClient() as client:
            res = await client.get(f'http://localhost:{server_port}/version', timeout=2.0)
        assert res.text == 'v1'

        gate.set()
        await _wait_reload_settled(server)

        res = await _wait_until_responds(server_port)
        assert res.text == 'v2'

        await _assert_workers_drained(server, replaced)

        server.stop()
        await server_task

    loop.run_until_complete(scenario())


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_reload_failure_keeps_old_service(loop, server_port):
    state = AppState()
    server = EmbeddedGranian(
        partial(make_lifespan_app, state), factory=True, interface=Interfaces.ASGI, port=server_port
    )

    async def scenario():
        server_task = asyncio.ensure_future(server.serve())
        await _wait_until_responds(server_port)

        kept = list(server.wrks)

        # A candidate (generation 2) whose startup ultimately fails: the old worker must stay in service.
        state.fail_generations = {2}
        state.generation_started = asyncio.Event()
        server.reload()
        await asyncio.wait_for(state.generation_started.wait(), timeout=5.0)
        await _wait_reload_settled(server)
        state.fail_generations.clear()

        res = await _wait_until_responds(server_port)
        assert res.text == 'v1'
        assert len(server.wrks) == 1
        assert server.wrks[0] is kept[0]
        assert server.wrks[0].is_alive()

        server.stop()
        await server_task

    loop.run_until_complete(scenario())


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_reload_probes_never_fail(loop, server_port):
    state = AppState()
    server = EmbeddedGranian(
        partial(make_lifespan_app, state), factory=True, interface=Interfaces.ASGI, port=server_port
    )

    async def scenario():
        server_task = asyncio.ensure_future(server.serve())
        await _wait_until_responds(server_port)

        failures = []

        async def probe():
            async with httpx.AsyncClient() as client:
                for _ in range(80):
                    try:
                        res = await client.get(f'http://localhost:{server_port}/version', timeout=1.0)
                        if res.status_code != 200:
                            failures.append(res.status_code)
                    except Exception as exc:
                        failures.append(repr(exc))
                    await asyncio.sleep(0.02)

        probe_task = asyncio.ensure_future(probe())

        # First reload: a slow, successful candidate (generation 2).
        gate = asyncio.Event()
        state.blocked_generations = {2: gate}
        state.generation_started = asyncio.Event()
        server.reload()
        await asyncio.wait_for(state.generation_started.wait(), timeout=5.0)
        gate.set()
        await _wait_reload_settled(server)

        # Second reload: a failing candidate (generation 3) must leave the v2 service in place.
        state.fail_generations = {3}
        state.generation_started = asyncio.Event()
        server.reload()
        await asyncio.wait_for(state.generation_started.wait(), timeout=5.0)
        await _wait_reload_settled(server)
        state.fail_generations.clear()

        await probe_task
        assert not failures

        res = await _wait_until_responds(server_port)
        assert res.text == 'v2'

        server.stop()
        await server_task

    loop.run_until_complete(scenario())


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_reload_preserves_inflight_download(loop, server_port):
    state = AppState()
    server = EmbeddedGranian(
        partial(make_lifespan_app, state), factory=True, interface=Interfaces.ASGI, port=server_port
    )

    async def scenario():
        server_task = asyncio.ensure_future(server.serve())
        await _wait_until_responds(server_port)

        replaced = list(server.wrks)
        state.download_gate = asyncio.Event()

        async with httpx.AsyncClient() as client:
            download_task = asyncio.ensure_future(
                client.get(f'http://localhost:{server_port}/download', timeout=10.0)
            )
            deadline = loop.time() + 5.0
            while state.downloads_started == 0 and loop.time() < deadline:
                await asyncio.sleep(0.02)
            assert state.downloads_started == 1

            # Reload while the response is still streaming: the old worker must not be cut off.
            gate = asyncio.Event()
            state.blocked_generations = {2: gate}
            state.generation_started = asyncio.Event()
            server.reload()
            await asyncio.wait_for(state.generation_started.wait(), timeout=5.0)
            gate.set()

            # The new worker is ready; the old one keeps serving the inflight download until it drains,
            # so release the download and let the response complete before expecting reload settlement.
            state.download_gate.set()
            response = await download_task

        assert response.status_code == 200
        assert response.content == b'0123456789'

        await _wait_reload_settled(server)
        await _assert_workers_drained(server, replaced)

        server.stop()
        await server_task

    loop.run_until_complete(scenario())


@pytest.mark.skipif(not BUILD_GIL, reason='free-threaded Python')
def test_embed_rsgi_reload_switches_version(loop, server_port):
    server = EmbeddedGranian(make_rsgi_app, factory=True, interface=Interfaces.RSGI, port=server_port)

    async def scenario():
        server_task = asyncio.ensure_future(server.serve())
        await _wait_until_responds(server_port)

        replaced = list(server.wrks)
        server.reload()
        await _wait_reload_settled(server)

        res = await _wait_until_responds(server_port)
        assert res.text == 'v2'

        await _assert_workers_drained(server, replaced)

        server.stop()
        await server_task

    loop.run_until_complete(scenario())
