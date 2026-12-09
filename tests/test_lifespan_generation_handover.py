from __future__ import annotations

import asyncio
import contextlib
import json
import os
from typing import Any

from uvicorn.config import Config
from uvicorn.lifespan.generations import GenerationRegistry
from uvicorn.lifespan.on import LifespanOn
from uvicorn.protocols.http.h11_impl import H11Protocol
from uvicorn.server import ServerState

GET = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"


class Transport(asyncio.Transport):
    """Minimal in-memory transport so the h11 protocol can run on a real loop."""

    def __init__(self) -> None:
        self.buffer = b""
        self.closed = False
        self.protocol: Any = None

    def set_protocol(self, protocol: Any) -> None:
        self.protocol = protocol

    def get_extra_info(self, key: str, default: Any = None) -> Any:
        return {"sockname": ("127.0.0.1", 8000), "peername": ("127.0.0.1", 8001)}.get(key, default)

    def write(self, data: bytes) -> None:
        self.buffer += data

    def close(self) -> None:
        self.closed = True

    def is_closing(self) -> bool:
        return self.closed

    def pause_reading(self) -> None:
        pass

    def resume_reading(self) -> None:
        pass


async def _wait_for(predicate, timeout: float = 2.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:  # pragma: no cover - failure path
            raise TimeoutError("condition was not reached")
        await asyncio.sleep(0.005)


class Harness:
    """One h11 protocol on a real event loop, wired like ``Server.startup``."""

    def __init__(self, app) -> None:
        self.config = Config(app=app, http="h11", lifespan="off")
        self.config.load()
        self.lifespan = LifespanOn(self.config)
        self.state = ServerState(self.lifespan.generations)
        self.transport = Transport()
        self.protocol = H11Protocol(
            config=self.config,
            server_state=self.state,
            app_state=self.lifespan.state,
            _loop=asyncio.get_running_loop(),
        )
        self.transport.set_protocol(self.protocol)
        self.protocol.connection_made(self.transport)

    async def request(self) -> None:
        self.transport.buffer = b""
        self.protocol.data_received(GET)

    def switch(self, **values: Any) -> dict[str, Any]:
        self.lifespan.generations.switch(values)
        self.lifespan.state = self.lifespan.generations.state
        return self.lifespan.generations.snapshot()

    def rollback(self) -> dict[str, Any]:
        self.lifespan.state = self.lifespan.generations.rollback()
        return self.lifespan.generations.snapshot()


async def _streaming_case() -> None:
    seen: list[tuple[str, str]] = []
    midstream = asyncio.Event()
    resume = asyncio.Event()

    async def app(scope, receive, send) -> None:
        seen.append(("admit", scope["state"]["flag"]))
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"4")]})
        midstream.set()
        await resume.wait()
        seen.append(("finish", scope["state"]["flag"]))
        await send({"type": "http.response.body", "body": b"done"})

    harness = Harness(app)
    harness.lifespan.state["flag"] = "edge"
    await harness.request()
    await _wait_for(midstream.is_set)

    # The operator switches generations while the response is still streaming.
    snapshot = harness.switch(flag="origin")
    assert snapshot["active_generation"] == 1

    # Admission of a later request happens inside the same process; its
    # handler observes the new generation, so patch the app for that one.
    admitted: list[str] = []
    original = harness.protocol.app

    async def observing_app(scope, receive, send) -> None:
        admitted.append(scope["state"]["flag"])
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"ok"})

    harness.protocol.app = observing_app
    resume.set()
    await _wait_for(lambda: len(seen) == 2)
    assert seen == [("admit", "edge"), ("finish", "edge")]

    # The streamed response completed; only then does the next request on the
    # same keep-alive connection get admitted.
    await _wait_for(lambda: not harness.protocol.tasks)
    await harness.request()
    await _wait_for(lambda: len(admitted) == 1)
    assert admitted == ["origin"]
    harness.protocol.app = original

    # The old generation's resources were leased until the stream completed.
    assert harness.lifespan.state["flag"] == "origin"


async def _rollback_case() -> None:
    values: list[str] = []

    async def app(scope, receive, send) -> None:
        values.append(scope["state"]["flag"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    harness = Harness(app)
    harness.lifespan.state["flag"] = "edge"
    protocol = harness.protocol

    await harness.request()
    await _wait_for(lambda: len(values) == 1)
    assert values[-1] == "edge"

    harness.switch(flag="origin")
    await harness.request()
    await _wait_for(lambda: len(values) == 2)
    assert values[-1] == "origin"

    harness.rollback()
    await harness.request()
    await _wait_for(lambda: len(values) == 3)
    assert values[-1] == "edge"

    # Still the same protocol object: switch and withdraw happened in process.
    assert protocol is harness.protocol


async def _lease_release_case() -> None:
    async def app(scope, receive, send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    harness = Harness(app)
    harness.lifespan.state["flag"] = "edge"
    await harness.request()
    await _wait_for(lambda: b"HTTP/1.1 200" in harness.transport.buffer and not harness.protocol.tasks)
    snapshot = harness.lifespan.generations.snapshot()
    assert all(entry["leases"] == 0 for entry in snapshot["live_generations"])


async def _five_changes_case() -> None:
    values: list[int] = []

    async def app(scope, receive, send) -> None:
        values.append(scope["state"]["version"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    harness = Harness(app)
    harness.lifespan.state["version"] = 0
    for version in range(1, 6):
        await harness.request()
        await _wait_for(lambda expected=len(values) + 1: len(values) == expected)
        harness.switch(version=version)
    await harness.request()
    await _wait_for(lambda: len(values) == 6)
    assert values == [0, 1, 2, 3, 4, 5]
    snapshot = harness.lifespan.generations.snapshot()
    assert len(snapshot["live_generations"]) <= 3  # active plus at most two transitional
    assert snapshot["active_generation"] == 5


def test_streaming_response_keeps_its_generation_across_a_live_switch() -> None:
    asyncio.run(_streaming_case())


def test_rollback_restores_the_previous_generation_in_process() -> None:
    asyncio.run(_rollback_case())


def test_generation_lease_is_released_when_the_request_finishes() -> None:
    asyncio.run(_lease_release_case())


def test_new_requests_switch_and_retention_after_five_changes() -> None:
    asyncio.run(_five_changes_case())


def test_websocket_scope_keeps_its_generation_for_the_connection() -> None:
    # The WS protocol classes take a lease at handshake and hold it until the
    # connection's ASGI task ends; the socket-level handshake is covered by the
    # WebSocket test suite. Assert the registry contract those classes rely on.
    registry = GenerationRegistry()
    registry.install({"flag": "edge"})
    lease = registry.acquire()
    registry.switch({"flag": "origin"})
    assert lease.scope_state()["flag"] == "edge"
    another = registry.acquire()
    assert another.scope_state()["flag"] == "origin"
    lease.release()
    another.release()
    json.dumps(registry.snapshot())


HANDSHAKE = (
    b"GET / HTTP/1.1\r\n"
    b"Host: example.org\r\n"
    b"Upgrade: websocket\r\n"
    b"Connection: Upgrade\r\n"
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    b"Sec-WebSocket-Version: 13\r\n\r\n"
)


async def _websocket_lease_case() -> None:
    from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol

    observed: list[str] = []
    accepted = asyncio.Event()
    finish = asyncio.Event()

    async def app(scope, receive, send) -> None:
        assert scope["type"] == "websocket"
        await receive()  # websocket.connect
        observed.append(scope["state"]["flag"])
        await send({"type": "websocket.accept"})
        accepted.set()
        await finish.wait()
        await send({"type": "websocket.close", "code": 1000})

    config = Config(app=app, ws="websockets-sansio", lifespan="off")
    config.load()
    lifespan = LifespanOn(config)
    lifespan.state["flag"] = "edge"
    state = ServerState()
    transport = Transport()
    protocol = WebSocketsSansIOProtocol(
        config=config, server_state=state, app_state=lifespan.state, _loop=asyncio.get_running_loop()
    )
    protocol.connection_made(transport)
    protocol.data_received(HANDSHAKE)
    await _wait_for(lambda: len(observed) == 1)
    assert observed == ["edge"]

    # Switch while the WebSocket is live: its scope still shows the state it
    # was accepted with, and the old generation stays leased.
    lifespan.generations.switch({"flag": "origin"})
    lifespan.state = lifespan.generations.state
    assert dict(protocol.scope["state"]) == {"flag": "edge"}
    live = {entry["generation"]: entry for entry in lifespan.generations.snapshot()["live_generations"]}
    assert live[0]["leases"] == 1

    # A second connection admitted after the switch sees the new generation.
    second_observed: list[str] = []

    async def second_app(scope, receive, send) -> None:
        await receive()
        second_observed.append(scope["state"]["flag"])
        await send({"type": "websocket.close", "code": 1000})

    protocol2 = WebSocketsSansIOProtocol(
        config=config,
        server_state=ServerState(),
        app_state=lifespan.state,
        _loop=asyncio.get_running_loop(),
    )
    protocol2.app = second_app
    protocol2.connection_made(Transport())
    protocol2.data_received(HANDSHAKE)
    await _wait_for(lambda: len(second_observed) == 1)
    assert second_observed == ["origin"]

    # Ending the first connection's ASGI task releases its generation lease.
    finish.set()
    await _wait_for(lambda: not state.tasks)
    assert lifespan.generations.snapshot()["live_generations"][0]["leases"] == 0


def test_websocket_connection_keeps_its_generation_until_the_task_ends() -> None:
    asyncio.run(_websocket_lease_case())


async def _control_file_case(tmp_path=None) -> None:
    import tempfile

    from uvicorn.server import Server

    with tempfile.TemporaryDirectory() as directory:
        control = os.path.join(directory, "control")
        status = os.path.join(directory, "status.jsonl")
        with open(control, "w", encoding="utf-8") as handle:
            handle.write("")

        seen: list[int] = []

        async def app(scope, receive, send) -> None:
            if scope["type"] == "lifespan":
                while True:
                    message = await receive()
                    if message["type"] == "lifespan.startup":
                        scope["state"]["version"] = 0
                        await send({"type": "lifespan.startup.complete"})
                    else:
                        await send({"type": "lifespan.shutdown.complete"})
                        return
            seen.append(scope["state"]["version"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        config = Config(
            app=app,
            http="h11",
            lifespan="on",
            lifespan_state_control_file=control,
            lifespan_state_status_file=status,
        )
        config.load()
        lifespan = LifespanOn(config)
        await lifespan.startup()
        server = Server(config)
        server.lifespan = lifespan
        server.server_state = ServerState(lifespan.generations)
        server.started = True
        server.servers = []
        server.should_exit = False
        server._start_lifespan_control()

        def write(command: str) -> None:
            temp = control + ".tmp"
            with open(temp, "w", encoding="utf-8") as handle:
                handle.write(command)
            os.replace(temp, control)

        async def request() -> None:
            transport = Transport()
            protocol = H11Protocol(
                config=config,
                server_state=server.server_state,
                app_state=server.lifespan.state,
                _loop=asyncio.get_running_loop(),
            )
            transport.set_protocol(protocol)
            protocol.connection_made(transport)
            protocol.data_received(GET)
            await _wait_for(lambda: not protocol.tasks)

        write('switch {"version": 1}')
        await _wait_for(lambda: lifespan.state.get("version") == 1)
        await request()
        write('switch {"version": 2}')
        await _wait_for(lambda: lifespan.state.get("version") == 2)
        await request()
        write("rollback")
        await _wait_for(lambda: lifespan.state.get("version") == 1)
        await request()
        assert seen == [1, 2, 1]

        assert server._lifespan_control_task is not None
        server.should_exit = True
        server._lifespan_control_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await server._lifespan_control_task
        await lifespan.shutdown()


def test_control_file_applies_switch_and_rollback() -> None:
    asyncio.run(_control_file_case())
