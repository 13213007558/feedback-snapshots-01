"""Acceptance checks for the gateway. Run with ``python -m terminal_gateway.acceptance``.

Each check prints a line with its measurements; the process exits non-zero if
any check fails. This is intended as a review / CI probe, not part of the
library test suite.
"""

from __future__ import annotations

import asyncio
import os
import time

from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from . import Gateway, V1, V2, decode_notification


async def check_in_flight_handshake_keeps_version() -> None:
    checks: list[float] = []

    async def validate(connection, request):
        checks.append(time.monotonic())
        await asyncio.sleep(0.2)

    gateway = Gateway(validate=validate)
    await gateway.start()
    try:
        pending = len(checks) + 1
        task = asyncio.ensure_future(connect(gateway.uri, subprotocols=[V1]))
        for _ in range(200):
            if len(checks) >= pending:
                break
            await asyncio.sleep(0.005)
        gateway.update_allowlist([V2])
        websocket = await task
        try:
            message = await websocket.recv()
            _, text = decode_notification(V1, message)
            assert websocket.subprotocol == V1
            assert text == "welcome"
            print(
                f"in_flight_version={websocket.subprotocol} "
                f"first_message_version={V1} text={text!r}"
            )
        finally:
            await websocket.close()
    finally:
        await gateway.stop()


async def check_established_sessions_are_not_switched() -> None:
    gateway = Gateway()
    await gateway.start()
    try:
        async with connect(gateway.uri, subprotocols=[V1]) as old:
            _, first = decode_notification(V1, await old.recv())
            generation_before = gateway.generation
            gateway.update_allowlist([V2])
            await old.send("ping")
            _, second = decode_notification(V1, await old.recv())
            assert (first, second) == ("welcome", "pong")
            assert gateway.generation > generation_before
            print(
                f"established=terminal.v1 first={first!r} after_reload={second!r} "
                f"generation {generation_before}->{gateway.generation}"
            )
        gateway.rollback_allowlist()
    finally:
        await gateway.stop()


async def check_rejections_are_queryable() -> None:
    gateway = Gateway()
    await gateway.start()
    try:
        with_error = 0
        for subprotocol in ("terminal.v9", "terminal.v8"):
            try:
                async with connect(gateway.uri, subprotocols=[subprotocol]):
                    raise AssertionError("did not raise")
            except InvalidStatus:
                with_error += 1
        state = gateway.session_state()
        assert with_error == 2
        assert state.rejections == 2
        assert "invalid subprotocol" in state.last_rejection
        print(
            f"rejections={state.rejections} last_reason={state.last_rejection!r}"
        )
    finally:
        await gateway.stop()


async def check_concurrent_reconnects() -> None:
    gateway = Gateway()
    await gateway.start()
    pid = os.getpid()
    try:
        async def one(index: int) -> None:
            subprotocol = V1 if index % 2 else V2
            async with connect(gateway.uri, subprotocols=[subprotocol]) as ws:
                decode_notification(subprotocol, await ws.recv())

        await asyncio.gather(*(one(index) for index in range(40)))
        assert os.getpid() == pid
        print(f"concurrent=40 failures=0 same_pid={pid}")
    finally:
        await gateway.stop()


async def check_canceled_handshake_releases_resources() -> None:
    started = asyncio.Event()

    async def validate(connection, request):
        started.set()
        await asyncio.sleep(60)

    gateway = Gateway(validate=validate)
    await gateway.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", gateway.port)
        writer.write(
            b"GET / HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n"
            b"Sec-WebSocket-Protocol: terminal.v1\r\n\r\n"
        )
        await writer.drain()
        await asyncio.wait_for(started.wait(), 1)
        started_at = time.monotonic()
        writer.close()
        await writer.wait_closed()
        reader.feed_eof()
        while gateway.server.handler_tasks:
            if time.monotonic() - started_at > 2:
                raise AssertionError("handshake resources weren't released in 2s")
            await asyncio.sleep(0.01)
        elapsed = time.monotonic() - started_at
        print(f"cancel_release_ms={elapsed * 1000:.1f}")
    finally:
        await gateway.stop()


async def main() -> None:
    await check_in_flight_handshake_keeps_version()
    await check_established_sessions_are_not_switched()
    await check_rejections_are_queryable()
    await check_concurrent_reconnects()
    await check_canceled_handshake_releases_resources()
    print("acceptance OK")


if __name__ == "__main__":
    asyncio.run(main())
