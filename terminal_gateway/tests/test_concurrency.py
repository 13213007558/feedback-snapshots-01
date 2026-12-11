import asyncio
import os
import time
import unittest

from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from terminal_gateway import Gateway, V1, V2, decode_notification


class ConcurrencyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.gateway = Gateway()
        await self.gateway.start()

    async def asyncTearDown(self):
        await self.gateway.stop()

    async def test_healthy_terminals_reconnect_concurrently(self):
        pid = os.getpid()

        async def one(subprotocol):
            async with connect(self.gateway.uri, subprotocols=[subprotocol]) as ws:
                _, text = decode_notification(subprotocol, await ws.recv())
                self.assertEqual(text, "welcome")

        await asyncio.gather(*(one(V1 if i % 2 else V2) for i in range(40)))
        self.assertEqual(os.getpid(), pid)

    async def test_reconnects_during_updates_and_rollbacks(self):
        pid = os.getpid()
        errors = []

        async def churn():
            for index in range(30):
                subprotocol = V1 if index % 2 else V2
                try:
                    async with connect(
                        self.gateway.uri, subprotocols=[subprotocol]
                    ) as ws:
                        decode_notification(subprotocol, await ws.recv())
                except InvalidStatus:
                    # A handshake that captured an allowlist without this
                    # version is a legitimate rejection, never a crash.
                    pass
                except Exception as exc:  # pragma: no cover - failure path
                    errors.append(exc)

        async def reload():
            for index in range(30):
                if index % 3 == 0:
                    self.gateway.update_allowlist([V1, V2])
                else:
                    try:
                        self.gateway.rollback_allowlist()
                    except ValueError:
                        self.gateway.update_allowlist([V1, V2])
                await asyncio.sleep(0)

        await asyncio.gather(churn(), reload())
        self.assertEqual(errors, [])
        self.assertEqual(os.getpid(), pid)

    async def test_canceled_handshakes_return_resources_within_two_seconds(self):
        async def validate(connection, request):
            await asyncio.sleep(60)

        gateway = Gateway(validate=validate)
        await gateway.start()
        try:
            before = len(gateway.server.handler_tasks)
            writers = []
            for _ in range(10):
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", gateway.port
                )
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
                writers.append((reader, writer))
            for _ in range(100):
                if len(gateway.server.handler_tasks) >= before + 10:
                    break
                await asyncio.sleep(0.01)
            started = time.monotonic()
            for reader, writer in writers:
                writer.close()
                await writer.wait_closed()
                reader.feed_eof()
            while gateway.server.handler_tasks and time.monotonic() - started < 2:
                await asyncio.sleep(0.01)
            self.assertEqual(gateway.server.handler_tasks, set())
            self.assertLess(time.monotonic() - started, 2.0)
        finally:
            await gateway.stop()
