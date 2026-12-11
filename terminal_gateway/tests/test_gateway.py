import asyncio
import time
import unittest

from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from terminal_gateway import Gateway, V1, V2, decode_notification


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.gateway = Gateway()
        await self.gateway.start()

    async def asyncTearDown(self):
        await self.gateway.stop()

    async def test_each_terminal_gets_its_own_version(self):
        async with (
            connect(self.gateway.uri, subprotocols=[V1]) as old,
            connect(self.gateway.uri, subprotocols=[V2]) as new,
        ):
            _, old_text = decode_notification(V1, await old.recv())
            _, new_text = decode_notification(V2, await new.recv())
            self.assertEqual(old_text, "welcome")
            self.assertEqual(new_text, "welcome")

    async def test_unsupported_subprotocol_is_rejected(self):
        with self.assertRaises(InvalidStatus) as raised:
            async with connect(self.gateway.uri, subprotocols=["terminal.v9"]):
                self.fail("did not raise")
        self.assertEqual(raised.exception.response.status_code, 400)

    async def test_rejection_reason_is_available(self):
        with self.assertRaises(InvalidStatus):
            async with connect(self.gateway.uri, subprotocols=["terminal.v9"]):
                self.fail("did not raise")
        state = self.gateway.session_state()
        self.assertEqual(state.rejections, 1)
        self.assertIn("invalid subprotocol", state.last_rejection)


class ReloadTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.started = asyncio.Event()
        self.gateway = Gateway()
        await self.gateway.start()

    async def asyncTearDown(self):
        await self.gateway.stop()

    async def test_update_and_rollback_keep_same_pid(self):
        pid = __import__("os").getpid()
        first = self.gateway.generation
        new_generation = self.gateway.update_allowlist([V2])
        self.assertGreater(new_generation, first)
        self.assertEqual(self.gateway.allowlist, (V2,))
        self.gateway.rollback_allowlist()
        self.assertEqual(self.gateway.allowlist, (V1, V2))
        self.assertEqual(__import__("os").getpid(), pid)

    async def test_established_session_survives_reload(self):
        async with connect(self.gateway.uri, subprotocols=[V1]) as old:
            await old.recv()
            self.gateway.update_allowlist([V2])
            # The established connection keeps working with the old version.
            await old.send("ping")
            _, text = decode_notification(V1, await old.recv())
            self.assertEqual(text, "pong")
            # New connections only see the new allowlist.
            async with connect(self.gateway.uri, subprotocols=[V2]) as new:
                decode_notification(V2, await new.recv())
            with self.assertRaises(InvalidStatus):
                async with connect(self.gateway.uri, subprotocols=[V1]):
                    self.fail("did not raise")

    async def test_handshake_started_before_update_stays_on_old_version(self):
        # A client starts its handshake; the allowlist changes while the
        # server is waiting for the external check.
        self.gateway.validation_delay = 0.3
        client = asyncio.create_task(self._connect(V1))
        await asyncio.sleep(0.1)
        self.gateway.update_allowlist([V2])
        websocket = await client
        try:
            _, text = decode_notification(V1, await websocket.recv())
            self.assertEqual(text, "welcome")
            self.assertEqual(websocket.subprotocol, V1)
        finally:
            await websocket.close()

    async def _connect(self, subprotocol):
        return await connect(self.gateway.uri, subprotocols=[subprotocol])

    async def test_connection_snapshot_matches_negotiated_subprotocol(self):
        generation = self.gateway.update_allowlist([V2])
        async with connect(self.gateway.uri, subprotocols=[V2]) as new:
            await new.recv()
            [connection] = self.gateway.server.connections
            self.assertEqual(connection.config.generation, generation)
            self.assertEqual(connection.config.subprotocols, (V2,))


class CancellationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.checks = 0
        self.started = asyncio.Event()

        async def validate(connection, request):
            self.checks += 1
            self.started.set()
            await asyncio.sleep(60)
            return None

        self.gateway = Gateway(validate=validate)
        await self.gateway.start()

    async def asyncTearDown(self):
        await self.gateway.stop()

    async def test_handshake_resource_released_when_client_cancels(self):
        baseline = len(self.gateway.server.handler_tasks)
        self.assertEqual(baseline, 0)
        reader, writer = await asyncio.open_connection("127.0.0.1", self.gateway.port)
        try:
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
            await asyncio.wait_for(self.started.wait(), 1)
            # The external check is now pending; drop the client.
            writer.close()
            await writer.wait_closed()
            started = time.monotonic()
            for _ in range(100):
                if not self.gateway.server.handler_tasks:
                    break
                await asyncio.sleep(0.02)
            elapsed = time.monotonic() - started
            self.assertEqual(len(self.gateway.server.handler_tasks), 0)
            self.assertLess(elapsed, 2.0)
            self.assertEqual(self.checks, 1)
        finally:
            reader.feed_eof()
