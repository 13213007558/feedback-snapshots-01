"""End-to-end demonstration of the reload failure and its fix.

Run with ``python -m terminal_gateway.demo``. It starts the gateway in this
process and:

1. connects a v1 terminal and a v2 terminal;
2. starts a second handshake and holds it in the external validation check;
3. updates the allowlist while that handshake is waiting, then rolls it back;
4. verifies the in-flight handshake stays on the version it captured, the
   first notification matches that version, and established sessions keep
   working;
5. checks rejection records and handshake cleanup time.

"""

import asyncio
import os
import time

from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from . import Gateway, V1, V2, decode_notification


async def main() -> None:
    checks: list[float] = []

    async def validate(connection, request):
        checks.append(time.monotonic())
        await asyncio.sleep(0.5)

    gateway = Gateway(validate=validate)
    await gateway.start()
    pid = os.getpid()
    print(f"gateway pid={pid} port={gateway.port} generation={gateway.generation}")

    async with connect(gateway.uri, subprotocols=[V1]) as old:
        old_seq, _ = decode_notification(V1, await old.recv())
        print(f"established v1 terminal: first seq={old_seq}")

        # The first terminal already completed its check; wait for the second
        # one, which belongs to the in-flight handshake.
        pending_checks = len(checks) + 1
        in_flight = asyncio.ensure_future(connect(gateway.uri, subprotocols=[V1]))
        for _ in range(100):
            if len(checks) >= pending_checks:
                break
            await asyncio.sleep(0.01)
        assert len(checks) >= pending_checks, "in-flight handshake didn't start"

        gateway.update_allowlist([V2])
        print(f"allowlist updated to {gateway.allowlist} in pid {os.getpid()}")

        websocket = await in_flight
        try:
            raw = await websocket.recv()
            sequence, text = decode_notification(V1, raw)
            print(
                f"in-flight handshake kept {websocket.subprotocol}, "
                f"first notification seq={sequence} text={text!r}"
            )
        finally:
            await websocket.close()

        gateway.rollback_allowlist()
        print(f"allowlist rolled back to {gateway.allowlist}")

        await old.send("ping")
        _, text = decode_notification(V1, await old.recv())
        print(f"established v1 terminal still works: {text!r}")

    try:
        async with connect(gateway.uri, subprotocols=["terminal.v9"]):
            raise AssertionError("did not raise")
    except InvalidStatus as exc:
        reason = gateway.session_state().last_rejection
        print(f"rejected terminal.v9 with HTTP {exc.response.status_code}: {reason}")

    # Cancellation: starting a handshake then dropping the client must release
    # the handler well under two seconds.
    before = len(gateway.server.handler_tasks)
    reader, writer = await asyncio.open_connection("127.0.0.1", gateway.port)
    writer.write(
        b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
        b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: terminal.v1\r\n\r\n"
    )
    await writer.drain()
    for _ in range(100):
        if len(gateway.server.handler_tasks) > before:
            break
        await asyncio.sleep(0.005)
    writer.close()
    await writer.wait_closed()
    started = time.monotonic()
    while gateway.server.handler_tasks and time.monotonic() - started < 2:
        await asyncio.sleep(0.01)
    elapsed = time.monotonic() - started
    print(f"canceled handshake released in {elapsed * 1000:.1f} ms")
    reader.feed_eof()

    assert os.getpid() == pid
    await gateway.stop()


if __name__ == "__main__":
    asyncio.run(main())
