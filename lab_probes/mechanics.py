"""Stock aiohttp mechanics checks for the two-subapp resource incident.

Real HTTP loopback traffic in one process; reports:
  A. one bounded connector slot: a slow request holds the only slot and a
     second request to the same key waits (the shared-batch blocking);
  B. closing a connector while a connection is acquired force-closes the
     borrowed transport (an already-borrowed resource is not preserved).

Evidence script against released aiohttp APIs (before-fix mechanics).
"""

from __future__ import annotations

import asyncio
import os
import time

from aiohttp import ClientSession, TCPConnector, web


def fd_count() -> int:
    proc_fd = f"/proc/{os.getpid()}/fd"
    if os.path.isdir(proc_fd):
        return len(os.listdir(proc_fd))
    try:
        return len(os.listdir("/dev/fd"))
    except OSError:
        return -1


async def slow_server(delay_event: asyncio.Event | None = None,
                      fixed_delay: float | None = None):
    entered = asyncio.Event()

    async def slow(request: web.Request) -> web.Response:
        entered.set()
        if delay_event is not None:
            await delay_event.wait()
        if fixed_delay is not None:
            await asyncio.sleep(fixed_delay)
        return web.Response(text="slow-done")

    async def fast(request: web.Request) -> web.Response:
        return web.Response(text="fast-ok")

    app = web.Application()
    app.router.add_get("/slow", slow)
    app.router.add_get("/fast", fast)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, runner.addresses[0][1], entered


async def experiment_a_blocking(port: int, release: asyncio.Event) -> None:
    connector = TCPConnector(limit=1, limit_per_host=1)
    base = f"http://127.0.0.1:{port}"
    async with ClientSession(connector=connector) as session:
        slow_task = asyncio.create_task(session.get(f"{base}/slow"))
        await asyncio.sleep(0.3)
        fast_started = time.perf_counter()
        fast_task = asyncio.create_task(session.get(f"{base}/fast"))
        await asyncio.sleep(0.3)
        fast_queued = not fast_task.done()
        release.set()
        slow_resp = await slow_task
        await slow_resp.read()
        slow_resp.release()
        fast_resp = await fast_task
        body = await fast_resp.read()
        fast_resp.release()
        waited_ms = (time.perf_counter() - fast_started) * 1000
        print(
            f"A blocking: fast_queued_during_slow_hold={fast_queued} "
            f"fast_total_ms={waited_ms:.1f} body={body!r} "
            f"acquired_after={len(connector._acquired)}",
            flush=True,
        )
    await connector.close()


async def experiment_b_close_during_borrow() -> None:
    runner, port, entered = await slow_server(fixed_delay=5.0)
    connector = TCPConnector(limit=2)
    base = f"http://127.0.0.1:{port}"
    outcome: dict[str, object] = {}
    async with ClientSession(connector=connector) as session:
        task = asyncio.create_task(session.get(f"{base}/slow"))
        await entered.wait()
        await asyncio.sleep(0.2)
        outcome["acquired_before_close"] = len(connector._acquired)
        outcome["fds_before_close"] = fd_count()
        await connector.close()
        outcome["fds_at_close"] = fd_count()
        try:
            resp = await asyncio.wait_for(task, timeout=2)
            outcome["client_outcome"] = f"response {resp.status}"
            resp.release()
        except BaseException as exc:  # noqa: BLE001 - report terminal
            outcome["client_outcome"] = f"{type(exc).__name__}: {str(exc)[:120]}"
        await asyncio.sleep(0.2)
        outcome["acquired_after_close"] = len(connector._acquired)
        outcome["fds_after_settle"] = fd_count()
    await runner.cleanup()
    await asyncio.sleep(0.3)
    outcome["fds_after_server_cleanup"] = fd_count()
    print("B close-during-borrow:", outcome, flush=True)


async def main() -> None:
    print(f"fd_count baseline={fd_count()} python={os.sys.version.split()[0]}")
    release = asyncio.Event()
    runner, port, entered = await slow_server(delay_event=release)
    try:
        await experiment_a_blocking(port, release)
        await experiment_b_close_during_borrow()
    finally:
        release.set()
        await runner.cleanup()
        await asyncio.sleep(0.3)
    print(f"fd_count final={fd_count()}")


if __name__ == "__main__":
    asyncio.run(main())
