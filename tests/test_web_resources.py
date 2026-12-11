"""Tests for application-grouped resource generations (``aiohttp.web_resources``).

The pure lifecycle/accounting tests run without a network.  The loopback test
exercises two real sub-applications and the canonical acceptance probe is run
as a subprocess so the whole incident scenario stays covered.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web
from aiohttp.web_resources import (
    ResourceGroup,
    ResourceGroupUnavailable,
    ResourceRegistry,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ACCEPTANCE_SCRIPT = REPO_ROOT / "lab_probes" / "acceptance.py"


def fd_count() -> int:
    proc_fd = f"/proc/{os.getpid()}/fd"
    if os.path.isdir(proc_fd):
        return len(os.listdir(proc_fd))
    with contextlib.suppress(OSError):
        return len(os.listdir("/dev/fd"))
    return -1


async def wait_until(predicate: Any, timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition was not reached")


class TrackedResource:
    def __init__(self, tag: str, closed: list[str]) -> None:
        self.tag = tag
        self._closed = closed
        self.close_count = 0

    async def close(self) -> None:
        self.close_count += 1
        self._closed.append(self.tag)


async def close_session(session: ClientSession) -> None:
    with contextlib.suppress(Exception):
        await session.close()
    with contextlib.suppress(Exception):
        await session.connector.close()


def test_lease_release_is_effective_once() -> None:
    async def scenario() -> None:
        closed: list[str] = []
        registry = ResourceRegistry()
        group = registry.group("batch")
        group.configure(lambda: TrackedResource("r", closed))

        lease = await group.acquire(owner="owner")
        assert lease.release() is True
        assert lease.release() is False
        assert lease.release_calls == 2

        snapshot = group.snapshot()
        assert snapshot.acquired_total == 1
        assert snapshot.returned_completed == 1
        assert snapshot.duplicate_release_calls == 1
        assert snapshot.borrowed == 0
        await registry.aclose()
        assert closed == ["r"]

    asyncio.run(scenario())


def test_generation_swap_preserves_borrowed_resource_until_return() -> None:
    async def scenario() -> None:
        closed: list[str] = []
        registry = ResourceRegistry()
        group = registry.group("report")
        gen_v1 = group.configure(lambda: TrackedResource("v1", closed), config="v1")
        lease = await group.acquire(owner="slow-report")

        gen_v2 = group.configure(lambda: TrackedResource("v2", closed), config="v2")
        assert gen_v2 > gen_v1

        v1_snapshot = next(
            gen for gen in group.snapshot().generations if gen.id == gen_v1
        )
        assert v1_snapshot.state == "draining"
        assert v1_snapshot.outstanding == 1
        assert lease.resource.close_count == 0

        lease.release()
        await group.wait_generation_closed(gen_v1, timeout=5)
        assert closed == ["v1"]
        assert lease.resource.close_count == 1

        async with group.borrow(owner="new-report") as resource:
            assert resource.tag == "v2"
        await registry.aclose()
        assert "v2" in closed

    asyncio.run(scenario())


def test_withdraw_rejects_new_borrow_and_restore_accepts() -> None:
    async def scenario() -> None:
        registry = ResourceRegistry()
        group = registry.group("report")
        group.configure(lambda: object(), config="v1")
        withdrawn = group.withdraw()
        assert withdrawn == 1
        assert group.current_generation is None

        with pytest.raises(ResourceGroupUnavailable):
            await group.acquire()

        restored = group.configure(lambda: object(), config="v2")
        assert restored == 2
        lease = await group.acquire(owner="after-restore")
        assert lease.config == "v2"
        lease.release()
        await registry.aclose()

    asyncio.run(scenario())


def test_limit_queue_is_fifo_and_exposes_owners() -> None:
    async def scenario() -> None:
        registry = ResourceRegistry()
        group = registry.group("batch", limit=1)
        group.configure(lambda: object())
        first = await group.acquire(owner="first")

        second_task = asyncio.create_task(group.acquire(owner="second"))
        await wait_until(lambda: group.snapshot().waiting == 1)
        assert group.snapshot().waiters == ("second",)

        first.release()
        second = await asyncio.wait_for(second_task, timeout=5)
        assert second.owner == "second"
        assert group.snapshot().borrowed == 1
        second.release()
        await registry.aclose()
        snapshot = group.snapshot()
        assert snapshot.acquired_total == 2
        assert snapshot.returned_completed == 2

    asyncio.run(scenario())


def test_cancelled_waiter_leaves_no_queue_or_slot_leak() -> None:
    async def scenario() -> None:
        registry = ResourceRegistry()
        group = registry.group("batch", limit=1)
        group.configure(lambda: object())
        holder = await group.acquire(owner="holder")

        waiting = asyncio.create_task(group.acquire(owner="waiting"))
        await wait_until(lambda: group.snapshot().waiting == 1)
        waiting.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await waiting
        await wait_until(lambda: group.snapshot().waiting == 0)

        holder.release()
        next_lease = await group.acquire(owner="third")
        assert next_lease.owner == "third"
        next_lease.release()
        await registry.aclose()

    asyncio.run(scenario())


def test_cancelled_holder_returns_lease_once_as_cancelled() -> None:
    async def scenario() -> None:
        registry = ResourceRegistry()
        group = registry.group("batch", limit=1)
        group.configure(lambda: object())

        async def holder() -> None:
            async with group.borrow(owner="long-request"):
                await asyncio.Event().wait()

        task = asyncio.create_task(holder())
        await wait_until(lambda: group.snapshot().borrowed == 1)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

        snapshot = group.snapshot()
        assert snapshot.borrowed == 0
        assert snapshot.acquired_total == 1
        assert snapshot.returned_cancelled == 1
        assert snapshot.returned_completed == 0
        await registry.aclose()

    asyncio.run(scenario())


def test_borrow_releases_lease_when_body_raises() -> None:
    async def scenario() -> None:
        registry = ResourceRegistry()
        group = registry.group("batch")
        group.configure(lambda: object())

        with pytest.raises(RuntimeError, match="boom"):
            async with group.borrow(owner="failing"):
                raise RuntimeError("boom")

        snapshot = group.snapshot()
        assert snapshot.acquired_total == 1
        assert snapshot.returned_completed == 1
        assert snapshot.returned_cancelled == 0
        assert snapshot.borrowed == 0
        await registry.aclose()

    asyncio.run(scenario())


def test_limit_serializes_async_factory_and_shares_generation_resource() -> None:
    async def scenario() -> None:
        registry = ResourceRegistry()
        group = registry.group("batch", limit=1)
        creations = 0
        creation_started = asyncio.Event()
        release_creation = asyncio.Event()

        async def factory() -> object:
            nonlocal creations
            creations += 1
            creation_started.set()
            await release_creation.wait()
            return object()

        group.configure(factory)
        first = asyncio.create_task(group.acquire(owner="first"))
        await asyncio.wait_for(creation_started.wait(), timeout=5)

        second = asyncio.create_task(group.acquire(owner="second"))
        await wait_until(lambda: group.snapshot().waiting == 1)
        assert creations == 1

        release_creation.set()
        lease_first = await asyncio.wait_for(first, timeout=5)
        await asyncio.sleep(0.05)
        assert creations == 1
        assert not second.done()

        lease_first.release()
        lease_second = await asyncio.wait_for(second, timeout=5)
        assert creations == 1
        assert lease_second.resource is lease_first.resource
        lease_second.release()
        await registry.aclose()

    asyncio.run(scenario())


def test_registry_cleanup_context_runs_under_app_runner() -> None:
    async def scenario() -> None:
        closed: list[str] = []
        registry = ResourceRegistry()
        app = web.Application()
        app.cleanup_ctx.append(registry.cleanup_context)

        runner = web.AppRunner(app)
        await runner.setup()
        group = registry.group("report")
        group.configure(lambda: TrackedResource("session", closed))
        lease = await group.acquire(owner="startup-check")
        lease.release()
        await runner.cleanup()
        assert group.closed
        assert closed == ["session"]
        assert lease.resource.close_count == 1

    asyncio.run(scenario())


def test_real_http_health_isolated_from_slow_report_and_cancel_return() -> None:
    async def scenario() -> None:
        fd_before = fd_count()
        slow_gate = asyncio.Event()
        slow_entered = asyncio.Event()

        async def downstream_slow(request: web.Request) -> web.Response:
            slow_entered.set()
            await slow_gate.wait()
            return web.json_response({"marker": "slow-done"})

        async def downstream_fast(request: web.Request) -> web.Response:
            return web.json_response({"marker": "fast"})

        downstream = web.Application()
        downstream.router.add_get("/slow", downstream_slow)
        downstream.router.add_get("/fast", downstream_fast)
        downstream_runner = web.AppRunner(downstream)
        await downstream_runner.setup()
        downstream_site = web.TCPSite(downstream_runner, "127.0.0.1", 0)
        await downstream_site.start()
        downstream_base = (
            f"http://127.0.0.1:{downstream_runner.addresses[0][1]}"
        )

        registry = ResourceRegistry()
        report_group = registry.group("report", limit=4)
        health_group = registry.group("health", limit=8)

        def make_session() -> ClientSession:
            return ClientSession(
                connector=TCPConnector(limit=8),
                timeout=ClientTimeout(total=10),
            )

        report_group.configure(
            make_session, config={"base": downstream_base}, closer=close_session
        )
        health_group.configure(
            make_session, config={"base": downstream_base}, closer=close_session
        )

        async def report_run(request: web.Request) -> web.Response:
            lease = await report_group.acquire(owner="report:slow")
            cancelled = False
            try:
                async with lease.resource.get(
                    lease.config["base"] + "/slow"
                ) as response:
                    await response.json()
                return web.json_response({"ok": True})
            except asyncio.CancelledError:
                cancelled = True
                raise
            finally:
                lease.release(cancelled=cancelled)

        async def health_ping(request: web.Request) -> web.Response:
            lease = await health_group.acquire(owner="health:ping")
            try:
                async with lease.resource.get(
                    lease.config["base"] + "/fast"
                ) as response:
                    await response.json()
                return web.json_response({"ok": True, "group": "health"})
            finally:
                lease.release()

        report_app = web.Application()
        report_app.router.add_get("/run", report_run)
        health_app = web.Application()
        health_app.router.add_get("/ping", health_ping)
        root = web.Application()
        root.add_subapp("/report", report_app)
        root.add_subapp("/health", health_app)
        root.cleanup_ctx.append(registry.cleanup_context)

        runner = web.AppRunner(root, handler_cancellation=True)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        base = f"http://127.0.0.1:{runner.addresses[0][1]}"

        prober = ClientSession(connector=TCPConnector(limit=32))
        try:
            # Drive the parked report request with a plain task over the session.
            async def fetch_slow() -> int:
                async with prober.get(f"{base}/report/run") as response:
                    return response.status

            slow_request = asyncio.create_task(fetch_slow())
            await asyncio.wait_for(slow_entered.wait(), timeout=10)
            await wait_until(
                lambda: report_group.snapshot().borrowed == 1, timeout=10
            )

            semaphore = asyncio.Semaphore(10)

            async def health_once() -> int:
                async with semaphore:
                    async with prober.get(f"{base}/health/ping") as response:
                        assert response.status == 200
                        data = await response.json()
                        assert data["group"] == "health"
                        return response.status

            health_statuses = await asyncio.gather(
                *(health_once() for _ in range(40))
            )
            assert health_statuses == [200] * 40

            slow_request.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await slow_request
            await wait_until(
                lambda: report_group.snapshot().returned_cancelled == 1,
                timeout=10,
            )
            slow_gate.set()
        finally:
            await prober.close()
            slow_gate.set()
            await registry.aclose()
            await runner.cleanup()
            await downstream_runner.cleanup()
            await asyncio.sleep(0.3)
            gc.collect()
            await asyncio.sleep(0.2)

        health_snapshot = health_group.snapshot()
        report_snapshot = report_group.snapshot()
        assert health_snapshot.acquired_total == 40
        assert health_snapshot.returned_completed == 40
        assert report_snapshot.acquired_total == 1
        assert report_snapshot.returned_cancelled == 1
        assert report_snapshot.borrowed == 0
        assert fd_count() - fd_before <= 3

    asyncio.run(scenario())


def test_canonical_acceptance_probe_passes() -> None:
    if not ACCEPTANCE_SCRIPT.exists():
        pytest.skip("lab_probes/acceptance.py is not present")
    result = subprocess.run(
        [sys.executable, str(ACCEPTANCE_SCRIPT)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert result.returncode == 0, (
        f"acceptance probe failed\nSTDOUT:\n{result.stdout[-6000:]}\n"
        f"STDERR:\n{result.stderr[-6000:]}"
    )
    assert "ACCEPTANCE_RESULT PASS" in result.stdout
