"""Tests for generation-scoped access log formatting and terminal records.

These tests only depend on aiohttp and pytest; every async scenario runs in
its own ``asyncio.run`` so the file can be collected with a minimal pytest
install (``pytest -c /dev/null --noconftest``) as well as the full suite.
The broader incident scenario and the P95 guard live in
``lab_probes/acceptance.py``.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable
from typing import Any

from aiohttp import ClientSession, ClientTimeout, web
from aiohttp.web_log import AccessLogger

_TAG_RE = re.compile(r"[?&]tag=([^\s&]+)")


class RecordingHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def entries(self) -> list[tuple[str, dict[str, Any]]]:
        result = []
        for record in self.records:
            extras = {
                key: getattr(record, key, None)
                for key in ("response_status", "response_size", "first_request_line")
            }
            result.append((record.getMessage(), extras))
        return result

    def by_tag(self) -> dict[str, list[tuple[str, dict[str, Any]]]]:
        grouped: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        for message, extras in self.entries():
            line = extras.get("first_request_line") or ""
            match = _TAG_RE.search(line)
            if match:
                grouped.setdefault(match.group(1), []).append((message, extras))
        return grouped


def make_logger() -> tuple[logging.Logger, RecordingHandler]:
    logger = logging.getLogger(f"test-access-gen-{id(object())}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = RecordingHandler()
    logger.addHandler(handler)
    return logger, handler


def test_format_generation_snapshot_is_bound_to_its_generation() -> None:
    logger = logging.getLogger("test-access-gen-unit")
    access_logger = AccessLogger(logger, "V1 %s %b")
    assert access_logger.format_generation == 0
    first = access_logger.current_format
    assert first.source == "V1 %s %b"

    generation = access_logger.set_format("V2 %s")
    assert generation == 1
    assert access_logger.format_generation == 1
    assert access_logger.log_format == "V2 %s"
    assert access_logger.current_format.source == "V2 %s"

    # The old snapshot stays compilable/renderable with its own template.
    request = _DummyRequest("GET", "/old")
    response = _DummyResponse(200, 12)
    assert first.template % (200, 12) == "V1 200 12"
    assert access_logger.current_format.template % (200,) == "V2 200"
    access_logger.log_generation(request, response, 0.0, first)
    # The dummy logger above has no handlers; just ensure rendering path runs.


class _DummyRequest:
    def __init__(self, method: str, path: str) -> None:
        self.method = method
        self.path_qs = path
        self.version = type("V", (), {"major": 1, "minor": 1})()
        self.headers: dict[str, str] = {}
        self.remote = "127.0.0.1"


class _DummyResponse:
    def __init__(self, status: int, body_length: int) -> None:
        self.status = status
        self._body_length = body_length
        self.headers: dict[str, str] = {}

    @property
    def body_length(self) -> int:
        return self._body_length


def _run(coro: Callable[..., Any]) -> Any:
    return asyncio.run(coro())


def test_server_wide_rotation_binds_new_requests_and_keeps_inflight() -> None:
    async def scenario() -> None:
        access_log, handler = make_logger()
        started = asyncio.Event()
        release = asyncio.Event()

        async def health(request: web.Request) -> web.Response:
            return web.Response(body=b"ok")

        async def slow(request: web.Request) -> web.StreamResponse:
            response = web.StreamResponse()
            await response.prepare(request)
            await response.write(b"F" * 4096)
            started.set()
            await release.wait()
            for _ in range(4):
                await response.write(b"D" * 4096)
                await asyncio.sleep(0.005)
            return response

        app = web.Application()
        app.router.add_get("/health", health)
        app.router.add_get("/slow", slow)
        runner = web.AppRunner(
            app, access_log=access_log, access_log_format="V1 %s %b %r"
        )
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        base = f"http://127.0.0.1:{runner.addresses[0][1]}"
        try:
            async with ClientSession() as session:
                slow_task = asyncio.create_task(
                    session.get(f"{base}/slow?tag=slow-boundary")
                )
                slow_response = await slow_task
                first_chunk = await slow_response.content.readexactly(4096)
                await asyncio.wait_for(started.wait(), 5)

                generation = runner.set_access_log_format("V2 %s %r")
                assert generation == 1

                async with session.get(
                    f"{base}/health?tag=new-after-switch"
                ) as response:
                    assert response.status == 200
                    await response.read()

                release.set()
                rest = await slow_response.read()
                slow_response.close()
                assert len(first_chunk) == 4096
                assert len(rest) == 4 * 4096

                await asyncio.sleep(0.2)

            grouped = handler.by_tag()
            slow_records = grouped["slow-boundary"]
            new_records = grouped["new-after-switch"]
            assert len(slow_records) == 1
            assert slow_records[0][0].startswith("V1 ")
            assert slow_records[0][1]["response_status"] == 200
            assert slow_records[0][1]["response_size"] >= 5 * 4096
            assert len(new_records) == 1
            assert new_records[0][0].startswith("V2 ")
        finally:
            release.set()
            await runner.cleanup()
            access_log.removeHandler(handler)

    _run(scenario)


def test_partial_failure_and_cancel_emit_one_truthful_record() -> None:
    async def scenario() -> None:
        access_log, handler = make_logger()

        async def partial(request: web.Request) -> web.StreamResponse:
            response = web.StreamResponse()
            await response.prepare(request)
            await response.write(b"partial-data")
            await asyncio.sleep(0.05)
            raise RuntimeError("boom after partial")

        async def cancel(request: web.Request) -> web.StreamResponse:
            response = web.StreamResponse()
            await response.prepare(request)
            for _ in range(1000):
                await response.write(b"C" * 4096)
                await asyncio.sleep(0.02)
            return response

        async def health(request: web.Request) -> web.Response:
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_get("/partial", partial)
        app.router.add_get("/cancel", cancel)
        app.router.add_get("/health", health)
        runner = web.AppRunner(
            app, access_log=access_log, access_log_format="X %s %b %r"
        )
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        base = f"http://127.0.0.1:{runner.addresses[0][1]}"
        try:
            async with ClientSession() as session:
                try:
                    async with session.get(f"{base}/partial?tag=partial-1") as response:
                        await response.read()
                except Exception:
                    pass
                try:
                    async with session.get(
                        f"{base}/cancel?tag=cancel-1", timeout=ClientTimeout(total=0.2)
                    ) as response:
                        await response.read()
                except Exception:
                    pass
                async with session.get(f"{base}/health?tag=health-1") as response:
                    assert response.status == 200
                    await response.read()

                deadline = asyncio.get_running_loop().time() + 8
                while asyncio.get_running_loop().time() < deadline:
                    grouped = handler.by_tag()
                    if all(len(grouped.get(tag, [])) == 1 for tag in
                           ("partial-1", "cancel-1", "health-1")):
                        break
                    await asyncio.sleep(0.05)
                await asyncio.sleep(0.3)

            grouped = handler.by_tag()
            for tag, status in (
                ("partial-1", 200),
                ("cancel-1", 200),
                ("health-1", 200),
            ):
                records = grouped.get(tag, [])
                assert len(records) == 1, (tag, records)
                message, extras = records[0]
                assert extras["response_status"] == status, (tag, message)
                assert isinstance(extras["response_size"], int)
                assert extras["response_size"] > 0
                assert tag in extras["first_request_line"]
        finally:
            await runner.cleanup()
            access_log.removeHandler(handler)

    _run(scenario)


def test_disabled_logging_has_no_shared_logger() -> None:
    async def scenario() -> None:
        app = web.Application()

        async def health(request: web.Request) -> web.Response:
            return web.Response(text="ok")

        app.router.add_get("/health", health)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        try:
            assert runner.server is not None
            assert runner.server.access_logger is None
        finally:
            await runner.cleanup()

    _run(scenario)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
