"""End-to-end acceptance for generation-scoped access log transactions.

Scenario from the incident report ("高峰轮换访问日志格式的事务边界"):

* the reporting service temporarily adds a downstream-latency column to its
  access log format (V1, with ``%{X-Downstream-Ms}o`` and ``%P``);
* during peak traffic the format is rotated to a plain V2 and later switched
  back to V1 *without restarting the process* (same PID, connections and the
  download already in flight keep running);
* a request that fails after part of its response was sent, and a client that
  cancels a slow download, each leave exactly one access record whose status
  and byte count match what actually went out;
* requests accepted after a format registration are attributed to their own
  format generation, including requests reused over the same keep-alive
  connection; a download bound to V1 before the switch still logs as V1;
* a slow external log sink behind a queue/pipeline must not move the healthy
  request P95 by more than 10%.

Run from the repository root with the tree's aiohttp:

    python3 lab_probes/acceptance.py

Exits non-zero if any acceptance check fails. The module also exposes
``main()`` and reusable helpers so review probes can import and drive it.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import logging.handlers
import os
import queue
import re
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web
from aiohttp.abc import AbstractAsyncAccessLogger
from aiohttp.test_utils import RawTestServer

FMT_V1 = (
    "V1 pid=%P status=%s bytes=%b req=%r down=%{X-Downstream-Ms}o us=%D"
)
FMT_V2 = "V2 status=%s bytes=%b req=%r"

HEALTH_BODY = b"healthy"
P95_RATIO_LIMIT = 1.10
PERF_WORKERS = 8
PERF_WARMUP = 200
PERF_ROUND_SAMPLES = 1200
PERF_ROUNDS_PER_MODE = 2
PERF_SLOW_SINK_MS = 5.0

_TAG_RE = re.compile(r"[?&]tag=([^\s&]+)")
_V1_RE = re.compile(
    r"^V1 pid=<(\d+)> status=(\d+) bytes=(\d+) req=(.*?) down=(-?\d+|-) us=(\d+)$"
)
_V2_RE = re.compile(r"^V2 status=(\d+) bytes=(\d+) req=(.*)$")


class Checker:
    def __init__(self) -> None:
        self.checks: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(ok), detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}".rstrip(), flush=True)
        return bool(ok)

    def failed(self) -> list[tuple[str, bool, str]]:
        return [c for c in self.checks if not c[1]]


async def wait_for(predicate: Any, timeout: float, label: str) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"timed out waiting for {label}")


class RecordHandler(logging.Handler):
    """Keeps every emitted access record with its structured extra fields."""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def access_entries(self) -> list[tuple[str, dict[str, Any]]]:
        entries: list[tuple[str, dict[str, Any]]] = []
        for record in self.records:
            extras = {
                key: getattr(record, key, None)
                for key in (
                    "response_status",
                    "response_size",
                    "first_request_line",
                    "process_id",
                    "request_time_micro",
                    "response_header",
                )
            }
            entries.append((record.getMessage(), extras))
        return entries


def make_access_logger(log_path: Path) -> tuple[logging.Logger, logging.FileHandler, RecordHandler]:
    logger = logging.getLogger(f"acceptance-access-{os.getpid()}-{uuid.uuid4().hex}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    file_handler = logging.FileHandler(log_path, mode="w", encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(message)s"))
    record_handler = RecordHandler()
    logger.addHandler(file_handler)
    logger.addHandler(record_handler)
    return logger, file_handler, record_handler


def tag_of(first_request_line: str | None) -> str | None:
    if not first_request_line:
        return None
    match = _TAG_RE.search(first_request_line)
    return match.group(1) if match else None


class RawConn:
    """Minimal keep-alive HTTP/1.1 client over one persistent socket."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer

    @classmethod
    async def connect(cls, port: int) -> "RawConn":
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        return cls(reader, writer)

    async def request(self, target: str, *, close: bool = False) -> tuple[int, dict[str, str], bytes, bytes]:
        connection = "close" if close else "keep-alive"
        request_line = (
            f"GET {target} HTTP/1.1\r\nHost: report\r\nConnection: {connection}\r\n\r\n"
        )
        self.writer.write(request_line.encode("ascii"))
        await self.writer.drain()

        status_line = await self.reader.readline()
        if not status_line:
            raise ConnectionError("raw connection closed before status line")
        status = int(status_line.split()[1])
        header_lines: list[bytes] = []
        headers: dict[str, str] = {}
        while True:
            line = await self.reader.readline()
            if line in (b"\r\n", b"", None):
                break
            header_lines.append(line)
            text = line.decode("iso-8859-1").rstrip("\r\n")
            if ":" in text:
                name, value = text.split(":", 1)
                headers[name.strip().lower()] = value.strip()

        if "content-length" in headers:
            body = await self.reader.readexactly(int(headers["content-length"]))
        elif headers.get("transfer-encoding", "").lower() == "chunked":
            chunks = []
            while True:
                size_line = await self.reader.readline()
                size = int(size_line.split(b";", 1)[0], 16)
                if size == 0:
                    await self.reader.readline()
                    break
                chunks.append(await self.reader.readexactly(size))
                await self.reader.readline()
            body = b"".join(chunks)
        else:
            body = await self.reader.read()

        wire_head = status_line + b"".join(header_lines) + b"\r\n"
        return status, headers, body, wire_head + body

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.writer.close()


def build_report_app() -> tuple[web.Application, dict[str, Any]]:
    state: dict[str, Any] = {
        "dl_started": asyncio.Event(),
        "dl_release": asyncio.Event(),
        "partial_count": 0,
        "cancel_count": 0,
    }

    async def health(request: web.Request) -> web.Response:
        return web.Response(body=HEALTH_BODY)

    async def report(request: web.Request) -> web.Response:
        loop = asyncio.get_running_loop()
        started = loop.time()
        await asyncio.sleep(0.003)  # simulated downstream report call
        downstream_ms = max(1, int((loop.time() - started) * 1000))
        return web.json_response(
            {"ok": True, "downstream_ms": downstream_ms},
            headers={"X-Downstream-Ms": str(downstream_ms)},
        )

    async def partial(request: web.Request) -> web.StreamResponse:
        state["partial_count"] += 1
        response = web.StreamResponse(status=200)
        await response.prepare(request)
        await response.write(b"partial-data")
        await asyncio.sleep(0.05)
        raise RuntimeError("report handler failed after partial response")

    async def download(request: web.Request) -> web.StreamResponse:
        chunks = int(request.query.get("chunks", "10"))
        size = int(request.query.get("size", "4096"))
        delay = float(request.query.get("delay", "0.01"))
        gated = request.query.get("gate") == "1"
        response = web.StreamResponse(status=200)
        await response.prepare(request)
        await response.write(b"F" * size)
        if gated:
            state["dl_started"].set()
            await state["dl_release"].wait()
        for _ in range(chunks):
            await response.write(b"D" * size)
            if delay:
                await asyncio.sleep(delay)
        return response

    async def cancel(request: web.Request) -> web.StreamResponse:
        state["cancel_count"] += 1
        response = web.StreamResponse(status=200)
        await response.prepare(request)
        for _ in range(1000):
            await response.write(b"C" * 4096)
            await asyncio.sleep(0.02)
        return response

    async def admin_format(request: web.Request) -> web.Response:
        payload = await request.json()
        fmt = payload["format"]
        runner = request.app["runner"]
        generation = runner.set_access_log_format(fmt)
        server = runner.server
        current = server.access_logger if server is not None else None
        return web.json_response(
            {
                "generation": generation,
                "pid": os.getpid(),
                "format": current.log_format if current is not None else fmt,
            }
        )

    async def admin_state(request: web.Request) -> web.Response:
        runner = request.app["runner"]
        server = runner.server
        current = server.access_logger if server is not None else None
        return web.json_response(
            {
                "pid": os.getpid(),
                "generation": current.format_generation if current is not None else None,
                "format": current.log_format if current is not None else None,
            }
        )

    app = web.Application()
    app.router.add_get("/health", health)
    app.router.add_get("/report", report)
    app.router.add_get("/partial", partial)
    app.router.add_get("/download", download)
    app.router.add_get("/cancel", cancel)
    app.router.add_post("/admin/format", admin_format)
    app.router.add_get("/admin/state", admin_state)
    app["state"] = state
    return app, state


@dataclass
class PerfResult:
    p50_ms: float
    p95_ms: float
    samples: int


def percentile(values: list[float], ratio: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, int(round(ratio * (len(ordered) - 1))))
    return ordered[index] * 1000.0


class SlowShipHandler(logging.Handler):
    """Ships formatted records to a (simulated) slow external log endpoint."""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.lines: list[str] = []
        self.delay = 0.0

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())
        if self.delay:
            time.sleep(self.delay)


async def run_p95_benchmark(checks: Checker) -> dict[str, Any]:
    log_queue: queue.Queue[logging.LogRecord] = queue.Queue(-1)
    ship = SlowShipHandler()
    listener = logging.handlers.QueueListener(log_queue, ship)
    listener.start()

    perf_logger = logging.getLogger(f"acceptance-perf-{uuid.uuid4().hex}")
    perf_logger.setLevel(logging.INFO)
    perf_logger.propagate = False
    queue_handler = logging.handlers.QueueHandler(log_queue)
    perf_logger.addHandler(queue_handler)

    async def health(request: web.Request) -> web.Response:
        return web.Response(body=HEALTH_BODY)

    app = web.Application()
    app.router.add_get("/health", health)
    runner = web.AppRunner(app, access_log=perf_logger, access_log_format="PERF status=%s bytes=%b req=%r")
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    base = f"http://127.0.0.1:{runner.addresses[0][1]}"

    connector = TCPConnector(limit=PERF_WORKERS, limit_per_host=PERF_WORKERS)
    session = ClientSession(connector=connector, timeout=ClientTimeout(total=30))
    request_counter = 0
    counter_lock = asyncio.Lock()

    async def one_request() -> float:
        nonlocal request_counter
        async with counter_lock:
            request_counter += 1
            tag = request_counter
        started = time.perf_counter()
        async with session.get(f"{base}/health?tag=perf-{tag}") as response:
            await response.read()
        return time.perf_counter() - started

    async def worker(latencies: list[float], count: int) -> None:
        for _ in range(count):
            latencies.append(await one_request())

    async def run_round(count: int) -> PerfResult:
        latencies: list[float] = []
        workers = [asyncio.create_task(worker(latencies, count // PERF_WORKERS)) for _ in range(PERF_WORKERS)]
        await asyncio.gather(*workers)
        return PerfResult(
            p50_ms=percentile(latencies, 0.50),
            p95_ms=percentile(latencies, 0.95),
            samples=len(latencies),
        )

    total_requests = 0
    try:
        # Warm-up on the fast sink so connections and caches are hot.
        warm = await run_round(PERF_WARMUP)
        total_requests = warm.samples

        fast_p95: list[float] = []
        slow_p95: list[float] = []
        round_log: list[dict[str, Any]] = []
        # Interleave modes to average out scheduling/load drift.
        for round_index in range(PERF_ROUNDS_PER_MODE * 2):
            slow_mode = round_index % 2 == 1
            ship.delay = PERF_SLOW_SINK_MS / 1000.0 if slow_mode else 0.0
            result = await run_round(PERF_ROUND_SAMPLES)
            total_requests += result.samples
            round_log.append({"slow_sink": slow_mode, **result.__dict__})
            (slow_p95 if slow_mode else fast_p95).append(result.p95_ms)

        fast_median = sorted(fast_p95)[len(fast_p95) // 2]
        slow_median = sorted(slow_p95)[len(slow_p95) // 2]
        ratio = slow_median / fast_median if fast_median > 0 else float("inf")
        checks.check(
            "healthy_p95_with_slow_log_sink_increase_below_10pct",
            ratio < P95_RATIO_LIMIT,
            f"p95_fast_median={fast_median:.3f}ms p95_slow_median={slow_median:.3f}ms "
            f"ratio={ratio:.3f} limit<{P95_RATIO_LIMIT} rounds={round_log}",
        )
    finally:
        # Stop the slow shipping thread only after the benchmark; the listener
        # drains every queued record before stop() returns.
        ship.delay = 0.0
        await session.close()
        await runner.cleanup()
        queue_handler.close()
        perf_logger.removeHandler(queue_handler)
        listener.stop()

    shipped = len(ship.lines)
    checks.check(
        "slow_pipeline_delivers_every_record_once",
        shipped == total_requests,
        f"shipped={shipped} expected={total_requests}",
    )
    return {
        "fast_p95_ms": fast_median,
        "slow_p95_ms": slow_median,
        "ratio": ratio,
        "rounds": round_log,
        "shipped": shipped,
        "expected_requests": total_requests,
    }


class PipelineAsyncLogger(AbstractAsyncAccessLogger):
    """Async access logger that hands events to a slow background consumer."""

    events: list[dict[str, Any]] = []
    queue: asyncio.Queue[dict[str, Any]] | None = None
    worker: asyncio.Task[None] | None = None
    delay = 0.01

    @classmethod
    async def start(cls) -> None:
        cls.events = []
        cls.queue = asyncio.Queue()

        async def consume() -> None:
            assert cls.queue is not None
            while True:
                event = await cls.queue.get()
                await asyncio.sleep(cls.delay)
                cls.events.append(event)
                cls.queue.task_done()

        cls.worker = asyncio.create_task(consume())

    @classmethod
    async def stop(cls) -> None:
        if cls.queue is not None:
            await cls.queue.join()
        if cls.worker is not None:
            cls.worker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await cls.worker
        cls.worker = None
        cls.queue = None

    async def log(self, request: web.BaseRequest, response: web.StreamResponse, request_start: float) -> None:
        if self.queue is None:
            return
        # Snapshot immutable facts at the terminal point; the slow consumer
        # must never see a reused request/protocol object.
        await self.queue.put(
            {
                "line": request.path_qs,
                "path": request.path_qs,
                "status": response.status,
                "size": response.body_length,
            }
        )


async def run_pipeline_identity(checks: Checker, port_hint: int) -> dict[str, Any]:
    await PipelineAsyncLogger.start()

    async def handler(request: web.BaseRequest) -> web.StreamResponse:
        if request.path == "/health":
            return web.Response(body=HEALTH_BODY)
        if request.path == "/slow":
            response = web.StreamResponse()
            await response.prepare(request)
            for _ in range(6):
                await response.write(b"P" * 1024)
                await asyncio.sleep(0.01)
            return response
        if request.path == "/cancel":
            response = web.StreamResponse()
            await response.prepare(request)
            for _ in range(100):
                await response.write(b"X" * 1024)
                await asyncio.sleep(0.02)
            return response
        return web.Response(status=404, text="nope")

    server = RawTestServer(handler, host="127.0.0.1", port=0)
    await server.start_server(access_log_class=PipelineAsyncLogger)
    port = server.port
    base = f"http://127.0.0.1:{port}"
    expected: dict[str, tuple[str, int]] = {}
    try:
        async with ClientSession(timeout=ClientTimeout(total=10)) as session:
            for index in range(24):
                tag = f"pipe-h{index}"
                expected[tag] = ("/health", 200)
                async with session.get(f"{base}/health?tag={tag}") as response:
                    await response.read()
            for index in range(4):
                tag = f"pipe-d{index}"
                expected[tag] = ("/slow", 200)
                async with session.get(f"{base}/slow?tag={tag}") as response:
                    body = await response.read()
                assert len(body) == 6 * 1024
            for index in range(2):
                tag = f"pipe-c{index}"
                expected[tag] = ("/cancel", 200)
                try:
                    async with session.get(
                        f"{base}/cancel?tag={tag}", timeout=ClientTimeout(total=0.15)
                    ) as response:
                        await response.read()
                except Exception:
                    pass
        await wait_for(lambda: len(PipelineAsyncLogger.events) >= len(expected), 8.0, "pipeline events")
        await asyncio.sleep(0.3)
    finally:
        await server.close()
        await PipelineAsyncLogger.stop()

    by_tag: dict[str, list[dict[str, Any]]] = {}
    for event in PipelineAsyncLogger.events:
        tag = tag_of(event["line"])
        by_tag.setdefault(tag or "?", []).append(event)

    mismatches: list[str] = []
    for tag, (path, status) in expected.items():
        events = by_tag.get(tag, [])
        if len(events) != 1:
            mismatches.append(f"{tag}: count={len(events)}")
            continue
        event = events[0]
        if event["path"].split("?")[0] != path or event["status"] != status:
            mismatches.append(f"{tag}: got {event} expected {path}/{status}")
    extra = set(by_tag) - set(expected) - {"?"}
    checks.check(
        "slow_async_pipeline_attributes_each_event_to_its_own_request",
        not mismatches and not extra and len(PipelineAsyncLogger.events) == len(expected),
        f"events={len(PipelineAsyncLogger.events)} mismatches={mismatches} extra={sorted(extra)}",
    )
    return {"events": len(PipelineAsyncLogger.events), "expected": len(expected)}


async def main() -> int:
    checks = Checker()
    started_at = time.perf_counter()
    pid_before = os.getpid()
    log_path = Path(os.environ.get("ACCEPTANCE_LOG", str(Path(__file__).with_name("acceptance_access.log"))))
    if log_path.exists():
        log_path.unlink()
    print(f"acceptance pid={pid_before} python={sys.version.split()[0]} log={log_path}", flush=True)

    access_logger, file_handler, record_handler = make_access_logger(log_path)
    app, state = build_report_app()
    runner = web.AppRunner(
        app,
        access_log=access_logger,
        access_log_format=FMT_V1,
    )
    app["runner"] = runner
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = runner.addresses[0][1]
    base = f"http://127.0.0.1:{port}"
    prober = ClientSession(timeout=ClientTimeout(total=20))

    def entries_by_tag() -> dict[str, list[tuple[str, dict[str, Any]]]]:
        result: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        for message, extras in record_handler.access_entries():
            tag = tag_of(extras.get("first_request_line"))
            if tag:
                result.setdefault(tag, []).append((message, extras))
        return result

    try:
        # 1. Exact wire-byte accounting for a completed JSON report (V1).
        raw = await RawConn.connect(port)
        try:
            status, headers, body, wire = await raw.request(
                "/report?tag=raw-report", close=True
            )
        finally:
            raw.close()
        await wait_for(lambda: "raw-report" in entries_by_tag(), 5.0, "raw report record")
        raw_entries = entries_by_tag().get("raw-report", [])
        raw_ok = (
            status == 200
            and headers.get("x-downstream-ms") is not None
            and len(raw_entries) == 1
            and raw_entries[0][1].get("response_status") == 200
            and raw_entries[0][1].get("response_size") == len(wire)
            and raw_entries[0][0].startswith("V1 pid=<%d>" % pid_before)
        )
        checks.check(
            "completed_report_one_record_matching_exact_wire_bytes_and_status",
            raw_ok,
            f"status={status} wire_bytes={len(wire)} entries={[(m, e.get('response_size')) for m, e in raw_entries]}",
        )

        # 2. Gated active download crosses a format rotation; it keeps V1 and
        #    still delivers every byte; the new health request gets V2.
        dl_task = asyncio.create_task(prober.get(f"{base}/download?tag=boundary&gate=1"))
        dl_response = await dl_task
        first_chunk = await dl_response.content.readexactly(4096)
        await wait_for(state["dl_started"].is_set, 5.0, "boundary download started")
        rotation = await prober.post(f"{base}/admin/format", json={"format": FMT_V2})
        rotation_data = await rotation.json()
        rotation.close()
        checks.check(
            "format_registration_returns_new_generation_same_pid",
            rotation.status == 200 and rotation_data.get("pid") == pid_before
            and rotation_data.get("generation") == 1,
            f"data={rotation_data}",
        )
        async with prober.get(f"{base}/health?tag=during-v2") as response:
            during_status = response.status
            await response.read()
        state["dl_release"].set()
        rest = await dl_response.read()
        dl_body = first_chunk + rest
        dl_response.close()
        await wait_for(lambda: len(entries_by_tag().get("boundary", [])) == 1, 5.0, "boundary record")
        boundary_entries = entries_by_tag().get("boundary", [])
        during_entries = entries_by_tag().get("during-v2", [])
        boundary_ok = (
            len(dl_body) == 4096 + 10 * 4096
            and len(boundary_entries) == 1
            and boundary_entries[0][0].startswith("V1 ")
            and boundary_entries[0][1].get("response_status") == 200
            and boundary_entries[0][1].get("response_size", 0) >= len(dl_body)
        )
        checks.check(
            "active_download_survives_rotation_and_keeps_its_own_format_generation",
            boundary_ok,
            f"body={len(dl_body)} entries={[(m[:60], e.get('response_size')) for m, e in boundary_entries]}",
        )
        checks.check(
            "new_request_after_registration_uses_new_format",
            during_status == 200 and len(during_entries) == 1
            and during_entries[0][0].startswith("V2 ")
            and during_entries[0][1].get("response_status") == 200,
            f"entries={[m[:60] for m, _ in during_entries]}",
        )

        # 3. Same persistent keep-alive connections span V1 -> V2 -> V1;
        #    every request is attributed to the generation active at acceptance.
        reset_v1 = await prober.post(f"{base}/admin/format", json={"format": FMT_V1})
        await reset_v1.json()
        reset_v1.close()
        conns = [await RawConn.connect(port) for _ in range(4)]
        try:
            for index, conn in enumerate(conns):
                status, _, body, _ = await conn.request(f"/health?tag=keepA{index}")
                assert status == 200 and body == HEALTH_BODY

            switch_v2 = await prober.post(f"{base}/admin/format", json={"format": FMT_V2})
            await switch_v2.json()
            switch_v2.close()
            for index, conn in enumerate(conns):
                status, _, body, _ = await conn.request(f"/health?tag=keepB{index}")
                assert status == 200 and body == HEALTH_BODY

            restore = await prober.post(f"{base}/admin/format", json={"format": FMT_V1})
            restore_data = await restore.json()
            restore.close()
            checks.check(
                "switch_back_registers_original_format_without_process_change",
                restore.status == 200 and restore_data.get("pid") == pid_before
                and restore_data.get("format") == FMT_V1,
                f"data={restore_data}",
            )
            for index, conn in enumerate(conns):
                status, _, body, _ = await conn.request(f"/health?tag=keepC{index}")
                assert status == 200 and body == HEALTH_BODY
        finally:
            for conn in conns:
                conn.close()
        await asyncio.sleep(0.2)
        keep_map = entries_by_tag()
        keep_ok = True
        keep_detail = []
        for index in range(4):
            for tag, prefix in ((f"keepA{index}", "V1 "), (f"keepB{index}", "V2 "), (f"keepC{index}", "V1 ")):
                entries = keep_map.get(tag, [])
                good = len(entries) == 1 and entries[0][0].startswith(prefix)
                keep_ok = keep_ok and good
                keep_detail.append(f"{tag}:{entries[0][0][:24] if entries else 'MISSING'}")
        checks.check(
            "reused_connections_attribute_each_request_to_its_generation",
            keep_ok,
            " ".join(keep_detail),
        )

        # 4. Mixed traffic: finite reports/downloads, partial send failure and
        #    client-cancelled downloads, followed by new health requests on the
        #    same client pool. Every tag gets exactly one truthful record.
        expected_status: dict[str, int] = {}
        async with ClientSession(connector=TCPConnector(limit=16), timeout=ClientTimeout(total=10)) as pool:
            for index in range(10):
                tag = f"mix-h{index}"
                expected_status[tag] = 200
                async with pool.get(f"{base}/health?tag={tag}") as response:
                    await response.read()
            for index in range(5):
                tag = f"mix-r{index}"
                expected_status[tag] = 200
                async with pool.get(f"{base}/report?tag={tag}") as response:
                    await response.read()
            for index in range(3):
                tag = f"mix-d{index}"
                expected_status[tag] = 200
                async with pool.get(f"{base}/download?tag={tag}&chunks=8&delay=0.01") as response:
                    body = await response.read()
                assert len(body) == (1 + 8) * 4096
            for index in range(2):
                tag = f"mix-p{index}"
                expected_status[tag] = 200  # 200 head was already committed
                try:
                    async with pool.get(f"{base}/partial?tag={tag}") as response:
                        await response.read()
                except Exception:
                    pass
            for index in range(2):
                tag = f"mix-c{index}"
                expected_status[tag] = 200  # committed 200 before cancellation
                try:
                    async with pool.get(
                        f"{base}/cancel?tag={tag}", timeout=ClientTimeout(total=0.2)
                    ) as response:
                        await response.read()
                except Exception:
                    pass
            for index in range(10):
                tag = f"mix-after{index}"
                expected_status[tag] = 200
                async with pool.get(f"{base}/health?tag={tag}") as response:
                    await response.read()

        def all_mixed_records() -> bool:
            current = entries_by_tag()
            return all(len(current.get(tag, [])) == 1 for tag in expected_status)

        await wait_for(all_mixed_records, 8.0, "all mixed records")
        await asyncio.sleep(0.4)
        mixed_map = entries_by_tag()
        mixed_problems: list[str] = []
        for tag, expected in expected_status.items():
            entries = mixed_map.get(tag, [])
            if len(entries) != 1:
                mixed_problems.append(f"{tag}:count={len(entries)}")
                continue
            message, extras = entries[0]
            if extras.get("response_status") != expected:
                mixed_problems.append(
                    f"{tag}:status={extras.get('response_status')} expected={expected} line={message[:80]}"
                )
            if not isinstance(extras.get("response_size"), int) or extras["response_size"] <= 0:
                mixed_problems.append(f"{tag}:bad_size={extras.get('response_size')}")
            if tag.startswith("mix-p") and "partial" not in extras.get("first_request_line", ""):
                mixed_problems.append(f"{tag}:misattributed line={message[:80]}")
            if tag.startswith("mix-c") and "/cancel" not in extras.get("first_request_line", ""):
                mixed_problems.append(f"{tag}:misattributed line={message[:80]}")
        checks.check(
            "mixed_traffic_each_request_has_one_truthful_record",
            not mixed_problems,
            f"tags={len(expected_status)} problems={mixed_problems[:8]}",
        )

        # 5. Output file contains only well-formed generation lines, one per
        #    emitted record, with a stable PID and no error logging.
        file_text = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
        file_lines = [line for line in file_text.splitlines() if line.strip()]
        access_entries = record_handler.access_entries()
        bad_lines = [line for line in file_lines if not (_V1_RE.match(line) or _V2_RE.match(line))]
        pid_lines = {int(m.group(1)) for line in file_lines if (m := _V1_RE.match(line))}
        error_records = [r for r in record_handler.records if r.levelno >= logging.ERROR]
        checks.check(
            "output_file_lines_are_well_formed_and_pid_stable",
            len(file_lines) == len(access_entries)
            and not bad_lines
            and pid_lines <= {pid_before}
            and not error_records,
            f"file_lines={len(file_lines)} handler_records={len(access_entries)} "
            f"bad={bad_lines[:2]} pids={pid_lines} errors={len(error_records)}",
        )

        state_data = await (await prober.get(f"{base}/admin/state")).json()
        checks.check(
            "admin_state_reports_original_pid",
            state_data.get("pid") == pid_before and os.getpid() == pid_before,
            f"state={state_data} os.getpid={os.getpid()}",
        )

        # 6. Slow async logging pipeline keeps event identity under reuse.
        pipeline_summary = await run_pipeline_identity(checks, port)

        # 7. P95 guard with a slow log sink behind a queue.
        perf_summary = await run_p95_benchmark(checks)

        summary = {
            "pid_before": pid_before,
            "elapsed_seconds": round(time.perf_counter() - started_at, 2),
            "main_records": len(access_entries),
            "file_lines": len(file_lines),
            "checks_total": len(checks.checks),
            "checks_failed": len(checks.failed()),
            "pipeline": pipeline_summary,
            "perf": perf_summary,
            "log_path": str(log_path),
        }
        print("ACCEPTANCE_SUMMARY " + json.dumps(summary, ensure_ascii=False), flush=True)
        result = "PASS" if not checks.failed() else "FAIL"
        print(f"ACCEPTANCE_RESULT {result}", flush=True)
        return 0 if not checks.failed() else 1
    finally:
        await prober.close()
        await runner.cleanup()
        file_handler.close()
        access_logger.removeHandler(file_handler)
        access_logger.removeHandler(record_handler)


if __name__ == "__main__":
    try:
        exit_code = asyncio.run(main())
    except Exception as exc:  # noqa: BLE001 - top-level probe failure
        print(f"ACCEPTANCE_ERROR {type(exc).__name__}: {exc}", flush=True)
        import traceback

        traceback.print_exc()
        exit_code = 2
    sys.exit(exit_code)
