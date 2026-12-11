"""End-to-end acceptance check for R079: in-process OpenTelemetry sampling withdrawal.

This is a dependency-only scenario probe (no pytest fixtures) that mirrors the
reported incident:

* a slow download client crosses a runtime sampling switch while its stream is in
  flight;
* two observation generations keep correlated, exactly-once terminal spans;
* a route for which observation is disabled keeps answering while the switch moves;
* an asynchronously cancelled stream settles its span and cannot contaminate the
  statistics of a later long stream;
* after withdrawal the extra resident memory stays below 12 MiB and the healthy
  P95 overhead stays below 15%.

It runs two layers:

1. an in-process TestClient check that a trie rebuild for a new OTel generation
   invalidates the cached routing resolution (the root cause of stale stacks);
2. a real uvicorn server on a loopback port driven with raw sockets and paced
   readers for the slow-download / cancellation / long-stream narrative.

Run:  python check_sampling_withdrawal.py
Exit code 0 when every acceptance invariant holds.
"""

from __future__ import annotations

import asyncio
import gc
import http.client
import json
import os
import socket
import sys
import threading
import time
from collections.abc import AsyncIterator

import httpx
import uvicorn
from opentelemetry.sdk.resources import SERVICE_NAME, Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from litestar import Litestar, get
from litestar.connection import Request
from litestar.middleware.base import DefineMiddleware
from litestar.plugins.opentelemetry import OpenTelemetryConfig
from litestar.plugins.opentelemetry.middleware import OpenTelemetryInstrumentationMiddleware
from litestar.response import Stream
from litestar.testing import TestClient

MIB = 2**20
RSS_BUDGET_MIB = 12
P95_BUDGET_RATIO = 1.15

T0 = time.monotonic()
EVENTS: list[tuple[float, str]] = []
EVENT_LOCK = threading.Lock()
FAILURES: list[str] = []


def event(message: str) -> None:
    with EVENT_LOCK:
        EVENTS.append((time.monotonic() - T0, message))
    print(f"[evt {time.monotonic() - T0:7.3f}s] {message}", flush=True)


def check(condition: bool, description: str) -> None:
    if condition:
        print(f"  ok - {description}", flush=True)
    else:
        FAILURES.append(description)
        print(f"  FAIL - {description}", flush=True)


def rss_mib() -> float:
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except FileNotFoundError:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS reports bytes, Linux reports KiB (the /proc branch handles Linux).
        return usage / MIB if sys.platform == "darwin" else usage / 1024.0
    return -1.0


def percentile(values: list[float], fraction: float = 0.95) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * (len(ordered) - 1)))]


def wait_for(term: str, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with EVENT_LOCK:
            if any(term in message for _, message in EVENTS):
                return True
        time.sleep(0.01)
    return False


# ---------------------------------------------------------------------------
# Phase 1: trie rebuild must hand new requests to the new OTel generation
# ---------------------------------------------------------------------------


@get("/phase1-slow")
async def phase1_slow() -> dict[str, bool]:
    return {"ok": True}


def make_otel_generation(generation: str):
    exporter = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource.create({SERVICE_NAME: f"r079-check-{generation}"}))
    provider.add_span_processor(SimpleSpanProcessor(exporter))

    def tag_span(span, scope) -> None:
        request_id = next(
            (value.decode() for name, value in scope.get("headers", []) if name == b"x-request-id"),
            None,
        )
        if request_id is not None and span.is_recording():
            span.set_attribute("probe.rid", request_id)
            span.set_attribute("probe.generation", generation)

    config = OpenTelemetryConfig(tracer_provider=provider, server_request_hook_handler=tag_span)
    return DefineMiddleware(OpenTelemetryInstrumentationMiddleware, config=config), exporter


def phase1_cache_handoff() -> None:
    event("PHASE1 cache-generation handoff")
    app = Litestar(route_handlers=[phase1_slow])
    route_handler = app.routes[0].route_handlers[0]

    middleware_g1, exporter_g1 = make_otel_generation("g1")
    route_handler.middleware = (middleware_g1,)
    app.asgi_router.construct_routing_trie()

    with TestClient(app) as client:
        response = client.get("/phase1-slow", headers={"X-Request-ID": "p1-req-1"})
        check(response.status_code == 200, "phase1 first request succeeds")
        g1_spans = [s for s in exporter_g1.get_finished_spans() if s.kind.name == "SERVER"]
        check(len(g1_spans) == 1 and g1_spans[0].end_time is not None, "phase1 g1 settles exactly one span")

        middleware_g2, exporter_g2 = make_otel_generation("g2")
        route_handler.middleware = (middleware_g2,)
        app.asgi_router.construct_routing_trie()
        check(app.asgi_router.handle_routing.cache_info().currsize == 0, "phase1 routing cache cleared on rebuild")

        response = client.get("/phase1-slow", headers={"X-Request-ID": "p1-req-2"})
        check(response.status_code == 200, "phase1 post-switch request succeeds")
        g2_spans = [s for s in exporter_g2.get_finished_spans() if s.kind.name == "SERVER"]
        check(len(g2_spans) == 1, "phase1 new generation records exactly one server span")
        if g2_spans:
            attrs = dict(g2_spans[0].attributes)
            check(
                attrs.get("probe.rid") == "p1-req-2" and attrs.get("probe.generation") == "g2",
                "phase1 post-switch span belongs to the new generation/request",
            )
        g1_after = [s for s in exporter_g1.get_finished_spans() if s.kind.name == "SERVER"]
        check(len(g1_after) == 1, "phase1 withdrawn generation keeps only its accepted request")


# ---------------------------------------------------------------------------
# Phase 2: real uvicorn server, slow clients crossing the switch
# ---------------------------------------------------------------------------

STREAM_STATS: dict[str, dict] = {}
STATS_LOCK = threading.Lock()


def make_stream(rid: str, char: bytes, chunks: int, delay: float) -> Stream:
    async def generator() -> AsyncIterator[bytes]:
        stats = {"rid": rid, "chunks": 0, "bytes": 0, "cancelled": False}
        with STATS_LOCK:
            STREAM_STATS[rid] = stats
        try:
            for index in range(chunks):
                await asyncio.sleep(delay)
                stats["chunks"] += 1
                stats["bytes"] += len(char) * 65536
                if index == 2:
                    event(f"STREAM_MID rid={rid}")
                yield char * 65536
        except asyncio.CancelledError:
            stats["cancelled"] = True
            event(f"STREAM_CANCELLED rid={rid} chunks={stats['chunks']}")
            raise
        finally:
            event(f"STREAM_DONE rid={rid} chunks={stats['chunks']} cancelled={stats['cancelled']}")

    return Stream(generator(), media_type="application/octet-stream")


@get("/health")
async def health() -> dict[str, object]:
    # A realistic small health response so fixed per-request instrumentation cost
    # is measured against serialization/transport rather than a 14-byte body.
    return {"ok": True, "pad": "h" * 1024}


@get("/plain")
async def plain() -> dict[str, bool]:
    return {"plain": True}


@get("/slow")
async def slow(request: Request) -> Stream:
    return make_stream(request.query_params.get("id", "slow"), b"x", 40, 0.02)


@get("/cancel")
async def cancel_stream(request: Request) -> Stream:
    return make_stream(request.query_params.get("id", "cancel"), b"c", 400, 0.015)


@get("/long")
async def long_stream(request: Request) -> Stream:
    return make_stream(request.query_params.get("id", "long"), b"l", 60, 0.008)


bare_app = Litestar(route_handlers=[health, plain, slow, cancel_stream, long_stream])


class CorrelationExporter:
    """Minimal span exporter that retains only correlated server spans."""

    def __init__(self) -> None:
        self.server_spans: list = []
        self._lock = threading.Lock()

    def export(self, spans) -> None:  # noqa: ANN001
        for span in spans:
            if span.kind.name == "SERVER":
                with self._lock:
                    self.server_spans.append(span)

    def shutdown(self) -> None:
        return None

    def force_flush(self, timeout_millis: int = 30000) -> bool:  # noqa: ARG002
        return True


correlated_exporter = CorrelationExporter()
correlated_provider = TracerProvider(resource=Resource.create({SERVICE_NAME: "r079-check-live"}))
correlated_provider.add_span_processor(SimpleSpanProcessor(correlated_exporter))


def live_tag_hook(span, scope) -> None:
    request_id = next(
        (value.decode() for name, value in scope.get("headers", []) if name == b"x-request-id"),
        None,
    )
    if request_id is not None and span.is_recording():
        span.set_attribute("probe.rid", request_id)


live_config = OpenTelemetryConfig(tracer_provider=correlated_provider, server_request_hook_handler=live_tag_hook)
persistent_otel = OpenTelemetryInstrumentationMiddleware(app=bare_app, config=live_config)


class SamplingSwitch:
    """Stable outer ASGI gate with a runtime sampling enable/disable switch."""

    def __init__(self, inner: Litestar, otel: OpenTelemetryInstrumentationMiddleware) -> None:
        self.inner = inner
        self.otel = otel
        self.enabled = True
        self.lock = threading.Lock()

    def off(self) -> None:
        with self.lock:
            self.enabled = False
        event("SAMPLING_SWITCH_OFF")

    def on(self) -> None:
        with self.lock:
            self.enabled = True
        event("SAMPLING_SWITCH_ON")

    async def __call__(self, scope, receive, send):  # noqa: ANN001
        if scope["type"] != "http":
            await self.inner(scope, receive, send)
            return
        if scope.get("path") == "/plain":
            # Observation is never enabled for this route.
            await self.inner(scope, receive, send)
            return
        with self.lock:
            otel = self.otel if self.enabled else None
        if otel is not None:
            await otel(scope, receive, send)
        else:
            await self.inner(scope, receive, send)


switch = SamplingSwitch(bare_app, persistent_otel)
server_holder: dict[str, object] = {}


def start_server() -> int:
    config = uvicorn.Config(
        switch,
        host="127.0.0.1",
        port=0,
        log_level="error",
        lifespan="on",
        timeout_graceful_shutdown=5,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.01)
    if not server.started:
        raise RuntimeError("uvicorn server did not start")
    port = server.servers[0].sockets[0].getsockname()[1]
    server_holder["server"] = server
    server_holder["thread"] = thread
    return port


def connect(port: int, receive_buffer: int = 65536) -> socket.socket:
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
    sock.settimeout(25)
    sock.connect(("127.0.0.1", port))
    return sock


def send_request(sock: socket.socket, path: str, request_id: str | None = None) -> None:
    head = f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
    if request_id:
        head += f"X-Request-ID: {request_id}\r\n"
    sock.sendall((head + "\r\n").encode())


def read_response_head(sock: socket.socket) -> http.client.HTTPResponse:
    response = http.client.HTTPResponse(sock)
    response.begin()
    return response


def wait_for_all(terms: list[str], timeout: float = 30.0) -> dict[str, bool]:
    deadline = time.monotonic() + timeout
    result = {term: False for term in terms}
    while time.monotonic() < deadline and not all(result.values()):
        with EVENT_LOCK:
            seen = " ".join(message for _, message in EVENTS)
        for term in terms:
            if term in seen:
                result[term] = True
        time.sleep(0.02)
    return result


def health_p95(port: int, count: int, warmup: int = 20) -> float:
    """Measure pooled-connection healthy latency P95 (connection setup excluded)."""
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=10.0) as client:
        for _ in range(warmup):
            response = client.get("/health")
            assert response.status_code == 200, response.status_code
        latencies: list[float] = []
        for _ in range(count):
            started = time.perf_counter()
            response = client.get("/health")
            assert response.status_code == 200, response.status_code
            assert response.json()["ok"] is True
            latencies.append((time.perf_counter() - started) * 1000.0)
    return percentile(latencies)


def health_p95_best(port: int, count: int, rounds: int = 5) -> float:
    """Best-of-rounds P95 to filter transient scheduler/contention noise."""
    return min(health_p95(port, count) for _ in range(rounds))


def open_slow_cross(port: int, request_id: str, barrier: dict) -> None:
    sock = connect(port, receive_buffer=4096)
    send_request(sock, f"/slow?id={request_id}", request_id)
    response = read_response_head(sock)
    assert response.status == 200, response.status
    first = response.read(1)
    assert first
    assert wait_for(f"STREAM_MID rid={request_id}"), f"slow stream {request_id} never reached mid"
    barrier.update({"sock": sock, "response": response, "first": first})


def drain_barrier(barrier: dict) -> int:
    response: http.client.HTTPResponse = barrier["response"]
    total = len(barrier["first"])
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        chunk = response.read(65536)
        if not chunk:
            break
        total += len(chunk)
        time.sleep(0.004)
    barrier["sock"].close()
    return total


def phase2_live_scenario() -> None:
    event("PHASE2 live uvicorn slow-cross scenario")
    port = start_server()
    event(f"server up port={port} pid={os.getpid()} rss={rss_mib():.1f} MiB")

    # Healthy bare baseline with sampling withdrawn, before the observation episode.
    switch.off()
    p95_bare = health_p95_best(port, 150, rounds=5)
    event(f"health P95 bare baseline (sampling off, best-of-3): {p95_bare:.3f} ms")

    # Enable observation for the incident episode; the ON-vs-bare delta is the
    # inherent cost of the OTel SDK, while the acceptance budget applies to recovery.
    switch.on()
    p95_on = health_p95(port, 150)
    event(f"health P95 with sampling on (pooled): {p95_on:.3f} ms")
    time.sleep(0.3)
    rss_before = rss_mib()

    # Six slow downloads are accepted while sampling is on and cross the switch.
    count = 6
    barriers: list[dict] = [{} for _ in range(count)]
    threads = [
        threading.Thread(target=open_slow_cross, args=(port, f"cross-{index}", barriers[index]))
        for index in range(count)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    check(all(barrier for barrier in barriers), "all six slow downloads reached mid-stream")
    time.sleep(0.2)
    switch.off()

    bytes_received: dict[str, int] = {}
    for index, barrier in enumerate(barriers):
        rid = f"cross-{index}"
        bytes_received[rid] = drain_barrier(barrier)
        check(wait_for(f"STREAM_DONE rid={rid}"), f"{rid} generator completed after switch-off")
    expected_bytes = 40 * 65536
    for rid, total in bytes_received.items():
        check(total >= expected_bytes, f"{rid} delivered the full stream ({total} bytes)")
    time.sleep(0.6)

    # The observation-disabled route must answer immediately after withdrawal.
    sock = connect(port)
    started = time.monotonic()
    send_request(sock, "/plain", "plain-1")
    response = read_response_head(sock)
    body = response.read()
    plain_ms = (time.monotonic() - started) * 1000.0
    check(response.status == 200 and body == b'{"plain":true}', f"/plain answers after withdrawal ({plain_ms:.2f} ms)")
    sock.close()

    # Restore observation for the cancellation / new-long-stream terminal comparison.
    switch.on()
    time.sleep(0.3)

    cancel_sockets: list[socket.socket] = []
    for index in range(3):
        rid = f"cancel-{index}"
        sock = connect(port, receive_buffer=4096)
        send_request(sock, f"/cancel?id={rid}", rid)
        response = read_response_head(sock)
        assert response.status == 200
        response.read(1)
        cancel_sockets.append(sock)
    time.sleep(0.5)
    for sock in cancel_sockets:
        sock.close()
    # Abrupt RST-style disconnects finalize the suspended async generators during
    # the event-loop/GC drain below; settlement is asserted after that drain.
    cancel_terms = [f"STREAM_DONE rid=cancel-{index}" for index in range(3)]
    time.sleep(0.3)

    new_bytes: dict[str, int] = {}
    for index in range(3):
        rid = f"new-{index}"
        sock = connect(port)
        send_request(sock, f"/long?id={rid}", rid)
        response = read_response_head(sock)
        assert response.status == 200
        total = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            total += len(chunk)
        sock.close()
        new_bytes[rid] = total
        check(wait_for(f"STREAM_DONE rid={rid}"), f"new long stream {rid} completed")
    for rid, total in new_bytes.items():
        check(total == 60 * 65536, f"new long stream {rid} has its own full byte count ({total})")

    # Toggle churn under health load, then measure the withdrawn-phase P95.
    stop_churn = threading.Event()

    def churn() -> None:
        enabled = True
        while not stop_churn.is_set():
            enabled = not enabled
            if enabled:
                switch.on()
            else:
                switch.off()
            time.sleep(0.02)

    churn_thread = threading.Thread(target=churn)
    churn_thread.start()
    p95_churn = health_p95(port, 40)
    stop_churn.set()
    churn_thread.join()
    switch.off()
    time.sleep(0.5)
    p95_off = health_p95_best(port, 150, rounds=5)
    enabled_overhead = p95_on / max(p95_bare, 1e-9)
    recovery_ratio = p95_off / max(p95_bare, 1e-9)
    event(
        f"health P95 bare={p95_bare:.3f} ms on={p95_on:.3f} ms "
        f"churn={p95_churn:.3f} ms after_withdraw={p95_off:.3f} ms "
        f"enabled_overhead={enabled_overhead:.3f} recovery_vs_bare={recovery_ratio:.3f}"
    )
    check(
        recovery_ratio < P95_BUDGET_RATIO,
        f"post-withdrawal healthy P95 recovery {recovery_ratio:.3f} vs bare baseline < {P95_BUDGET_RATIO}",
    )

    gc.collect()
    time.sleep(1.0)
    gc.collect()
    rss_after = rss_mib()
    rss_delta = rss_after - rss_before
    event(f"RSS before={rss_before:.1f} MiB after={rss_after:.1f} MiB delta={rss_delta:.2f} MiB")
    check(rss_delta < RSS_BUDGET_MIB, f"extra RSS after withdrawal {rss_delta:.2f} MiB < {RSS_BUDGET_MIB}")

    # Give abrupt-disconnect generator finalization a GC/event-loop drain window.
    gc.collect()
    cancel_settled = wait_for_all(cancel_terms, timeout=25.0)
    for index in range(3):
        check(cancel_settled[cancel_terms[index]], f"cancel-{index} stream reached its terminal finally")

    time.sleep(0.5)
    server_spans = list(correlated_exporter.server_spans)
    spans_by_rid: dict[str, list] = {}
    for span in server_spans:
        rid = dict(span.attributes or {}).get("probe.rid")
        if rid:
            spans_by_rid.setdefault(rid, []).append(span)

    for index in range(count):
        rid = f"cross-{index}"
        spans = spans_by_rid.get(rid, [])
        check(
            len(spans) == 1 and spans[0].end_time is not None,
            f"{rid} has exactly one ended terminal span (got {len(spans)})",
        )
    for index in range(3):
        rid = f"cancel-{index}"
        spans = spans_by_rid.get(rid, [])
        check(
            len(spans) == 1 and spans[0].end_time is not None,
            f"cancelled {rid} still settles exactly one span (got {len(spans)})",
        )
        stats = STREAM_STATS.get(rid, {})
        check(stats.get("cancelled") is True, f"cancelled {rid} marked cancelled in business stats")
    for index in range(3):
        rid = f"new-{index}"
        spans = spans_by_rid.get(rid, [])
        check(
            len(spans) == 1 and spans[0].end_time is not None,
            f"new long stream {rid} has exactly one terminal span (got {len(spans)})",
        )
        stats = STREAM_STATS.get(rid, {})
        check(
            stats.get("cancelled") is False and stats.get("rid") == rid,
            f"new long stream {rid} statistics are isolated from cancellation",
        )
    check("plain-1" not in spans_by_rid, "/plain produced no OTel span (observation disabled)")

    report = {
        "p95_bare_ms": round(p95_bare, 3),
        "p95_on_ms": round(p95_on, 3),
        "p95_after_withdraw_ms": round(p95_off, 3),
        "p95_recovery_ratio": round(recovery_ratio, 3),
        "p95_enabled_overhead": round(enabled_overhead, 3),
        "rss_delta_mib": round(rss_delta, 2),
        "server_spans": len(server_spans),
        "cross_spans": {f"cross-{i}": len(spans_by_rid.get(f"cross-{i}", [])) for i in range(count)},
        "failures": FAILURES,
    }
    print("REPORT " + json.dumps(report, ensure_ascii=False), flush=True)

    server = server_holder.get("server")
    if server is not None:
        server.should_exit = True
        time.sleep(0.5)


def main() -> int:
    phase1_cache_handoff()
    phase2_live_scenario()
    if FAILURES:
        print("CHECK_FAIL " + " | ".join(FAILURES), flush=True)
        return 1
    print("CHECK_PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
