"""Regression tests for withdrawing OpenTelemetry sampling in a running process.

The scenario behind the R079 report swaps the observation generation while a slow
stream is in flight. Trace spans and ASGI ``send`` messages are independent:

* rebuilding the routing trie for a new middleware generation must drop the cached
  routing resolution, otherwise new requests keep being served by the withdrawn OTel
  stack and their spans are recorded by the old exporter;
* withdrawing the app-level OTel handler must restore the bare response path and a
  replacement generation must settle exactly one server span per request;
* a streaming response must still produce exactly one terminal server span once the
  final ``http.response.body`` (``more_body=False``) has been sent.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from opentelemetry.sdk.resources import SERVICE_NAME, Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from litestar import Litestar, get
from litestar.middleware.base import DefineMiddleware
from litestar.plugins.opentelemetry import OpenTelemetryConfig, OpenTelemetryPlugin
from litestar.plugins.opentelemetry.middleware import OpenTelemetryInstrumentationMiddleware
from litestar.response import Stream
from litestar.testing import TestClient


def _provider_with_exporter(service: str) -> tuple[TracerProvider, InMemorySpanExporter]:
    exporter = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource.create({SERVICE_NAME: service}))
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    return provider, exporter


def _server_spans(exporter: InMemorySpanExporter) -> list:
    return [span for span in exporter.get_finished_spans() if span.kind.name == "SERVER"]


def _generation_middleware(generation: str):
    provider, exporter = _provider_with_exporter(f"r079-{generation}")

    def tag_request(span, scope) -> None:
        request_id = next(
            (value.decode() for name, value in scope.get("headers", []) if name == b"x-request-id"),
            None,
        )
        if request_id is not None and span.is_recording():
            span.set_attribute("probe.rid", request_id)
            span.set_attribute("probe.generation", generation)

    config = OpenTelemetryConfig(tracer_provider=provider, server_request_hook_handler=tag_request)
    return DefineMiddleware(OpenTelemetryInstrumentationMiddleware, config=config), exporter


@get("/slow")
async def slow_handler() -> dict[str, bool]:
    return {"ok": True}


def test_otel_generation_switch_after_trie_rebuild_attributes_spans_to_new_generation() -> None:
    app = Litestar(route_handlers=[slow_handler])
    route_handler = app.routes[0].route_handlers[0]

    middleware_g1, exporter_g1 = _generation_middleware("g1")
    route_handler.middleware = (middleware_g1,)
    app.asgi_router.construct_routing_trie()

    with TestClient(app) as client:
        first = client.get("/slow", headers={"X-Request-ID": "req-1"})
        assert first.status_code == 200

        g1_requests = _server_spans(exporter_g1)
        assert len(g1_requests) == 1
        assert dict(g1_requests[0].attributes)["probe.rid"] == "req-1"
        assert g1_requests[0].end_time is not None

        # Flip the sampling switch: install generation g2 and rebuild the trie.
        middleware_g2, exporter_g2 = _generation_middleware("g2")
        route_handler.middleware = (middleware_g2,)
        app.asgi_router.construct_routing_trie()
        assert app.asgi_router.handle_routing.cache_info().currsize == 0

        second = client.get("/slow", headers={"X-Request-ID": "req-2"})
        assert second.status_code == 200

        # The new request is resolved through the g2 stack, not the cached g1 stack.
        g2_requests = _server_spans(exporter_g2)
        assert len(g2_requests) == 1
        g2_attributes = dict(g2_requests[0].attributes)
        assert g2_attributes["probe.rid"] == "req-2"
        assert g2_attributes["probe.generation"] == "g2"
        assert g2_requests[0].end_time is not None

        # The old generation keeps only the request it actually accepted.
        g1_requests_after = _server_spans(exporter_g1)
        assert len(g1_requests_after) == 1
        assert dict(g1_requests_after[0].attributes)["probe.rid"] == "req-1"


@get("/health")
async def health_handler() -> dict[str, bool]:
    return {"ok": True}


def test_app_level_otel_can_be_withdrawn_and_reinstalled_in_process() -> None:
    provider_g1, exporter_g1 = _provider_with_exporter("r079-withdraw-g1")
    app = Litestar(
        route_handlers=[health_handler],
        plugins=[OpenTelemetryPlugin(OpenTelemetryConfig(tracer_provider=provider_g1))],
    )

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        spans_g1 = _server_spans(exporter_g1)
        assert len(spans_g1) == 1 and spans_g1[0].end_time is not None

        # Withdraw observation: the app entry becomes the bare exception/router stack.
        otel_stack = app.asgi_handler
        bare_stack = otel_stack.app
        app.asgi_handler = bare_stack

        assert client.get("/health").status_code == 200
        assert len(_server_spans(exporter_g1)) == 1

        # Re-enable a fresh observation generation in the same process.
        provider_g2, exporter_g2 = _provider_with_exporter("r079-withdraw-g2")
        new_otel = OpenTelemetryInstrumentationMiddleware(
            app=bare_stack,
            config=OpenTelemetryConfig(tracer_provider=provider_g2),
        )
        app.asgi_handler = new_otel

        assert client.get("/health").status_code == 200
        spans_g2 = _server_spans(exporter_g2)
        assert len(spans_g2) == 1 and spans_g2[0].end_time is not None

        # The withdrawn generation never observes the later requests.
        assert len(_server_spans(exporter_g1)) == 1


@get("/stream")
async def stream_handler() -> Stream:
    async def chunks() -> AsyncIterator[bytes]:
        for index in range(8):
            yield f"chunk-{index}-".encode() * 1024

    return Stream(chunks(), media_type="application/octet-stream")


def test_streaming_response_has_single_terminal_server_span() -> None:
    provider, exporter = _provider_with_exporter("r079-stream")
    app = Litestar(
        route_handlers=[stream_handler, health_handler],
        plugins=[OpenTelemetryPlugin(OpenTelemetryConfig(tracer_provider=provider))],
    )

    with TestClient(app) as client:
        response = client.get("/stream")
        assert response.status_code == 200
        body = response.content
        assert body.startswith(b"chunk-0-") and body.endswith(b"chunk-7-")
        assert len(body) == 8 * len(b"chunk-0-" * 1024)

        server_spans = _server_spans(exporter)
        assert len(server_spans) == 1
        assert server_spans[0].end_time is not None
