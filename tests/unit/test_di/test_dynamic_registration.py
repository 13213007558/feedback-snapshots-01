"""Dynamic route (un)registration must not mix DI lifetimes across generations.

These tests reproduce the runtime switch scenario: an old route has a request that
already claimed a handler-scoped dependency (a borrowed resource) and is waiting on
its backing store while a new archive route is published and later withdrawn. The
in-flight request keeps the route/registry generation it matched, its resource is
released exactly once by that request's own teardown (including on cancellation),
and unrelated health probes keep working with no latency-visible locking.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import pytest

from litestar import Controller, Litestar, get
from litestar.connection import ASGIConnection
from litestar.di import NamedDependency, Provider
from litestar.params import FromPath
from litestar.types import Message, ReceiveMessage


@dataclass(frozen=True, slots=True)
class LeaseEvent:
    kind: str
    req: str
    route: str
    conn: int


class Lease:
    """A borrowed resource whose query reply is held by the test until released."""

    def __init__(self, harness: LeaseHarness, req_id: str, conn_id: int) -> None:
        self.harness = harness
        self.req_id = req_id
        self.conn_id = conn_id

    async def query(self, payload: str) -> str:
        started = self.harness.query_started.setdefault(self.req_id, asyncio.Event())
        started.set()
        return await self.harness.gate(self.req_id)


class LeaseHarness:
    def __init__(self) -> None:
        self.events: list[LeaseEvent] = []
        self.gates: dict[str, asyncio.Future[str]] = {}
        self.query_started: dict[str, asyncio.Event] = {}
        self.conn_count = 0

    def gate(self, req_id: str) -> asyncio.Future[str]:
        if req_id not in self.gates:
            self.gates[req_id] = asyncio.get_running_loop().create_future()
        return self.gates[req_id]

    async def wait_query_started(self, req_id: str, timeout: float = 10.0) -> None:
        deadline = asyncio.get_running_loop().time() + timeout
        while req_id not in self.query_started:
            if asyncio.get_running_loop().time() >= deadline:
                raise AssertionError(f"request {req_id!r} never reached its dependency query")
            await asyncio.sleep(0.01)
        await asyncio.wait_for(self.query_started[req_id].wait(), timeout=timeout)
        # let the query coroutine create/await its gate
        for _ in range(5):
            if req_id in self.gates:
                return
            await asyncio.sleep(0.01)

    async def wait_release(self, req_id: str, timeout: float = 10.0) -> list[LeaseEvent]:
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            releases = [event for event in self.events if event.kind == "release" and event.req == req_id]
            if releases:
                return releases
            await asyncio.sleep(0.01)
        raise AssertionError(f"request {req_id!r} was never released: {self.events}")

    def make_provider(self) -> Provider:
        harness = self

        async def provide_lease(connection: ASGIConnection) -> AsyncIterator[Lease]:
            req_id = connection.headers.get("x-request-id", "-")
            route_handler = connection.scope.get("route_handler")
            route = (
                getattr(route_handler, "name", None)
                or connection.scope.get("path_template")
                or connection.scope.get("path")
                or "?"
            )
            harness.conn_count += 1
            conn_id = harness.conn_count
            harness.events.append(LeaseEvent("borrow", req_id, str(route), conn_id))
            lease = Lease(harness, req_id, conn_id)
            try:
                yield lease
            finally:
                harness.events.append(LeaseEvent("release", req_id, str(route), conn_id))

        return Provider(provide_lease, key="db", scope="handler")


def build_app(harness: LeaseHarness) -> tuple[Litestar, type[Controller]]:
    old_provider = harness.make_provider()
    archive_provider = harness.make_provider()

    @get("/api/old/report/{rid:int}", name="old-report", dependencies={"db": old_provider})
    async def old_report(rid: FromPath[int], db: NamedDependency[Lease]) -> dict[str, Any]:
        reply = await db.query(f"report-{rid}")
        return {"route": "old", "rid": rid, "conn": db.conn_id, "reply": reply}

    @get("/health/live", name="health-live")
    async def health_live() -> dict[str, str]:
        return {"status": "live"}

    @get("/health/ready", name="health-ready")
    async def health_ready() -> dict[str, str]:
        return {"status": "ready"}

    class ArchiveController(Controller):
        path = "/archive"

        @get("/items", name="archive-items", dependencies={"db": archive_provider})
        async def list_items(self, db: NamedDependency[Lease]) -> dict[str, Any]:
            reply = await db.query("archive-items")
            return {"route": "archive", "conn": db.conn_id, "reply": reply}

    app = Litestar([old_report, health_live, health_ready], openapi_config=None)
    return app, ArchiveController


async def asgi_get(
    app: Litestar, path: str, req_id: str | None = None
) -> tuple[asyncio.Task[None], list[Message], dict[str, Any]]:
    headers: list[tuple[bytes, bytes]] = [(b"x-request-id", req_id.encode())] if req_id else []
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 41000),
        "server": ("testserver", 80),
        "state": {},
    }
    messages: list[Message] = []

    async def receive() -> ReceiveMessage:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Message) -> None:
        messages.append(message)

    task = asyncio.create_task(app(scope, receive, send))  # type: ignore[arg-type]
    return task, messages, scope


def response_status_body(messages: list[Message]) -> tuple[int, Any]:
    status = 0
    chunks: list[bytes] = []
    for message in messages:
        if message["type"] == "http.response.start":
            status = int(message["status"])
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))
    raw = b"".join(chunks).decode("utf-8", "replace")
    try:
        return status, json.loads(raw)
    except json.JSONDecodeError:
        return status, raw


async def test_dynamic_switch_isolates_inflight_leases_and_cancellation() -> None:
    harness = LeaseHarness()
    app, archive = build_app(harness)

    async with app.lifespan():
        for path in ("/health/live", "/health/ready"):
            task, messages, _ = await asgi_get(app, path)
            await asyncio.wait_for(task, timeout=10)
            assert response_status_body(messages)[0] == 200

        # the old route's request has claimed its lease and waits on the backing store
        old_task, old_messages, old_scope = await asgi_get(
            app, "/api/old/report/42", req_id="old-1"
        )
        await harness.wait_query_started("old-1")
        old_borrow = next(event for event in harness.events if event.req == "old-1" and event.kind == "borrow")
        assert old_borrow.route == "old-report"

        # publish the archive route while the old request is in flight
        app.register(archive)
        assert "/archive/items" in app.asgi_router._plain_routes
        assert app.asgi_router.handle_routing.cache_info().currsize == 0

        # the in-flight old request is still attributed to its original route/registry
        old_di_context = old_scope["state"]["_ls_connection_state"].dependency_context
        assert "old-report" in old_di_context.registry.name
        assert not old_di_context.closed
        assert [e for e in harness.events if e.req == "old-1" and e.kind == "borrow"] == [old_borrow]

        # a new archive request gets its own lease and its own route attribution
        arc_task, arc_messages, _ = await asgi_get(app, "/archive/items", req_id="arc-1")
        await harness.wait_query_started("arc-1")
        arc_borrow = next(event for event in harness.events if event.req == "arc-1" and event.kind == "borrow")
        assert arc_borrow.route == "archive-items"
        harness.gates["arc-1"].set_result("archive-reply")
        await asyncio.wait_for(arc_task, timeout=10)
        arc_status, arc_body = response_status_body(arc_messages)
        assert arc_status == 200
        assert arc_body["reply"] == "archive-reply"
        arc_releases = await harness.wait_release("arc-1")
        assert len(arc_releases) == 1 and arc_releases[0].conn == arc_borrow.conn

        # withdraw the new route while the old request is still waiting
        app.unregister(archive)
        assert "/archive/items" not in app.asgi_router._plain_routes

        # the two health probes keep serving immediately after withdrawal
        for path in ("/health/live", "/health/ready"):
            task, messages, _ = await asgi_get(app, path)
            await asyncio.wait_for(task, timeout=10)
            assert response_status_body(messages)[0] == 200

        gone_task, gone_messages, _ = await asgi_get(app, "/archive/items", req_id="gone")
        await asyncio.wait_for(gone_task, timeout=10)
        assert response_status_body(gone_messages)[0] == 404

        # a later request on the old route completes on the rebuilt table
        old2_task, old2_messages, _ = await asgi_get(
            app, "/api/old/report/8", req_id="old-2"
        )
        await harness.wait_query_started("old-2")
        harness.gates["old-2"].set_result("report-8")
        await asyncio.wait_for(old2_task, timeout=10)
        old2_status, old2_body = response_status_body(old2_messages)
        assert old2_status == 200 and old2_body["reply"] == "report-8"
        await harness.wait_release("old-2")

        # cancelling the long old request releases its lease through its own teardown,
        # while a concurrent health probe is unaffected
        sibling_task, sibling_messages, _ = await asgi_get(app, "/health/live", req_id="sibling")
        old_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(old_task, timeout=10)

        old_releases = await harness.wait_release("old-1")
        assert len(old_releases) == 1
        assert old_releases[0].conn == old_borrow.conn
        assert old_releases[0].route == "old-report"

        await asyncio.wait_for(sibling_task, timeout=10)
        sibling_status, sibling_body = response_status_body(sibling_messages)
        assert sibling_status == 200 and sibling_body == {"status": "live"}

        assert old_di_context.closed
        assert app.dependency_context is not None and not app.dependency_context._children

        # every request has exactly one matched borrow/release pair with stable route
        for req_id in {"old-1", "arc-1", "old-2"}:
            borrows = [e for e in harness.events if e.req == req_id and e.kind == "borrow"]
            releases = [e for e in harness.events if e.req == req_id and e.kind == "release"]
            assert len(borrows) == 1 and len(releases) == 1
            assert borrows[0].conn == releases[0].conn
            assert borrows[0].route == releases[0].route


async def test_withdrawing_a_route_does_not_release_its_inflight_request() -> None:
    harness = LeaseHarness()
    app, archive = build_app(harness)
    app.register(archive)

    async with app.lifespan():
        arc_task, arc_messages, _ = await asgi_get(app, "/archive/items", req_id="arc-inflight")
        await harness.wait_query_started("arc-inflight")
        borrow = next(
            event for event in harness.events if event.req == "arc-inflight" and event.kind == "borrow"
        )

        # withdraw while the archive request is still waiting on its store reply
        app.unregister(archive)
        assert "/archive/items" not in app.asgi_router._plain_routes

        await asyncio.sleep(0.05)
        assert not [
            event for event in harness.events if event.req == "arc-inflight" and event.kind == "release"
        ]

        # only the real request completing releases the borrowed connection
        harness.gates["arc-inflight"].set_result("completed")
        await asyncio.wait_for(arc_task, timeout=10)
        status, body = response_status_body(arc_messages)
        assert status == 200 and body["reply"] == "completed"

        releases = await harness.wait_release("arc-inflight")
        assert len(releases) == 1 and releases[0].conn == borrow.conn
        assert releases[0].route == "archive-items"

        gone_task, gone_messages, _ = await asgi_get(app, "/archive/items", req_id="after-remove")
        await asyncio.wait_for(gone_task, timeout=10)
        assert response_status_body(gone_messages)[0] == 404


async def test_repeated_register_unregister_cycles_keep_routing_coherent() -> None:
    harness = LeaseHarness()
    app, archive = build_app(harness)

    async with app.lifespan():
        for cycle in range(3):
            app.register(archive)
            task, messages, _ = await asgi_get(app, "/archive/items", req_id=f"arc-{cycle}")
            await harness.wait_query_started(f"arc-{cycle}")
            harness.gates[f"arc-{cycle}"].set_result(f"reply-{cycle}")
            await asyncio.wait_for(task, timeout=10)
            assert response_status_body(messages)[0] == 200
            await harness.wait_release(f"arc-{cycle}")

            app.unregister(archive)
            gone_task, gone_messages, _ = await asgi_get(app, "/archive/items", req_id=f"gone-{cycle}")
            await asyncio.wait_for(gone_task, timeout=10)
            assert response_status_body(gone_messages)[0] == 404

        task, messages, _ = await asgi_get(app, "/health/ready")
        await asyncio.wait_for(task, timeout=10)
        assert response_status_body(messages) == (200, {"status": "ready"})
