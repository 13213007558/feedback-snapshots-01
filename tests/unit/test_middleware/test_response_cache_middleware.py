from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from litestar import Litestar, Response, get
from litestar.config.response_cache import ResponseCacheConfig
from litestar.middleware._internal.response_cache import ResponseCacheMiddleware
from litestar.params import FromPath
from litestar.response import Stream
from litestar.stores.memory import MemoryStore
from litestar.testing import TestClient, create_test_client

if TYPE_CHECKING:
    from litestar.types import Message, Scope


def test_defaults_match_config_defaults() -> None:
    middleware = ResponseCacheMiddleware()
    config = ResponseCacheConfig()

    assert middleware.default_expiration == config.default_expiration
    assert middleware.key_builder is config.key_builder
    assert middleware.store == config.store
    assert middleware.cache_response_filter is config.cache_response_filter


def test_middleware_does_not_leak_state_between_sequential_requests() -> None:
    @get("/cached/{value:str}", cache=True)
    def handler(value: FromPath[str]) -> str:
        return value

    with create_test_client([handler]) as client:
        assert client.get("/cached/first").text == "first"
        assert client.get("/cached/second").text == "second"
        assert client.get("/cached/first").text == "first"
        assert client.get("/cached/second").text == "second"


def test_etag_is_present_and_stable_for_cached_responses() -> None:
    @get("/cached", cache=True, sync_to_thread=False)
    def handler() -> dict:
        return {"value": 1}

    with create_test_client([handler]) as client:
        first = client.get("/cached")
        second = client.get("/cached")

    assert first.status_code == 200
    assert first.headers["etag"]
    assert first.headers["etag"] == second.headers["etag"]


def test_etag_reflects_the_response_body_content() -> None:
    state = {"value": "one"}

    @get("/cached", cache=True, sync_to_thread=False)
    def handler() -> dict:
        return {"value": state["value"]}

    with create_test_client([handler]) as client:
        first = client.get("/cached")
        client.blocking_portal.call(client.app.invalidate_response_cache, "GET/cached")
        state["value"] = "two"
        second = client.get("/cached")

    assert first.headers["etag"] != second.headers["etag"]


def test_if_none_match_parser_accepts_weak_wildcard_and_lists() -> None:
    from litestar._response_cache import if_none_match_matches as matches

    assert matches('"abc"', "abc")
    assert matches('W/"abc"', "abc")
    assert matches('w/"abc"', "abc")
    assert matches('"abc", "def"', "def")
    assert matches("*", "whatever")
    assert matches('  "abc"  ', "abc")
    assert not matches('"xyz"', "abc")


def test_explicit_response_etag_is_reused_for_conditional_requests() -> None:
    @get("/cached", cache=True, sync_to_thread=False)
    def handler() -> Response[str]:
        return Response("payload", headers={"etag": '"explicit-123"'})

    with create_test_client([handler]) as client:
        first = client.get("/cached")
        assert first.headers["etag"] == '"explicit-123"'

        matched = client.get("/cached", headers={"if-none-match": '"explicit-123"'})
        assert matched.status_code == 304
        assert matched.headers["etag"] == '"explicit-123"'

        cached = client.get("/cached")
        assert cached.status_code == 200
        assert cached.headers["etag"] == '"explicit-123"'


def test_if_none_match_returns_304_and_full_response_after_invalidation() -> None:
    state = {"value": "one"}

    @get("/cached", cache=True, sync_to_thread=False)
    def handler() -> dict:
        return {"value": state["value"]}

    with create_test_client([handler]) as client:
        first = client.get("/cached")
        etag = first.headers["etag"]

        matched = client.get("/cached", headers={"if-none-match": etag})
        assert matched.status_code == 304
        assert matched.text == ""
        assert matched.headers["etag"] == etag

        client.blocking_portal.call(client.app.invalidate_response_cache, "GET/cached")
        state["value"] = "two"
        refreshed = client.get("/cached")
        assert refreshed.status_code == 200
        assert refreshed.json() == {"value": "two"}
        assert refreshed.headers["etag"] != etag

        stale = client.get("/cached", headers={"if-none-match": etag})
        assert stale.status_code == 200


def test_invalidation_purges_stale_entry_and_recovery_advances_generation() -> None:
    @get("/cached", cache=True, sync_to_thread=False)
    def handler() -> str:
        return "payload"

    app = Litestar([handler])
    with TestClient(app) as client:
        client.get("/cached")
        store = app.stores.get("response_cache")
        assert client.blocking_portal.call(store.exists, "GET/cached")

        generation = client.blocking_portal.call(app.invalidate_response_cache, "GET/cached")
        assert generation == 1
        assert app.response_cache_generation("GET/cached") == 1
        assert not client.blocking_portal.call(store.exists, "GET/cached")

        # an entry left behind in the store under the old generation is rejected and purged
        client.blocking_portal.call(store.set, "GET/cached", b"\x91\x01")
        response = client.get("/cached")
        assert response.status_code == 200
        assert response.text == "payload"

        recovered = client.blocking_portal.call(app.recover_response_cache, "GET/cached")
        assert recovered == 2
        assert client.get("/cached").status_code == 200


def test_failed_candidate_write_does_not_break_response_or_block_slot() -> None:
    class FailingStore(MemoryStore):
        def __init__(self) -> None:
            super().__init__()
            self.failures_remaining = 1

        async def set(self, key, value, expires_in=None) -> None:  # type: ignore[override]
            if self.failures_remaining:
                self.failures_remaining -= 1
                raise RuntimeError("store is down")
            await super().set(key, value, expires_in=expires_in)

    @get("/cached", cache=True, sync_to_thread=False)
    def handler() -> str:
        return "payload"

    app = Litestar([handler], stores={"response_cache": FailingStore()})
    with TestClient(app) as client:
        # the live response still completes even though the candidate write failed
        first = client.get("/cached")
        assert first.status_code == 200
        assert first.text == "payload"
        assert app.response_cache_manager._tickets == {}

        # the slot is reusable and, once the store recovers, the cache fills normally
        second = client.get("/cached")
        third = client.get("/cached")
        assert second.status_code == 200 and third.status_code == 200
        assert second.headers["etag"] == third.headers["etag"]


def test_rejected_status_releases_the_ticket_and_is_not_cached() -> None:
    calls = 0

    @get("/cached", cache=True, sync_to_thread=False)
    def handler() -> Response[str]:
        nonlocal calls
        calls += 1
        return Response("error", status_code=500)

    with create_test_client([handler]) as client:
        assert client.get("/cached").status_code == 500
        assert client.get("/cached").status_code == 500

    assert calls == 2
    assert client.app.response_cache_manager._tickets == {}


def test_streaming_response_is_fully_consumed_before_caching() -> None:
    async def chunks():
        for chunk in ("chunk-", "one", "-two"):
            yield chunk

    @get("/stream", cache=True, sync_to_thread=False)
    def handler() -> Stream:
        return Stream(chunks())

    with create_test_client([handler]) as client:
        first = client.get("/stream")
        second = client.get("/stream")

    assert first.status_code == 200
    assert first.text == "chunk-one-two"
    assert first.text == second.text
    assert first.headers["etag"] == second.headers["etag"]


def _make_scope() -> Scope:
    return {
        "type": "http",
        "method": "GET",
        "path": "/cached",
        "raw_path": b"/cached",
        "headers": [],
        "query_string": b"",
        "asgi": {"version": "3.0"},
        "state": {},
        "http_version": "1.1",
        "scheme": "http",
        "client": None,
        "server": ("testserver", 80),
    }


async def _collect(app: Litestar) -> tuple[int, bytes, str | None]:
    messages: list[Message] = []

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Message) -> None:
        messages.append(message)

    await app(_make_scope(), receive, send)
    start = next(m for m in messages if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    etag = next((v.decode() for k, v in start["headers"] if k == b"etag"), None)
    return start["status"], body, etag


def test_concurrent_misses_share_a_single_fill() -> None:
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    @get("/cached", cache=True)
    async def handler() -> dict:
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        return {"value": "computed"}

    app = Litestar([handler])

    async def scenario() -> list[tuple[int, bytes, str | None]]:
        async with app.lifespan():
            first = asyncio.create_task(_collect(app))
            await started.wait()
            # joiners block on the in-flight ticket until the owner publishes; create
            # them as tasks first so the owner remains schedulable
            waiter_tasks = [asyncio.create_task(_collect(app)) for _ in range(4)]
            # let the joiners reach the ticket wait
            await asyncio.sleep(0)
            release.set()
            rest = await asyncio.gather(*waiter_tasks)
            first_result = await first
            return [first_result, *rest]

    loop = asyncio.new_event_loop()
    try:
        results = loop.run_until_complete(scenario())
    finally:
        loop.close()

    assert {status for status, _, _ in results} == {200}
    assert {body for _, body, _ in results} == {b'{"value":"computed"}'}
    assert len({etag for _, _, etag in results}) == 1
    assert calls == 1


def test_invalidation_racing_an_inflight_fill_rejects_the_candidate() -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    @get("/cached", cache=True)
    async def handler() -> dict:
        started.set()
        await release.wait()
        return {"value": "late"}

    app = Litestar([handler])

    async def call() -> int:
        statuses: list[int] = []

        async def receive() -> Message:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: Message) -> None:
            if message["type"] == "http.response.start":
                statuses.append(message["status"])

        await app(_make_scope(), receive, send)
        return statuses[0]

    async def scenario() -> tuple[int, bool]:
        async with app.lifespan():
            inflight = asyncio.create_task(call())
            # wait until the fill has acquired its ticket and is parked in the handler
            await started.wait()
            await app.invalidate_response_cache("GET/cached")
            release.set()
            status = await inflight
            entry_gone = await app.stores.get("response_cache").exists("GET/cached")
            return status, entry_gone

    loop = asyncio.new_event_loop()
    try:
        status, entry_gone = loop.run_until_complete(scenario())
    finally:
        loop.close()

    assert status == 200
    # the revoked candidate must not have been published
    assert app.response_cache_manager._etags.get("GET/cached") is None
    assert not entry_gone
