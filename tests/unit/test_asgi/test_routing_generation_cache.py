"""Regression tests for routing-cache invalidation across middleware generations.

A runtime sampling/observability switch (or any dynamic middleware change) rebuilds
the routing trie through :meth:`ASGIRouter.construct_routing_trie`. The cached
``(path, method)`` resolution binds the resolved route middleware stack of the
previous generation; without clearing :attr:`ASGIRouter.handle_routing`, new
requests keep being served by the withdrawn stack ("the new egress is blocked by
the old output") and the switch does not take effect until the cache entry is
evicted or the process restarts.
"""

from __future__ import annotations

from typing import Any

from litestar import Litestar, get
from litestar._asgi.asgi_router import ASGIRouter
from litestar.middleware.base import DefineMiddleware
from litestar.testing import TestClient
from litestar.types import ASGIApp, Receive, Scope, Send


class GenerationTagMiddleware:
    """Tag each response start with the middleware generation that served it."""

    def __init__(self, app: ASGIApp, *, generation: str) -> None:
        self.app = app
        self.generation = generation

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def tagged_send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                message = {
                    **message,
                    "headers": [*message.get("headers", []), (b"x-obs-generation", self.generation.encode())],
                }
            await send(message)

        await self.app(scope, receive, tagged_send)


@get("/slow")
async def slow_handler() -> dict[str, bool]:
    return {"ok": True}


def test_construct_routing_trie_clears_cached_resolutions() -> None:
    app = Litestar(route_handlers=[slow_handler])
    router: ASGIRouter = app.asgi_router

    router.handle_routing(path="/slow", method="GET")
    assert router.handle_routing.cache_info().currsize == 1

    router.construct_routing_trie()

    assert router.handle_routing.cache_info().currsize == 0
    assert router._trie_initialized is True

    # A fresh resolution after the rebuild returns the new trie stack.
    asgi_app, route_handler, _path, _path_params, path_template, is_asgi_route = router.handle_routing(
        path="/slow", method="GET"
    )
    assert path_template == "/slow"
    assert is_asgi_route is False
    assert asgi_app is not None and route_handler is not None
    assert router.handle_routing.cache_info().currsize == 1


def test_dynamic_middleware_generation_is_served_after_trie_rebuild() -> None:
    app = Litestar(route_handlers=[slow_handler])
    route_handler = app.routes[0].route_handlers[0]

    route_handler.middleware = (DefineMiddleware(GenerationTagMiddleware, generation="g1"),)
    app.asgi_router.construct_routing_trie()

    with TestClient(app) as client:
        first = client.get("/slow")
        assert first.status_code == 200
        assert first.headers["x-obs-generation"] == "g1"

        # Switch the observation generation and rebuild the trie in the same process.
        route_handler.middleware = (DefineMiddleware(GenerationTagMiddleware, generation="g2"),)
        app.asgi_router.construct_routing_trie()
        assert app.asgi_router.handle_routing.cache_info().currsize == 0

        second = client.get("/slow")
        assert second.status_code == 200
        assert second.headers["x-obs-generation"] == "g2"

        # Repeating the request keeps using the current generation.
        third = client.get("/slow")
        assert third.headers["x-obs-generation"] == "g2"
