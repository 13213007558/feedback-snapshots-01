from __future__ import annotations

from typing import TYPE_CHECKING, cast

from msgspec.msgpack import encode as encode_msgpack

from litestar import Request
from litestar._response_cache import (
    ENVELOPE_VERSION,
    GenerationTicket,
    ResponseCacheManager,
    StaleCacheEntry,
    etag_for,
)
from litestar.config.response_cache import default_cache_key_builder, default_do_cache_predicate
from litestar.constants import HTTP_RESPONSE_BODY, HTTP_RESPONSE_START
from litestar.enums import ScopeType
from litestar.middleware.base import ASGIMiddleware
from litestar.utils.empty import Empty, value_or_default
from litestar.utils.scope.state import ScopeState

if TYPE_CHECKING:
    from collections.abc import Callable

    from litestar.handlers import HTTPRouteHandler
    from litestar.stores.base import Store
    from litestar.types import ASGIApp, CacheKeyBuilder, HTTPScope, Message, Receive, Scope, Send

__all__ = ["ResponseCacheMiddleware"]

# Scope state keys under which the fill ticket for the current request is shared
# between the handler-level read path and this middleware's write path.
CACHE_TICKET_SCOPE_KEY = "_litestar_response_cache_ticket"
CACHE_TICKET_OWNER_SCOPE_KEY = "_litestar_response_cache_ticket_owner"


class ResponseCacheMiddleware(ASGIMiddleware):
    """Response cache middleware."""

    scopes = (ScopeType.HTTP,)

    def __init__(
        self,
        *,
        default_expiration: int | None = 60,
        key_builder: CacheKeyBuilder = default_cache_key_builder,
        store: str = "response_cache",
        cache_response_filter: Callable[[HTTPScope, int], bool] = default_do_cache_predicate,
    ) -> None:
        """Middleware that caches responses of route handlers configured with ``cache``.

        Args:
            default_expiration: Default cache expiration in seconds used when a route handler is
                configured with ``cache=True``.
            key_builder: :class:`CacheKeyBuilder <.types.CacheKeyBuilder>` used unless the route
                handler defines its own.
            store: Name of the :class:`Store <.stores.base.Store>` to cache responses in.
            cache_response_filter: A callable that receives the connection scope and a status code,
                and returns a boolean indicating whether the response should be cached.
        """
        self.default_expiration = default_expiration
        self.key_builder = key_builder
        self.store = store
        self.cache_response_filter = cache_response_filter

    async def handle(self, scope: Scope, receive: Receive, send: Send, next_app: ASGIApp) -> None:
        """Handle ASGI call.

        Args:
            scope: The ASGI connection scope.
            receive: The ASGI receive function.
            send: The ASGI send function.
            next_app: The next ASGI application in the middleware stack to call.

        Returns:
            None
        """
        route_handler = cast("HTTPRouteHandler", scope["route_handler"])

        if not route_handler.cache:
            await next_app(scope, receive, send)
            return

        expires_in: int | None = None
        if route_handler.cache is True:
            expires_in = self.default_expiration
        elif route_handler.cache is not False and isinstance(route_handler.cache, int):
            expires_in = route_handler.cache

        connection_state = ScopeState.from_scope(scope)
        app = scope["litestar_app"]
        manager: ResponseCacheManager = app.response_cache_manager
        store = app.stores.get(self.store)
        key_builder = route_handler.cache_key_builder or self.key_builder

        messages: list[Message] = []
        # The owner's response.start is held back until a validator is available, so the
        # ETag placed on the stored candidate is also present on the response the client
        # receives. It is flushed before the first body chunk to preserve ASGI ordering,
        # which keeps streaming responses consumable as they arrive.
        pending_start: Message | None = None
        etag: str | None = None
        explicit_etag = False
        published = False

        async def wrapped_send(message: Message) -> None:
            nonlocal pending_start, etag, explicit_etag, published
            if value_or_default(connection_state.is_cached, False):
                await send(message)
                return

            # The ticket is acquired inside next_app by the route handler, so it only becomes
            # visible once response messages start flowing.
            ticket: GenerationTicket | None = scope.get(CACHE_TICKET_SCOPE_KEY)
            is_owner = bool(scope.get(CACHE_TICKET_OWNER_SCOPE_KEY))

            if is_owner and ticket is not None and connection_state.do_cache is Empty:
                connection_state.do_cache = True

            if message["type"] == HTTP_RESPONSE_START:
                do_cache = connection_state.do_cache = value_or_default(
                    connection_state.do_cache, False
                ) and self.cache_response_filter(cast("HTTPScope", scope), message["status"])
                if do_cache:
                    messages.append(message)
                    if is_owner:
                        pending_start = message
                        explicit_etag = self._existing_etag(message) is not None
                        return
            elif value_or_default(connection_state.do_cache, False):
                messages.append(message)

            if (
                is_owner
                and ticket is not None
                and pending_start is not None
                and message["type"] == HTTP_RESPONSE_BODY
            ):
                # A validator is needed before the first body byte to preserve ASGI ordering.
                # An explicit response ETag always wins. For a single-shot response the
                # complete summary is already available, so a content digest is used; streamed
                # bodies get a provisional start-level digest that stays stable for the response.
                streamed = bool(message.get("more_body"))
                if explicit_etag:
                    etag = self._existing_etag(pending_start)
                elif streamed:
                    etag = etag_for((pending_start,), ticket.generation)
                else:
                    etag = etag_for((pending_start, message), ticket.generation)
                self._ensure_etag(pending_start, etag)
                await send(pending_start)
                pending_start = None

            if (
                is_owner
                and ticket is not None
                and messages
                and message["type"] == HTTP_RESPONSE_BODY
                and not message.get("more_body")
            ):
                # The validator was finalized before the first body byte and is identical
                # for every message collected here, so the stored candidate reuses it. This
                # keeps the cache condition and the response summary in the same generation.
                published = await self._publish_candidate(
                    manager=manager,
                    store=store,
                    key=key_builder(Request(scope)),
                    ticket=ticket,
                    messages=tuple(messages),
                    expires_in=expires_in,
                    etag=etag,
                )

            await send(message)

        try:
            await next_app(scope, receive, wrapped_send)
        finally:
            ticket = scope.get(CACHE_TICKET_SCOPE_KEY)
            is_owner = bool(scope.get(CACHE_TICKET_OWNER_SCOPE_KEY))
            if pending_start is not None:
                # no cacheable body followed (e.g. rejected status): deliver the start as-is
                await send(pending_start)
            if is_owner and ticket is not None:
                if not published and not ticket.done:
                    ticket.finish(None)
                manager.release_ticket(key=key_builder(Request(scope)), ticket=ticket)

    async def _publish_candidate(
        self,
        *,
        manager: ResponseCacheManager,
        store: Store,
        key: str,
        ticket: GenerationTicket,
        messages: tuple[Message, ...],
        expires_in: int | None,
        etag: str | None,
    ) -> bool:
        try:
            candidate = manager.publish(key=key, ticket=ticket, messages=messages, etag=etag)
        except StaleCacheEntry:
            # A concurrent invalidation/recovery revoked this key while the handler was
            # running; drop the candidate and free the slot. The response already sent to
            # this client is left intact and finishes streaming.
            manager.release_ticket(key, ticket)
            return False

        try:
            await store.set(
                key,
                encode_msgpack([ENVELOPE_VERSION, candidate.generation, candidate.etag, list(messages)]),
                expires_in=expires_in,
            )
        except Exception:
            # The live response has already started streaming and must not be broken by a
            # caching failure. Roll back the candidate so joined and future requests retry
            # the fill instead of serving or waiting on a missing entry.
            manager.reject_published(key, ticket)
            return False
        return True

    @staticmethod
    def _ensure_etag(start_message: Message, etag: str) -> None:
        headers = start_message["headers"]
        if not any(name == b"etag" for name, _ in headers):
            headers.append((b"etag", f'"{etag}"'.encode("ascii")))

    @staticmethod
    def _existing_etag(start_message: Message) -> str | None:
        for name, value in start_message["headers"]:
            if name == b"etag":
                text = value.decode("ascii")
                if text[:2] in ("W/", "w/"):
                    text = text[2:]
                if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
                    text = text[1:-1]
                return text or None
        return None
