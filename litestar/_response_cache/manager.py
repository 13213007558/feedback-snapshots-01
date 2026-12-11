from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Any, Final, NamedTuple

import anyio
from msgspec.msgpack import decode as msgpack_decode

if TYPE_CHECKING:
    from litestar.connection import Request
    from litestar.stores.base import Store
    from litestar.types import CacheKeyBuilder, Message

__all__ = (
    "CachedResponse",
    "GenerationTicket",
    "ResponseCacheManager",
    "StaleCacheEntry",
)

# Bumped whenever the envelope format changes, so entries written by an incompatible
# version are ignored rather than mis-decoded.
ENVELOPE_VERSION: Final = 1

# Header names follow the ASGI ``headers`` raw (name, value) bytes convention.
IF_NONE_MATCH: Final = b"if-none-match"


class CachedResponse(NamedTuple):
    """A cache candidate accepted for a given generation."""

    generation: int
    etag: str
    messages: tuple[Message, ...]


class GenerationTicket:
    """Lease for an in-flight cache fill.

    Exactly one ticket per cache key exists at any time. Waiting requests share the
    ticket and its result, so a single handler invocation fills a cold key even under
    concurrency.
    """

    __slots__ = ("generation", "etag", "event", "result")

    def __init__(self, generation: int) -> None:
        self.generation = generation
        self.etag: str | None = None
        self.event = anyio.Event()
        self.result: CachedResponse | None = None

    @property
    def done(self) -> bool:
        return self.event.is_set()

    async def wait(self) -> None:
        await self.event.wait()

    def finish(self, result: CachedResponse | None) -> None:
        self.result = result
        self.event.set()


def etag_for(messages: tuple[Message, ...], generation: int) -> str:
    """Build a validator from the response summary and its generation.

    The digest covers every response message (status line, headers and body), so the
    validator changes whenever the cached representation changes, and it is bound to
    the generation through a salt.
    """
    digest = hashlib.sha1()
    digest.update(b"litestar-response-cache\x00")
    digest.update(generation.to_bytes(8, "big", signed=False))
    for message in messages:
        digest.update(repr(message).encode("utf-8", errors="surrogatepass"))
        digest.update(b"\x1e")
    return digest.hexdigest()


def if_none_match_matches(header_value: str, etag: str) -> bool:
    """Evaluate an ``If-None-Match`` header against one validator."""
    for candidate in header_value.split(","):
        candidate = candidate.strip()
        if candidate == "*":
            return True
        if candidate[:2] in ("W/", "w/"):
            candidate = candidate[2:]
        if len(candidate) >= 2 and candidate[0] == '"' and candidate[-1] == '"':
            candidate = candidate[1:-1]
        if candidate == etag:
            return True
    return False


class StaleCacheEntry(Exception):
    """Raised when a stored candidate no longer belongs to the current generation."""

    def __init__(self, key: str) -> None:
        super().__init__(f"stale cache entry for {key!r}")
        self.key = key


class ResponseCacheManager:
    """In-process coordination for revocable, generation-tracked response caching.

    The manager never owns response data itself: accepted candidates live in the
    configured :class:`~litestar.stores.base.Store` together with their generation and
    validator. It only keeps per-key coordination state (generations and in-flight
    tickets), which makes revocation and recovery process-local and keeps the hot path
    to a handful of dictionary lookups.
    """

    __slots__ = ("_key_builder", "_generations", "_tickets", "_etags")

    def __init__(self, key_builder: CacheKeyBuilder) -> None:
        self._key_builder = key_builder
        # generation per key; a missing key means generation 0
        self._generations: dict[str, int] = {}
        # in-flight fill tickets per key
        self._tickets: dict[str, GenerationTicket] = {}
        # validator of the currently accepted candidate per key
        self._etags: dict[str, str] = {}

    def build_key(self, request: Request[Any, Any, Any]) -> str:
        return self._key_builder(request)

    def current_generation(self, key: str) -> int:
        return self._generations.get(key, 0)

    # ------------------------------------------------------------------
    # read side
    # ------------------------------------------------------------------
    def load(self, key: str, raw: bytes | None) -> CachedResponse | None:
        """Decode a store entry and accept it only if it matches the current generation.

        Entries written before a revocation, with an incompatible envelope or a corrupt
        payload are rejected with :class:`StaleCacheEntry` so the caller can purge them.
        """
        if raw is None:
            return None
        try:
            envelope = msgpack_decode(raw)
            version, generation, etag, messages = envelope
            if (
                version != ENVELOPE_VERSION
                or not isinstance(generation, int)
                or not isinstance(etag, str)
                or not isinstance(messages, list)
            ):
                raise ValueError("incompatible response cache envelope")
        except (TypeError, ValueError, KeyError) as exc:
            raise StaleCacheEntry(key) from exc
        if generation != self.current_generation(key) or self._etags.get(key) != etag:
            raise StaleCacheEntry(key)
        return CachedResponse(generation=generation, etag=etag, messages=tuple(messages))

    def conditional_match(self, request: Request[Any, Any, Any], etag: str) -> bool:
        """Return ``True`` when the request's ``If-None-Match`` validates the candidate."""
        for name, value in request.scope.get("headers", ()):
            if name == IF_NONE_MATCH:
                return if_none_match_matches(value.decode("latin-1"), etag)
        return False

    # ------------------------------------------------------------------
    # write side
    # ------------------------------------------------------------------
    def acquire_ticket(self, key: str) -> tuple[GenerationTicket, bool]:
        """Return the in-flight ticket for ``key`` and whether the caller owns it.

        A non-owner joins the in-flight fill and must :meth:`GenerationTicket.wait`
        instead of invoking the handler itself.
        """
        existing = self._tickets.get(key)
        if existing is not None:
            return existing, False
        ticket = GenerationTicket(generation=self.current_generation(key))
        self._tickets[key] = ticket
        return ticket, True

    def release_ticket(self, key: str, ticket: GenerationTicket) -> None:
        if self._tickets.get(key) is ticket:
            self._tickets.pop(key, None)

    def reject_published(self, key: str, ticket: GenerationTicket) -> None:
        """Roll back a candidate whose backing store write failed.

        Waiters are released without a result and the accepted validator is forgotten, so
        the next request performs a fresh fill. The in-flight slot is also released.
        """
        ticket.finish(None)
        self._etags.pop(key, None)
        self.release_ticket(key, ticket)

    def publish(
        self,
        *,
        key: str,
        ticket: GenerationTicket,
        messages: tuple[Message, ...],
        etag: str | None = None,
    ) -> CachedResponse:
        """Validate a filled candidate against the current generation.

        ``etag`` is reused verbatim when the response already carries an ``ETag`` header;
        otherwise a generation-bound digest of the response messages is used.

        Raises :class:`StaleCacheEntry` when the key was revoked while the fill was in
        flight; the candidate is then neither published nor served. The response that
        already started streaming is not interrupted.
        """
        if ticket.generation != self.current_generation(key):
            raise StaleCacheEntry(key)
        if etag is None:
            etag = etag_for(messages, ticket.generation)
        candidate = CachedResponse(generation=ticket.generation, etag=etag, messages=messages)
        ticket.etag = etag
        self._etags[key] = etag
        ticket.finish(candidate)
        return candidate

    def resolve_waiter(
        self, key: str, ticket: GenerationTicket
    ) -> CachedResponse | None:
        """Resolve a joined request against a finished ticket under the current rules."""
        if not ticket.done or ticket.generation != self.current_generation(key):
            return None
        result = ticket.result
        if result is None or self._etags.get(key) != result.etag:
            return None
        return result

    # ------------------------------------------------------------------
    # revocation / recovery
    # ------------------------------------------------------------------
    async def invalidate(self, store: Store, key: str) -> int:
        """Revoke every candidate for ``key`` in this process.

        Returns the new generation. In-flight fills keep their old generation and are
        rejected at :meth:`publish`; already streaming responses are not interrupted.
        The backing store entry is best-effort removed.
        """
        return await self._advance_generation(store, key)

    async def recover(self, store: Store, key: str) -> int:
        """Lift a previous revocation for ``key``.

        Advances the key to a fresh generation with no accepted candidate, so the next
        request fills it under the current rules. Returns the new generation.
        """
        return await self._advance_generation(store, key)

    async def _advance_generation(self, store: Store, key: str) -> int:
        generation = self._generations.get(key, 0) + 1
        self._generations[key] = generation
        self._etags.pop(key, None)
        try:
            await store.delete(key)
        except Exception:  # noqa: BLE001 - generation must advance even if the store is down
            pass
        return generation

    def reset(self) -> None:
        """Clear all process-local coordination state. Mainly useful for tests."""
        self._generations.clear()
        self._tickets.clear()
        self._etags.clear()
