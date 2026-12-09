from __future__ import annotations

import logging
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("uvicorn.error")

#: Maximum number of transitional (retired) generations kept alive besides the
#: active one. Two gives an operator room to withdraw either of the last two
#: switches, while ``DEFAULT_KEEP_GENERATIONS + 1`` bounds how many generations
#: hold resources at rest. A generation still leased by an in-flight response
#: occupies one of these slots, so a rollback target is always reachable until
#: the cap is exceeded.
DEFAULT_KEEP_GENERATIONS = 2


class GenerationState(dict):
    """Lifespan state belonging to one deployment generation.

    Behaves like the plain dict Uvicorn historically copied into every ASGI
    scope, and additionally tags itself with its generation number so the
    registry can resolve a mapping an application kept a reference to.
    """

    generation: int

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.generation = -1
        self._registry: GenerationRegistry | None = None


def registry_of(state: Any) -> GenerationRegistry | None:
    """Return the registry attached to a lifespan state mapping, if any."""
    registry = getattr(state, "_registry", None)
    return registry if isinstance(registry, GenerationRegistry) else None


class _LegacyLease:
    """Lease stand-in for protocols wired with a plain state dict (tests, embedders).

    It preserves the historical ``app_state.copy()`` behaviour of a request
    scope and releases nothing, so protocol classes never have to know whether
    they were started by a full :class:`Server` or by a lower-level caller.
    """

    generation = -1

    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state

    def scope_state(self) -> dict[str, Any]:
        return self.state.copy()

    def release(self) -> None:
        pass


def acquire_lease(state: Any) -> Lease:
    """Take the generation lease for a new request from a protocol's app state."""
    registry = registry_of(state)
    if registry is None:
        return _LegacyLease(state if isinstance(state, dict) else {})
    return registry.acquire()


@dataclass
class GenerationLease:
    """One request or stream keeping a generation's resources alive."""

    generation: int
    state: dict[str, Any]
    registry: GenerationRegistry
    released: bool = False

    def scope_state(self) -> dict[str, Any]:
        """Per-request copy of the leased state.

        The copy is shallow, exactly like the historical ``app_state.copy()``:
        key-level edits stay inside the request, while nested objects (the
        actual resources) are shared with the generation, which the lease keeps
        alive until the request finishes.
        """
        return dict(self.state)

    def release(self) -> None:
        """Drop this lease. Idempotent, so protocol error paths may call it twice."""
        if not self.released:
            self.released = True
            self.registry.release(self.generation)


Lease = GenerationLease | _LegacyLease


@dataclass
class _Generation:
    number: int
    state: GenerationState
    close: Callable[[dict[str, Any]], None] | None = None
    created_at: float = field(default_factory=time.time)
    leases: int = 0
    retired: bool = False
    closed: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "generation": self.number,
            "leases": self.leases,
            "retired": self.retired,
            "closed": self.closed,
            "created_at": self.created_at,
        }


class GenerationRegistry:
    """Keeps each deployment generation of the lifespan state separate.

    Uvicorn copies ``lifespan.state`` into every ASGI scope. Reloading that
    state in place while the process keeps serving let a request admitted
    before the reload observe new values half-way through its response. Every
    admitted request now takes a :class:`GenerationLease`: it sees one
    generation's state for its whole lifetime, while requests admitted after a
    confirmed switch see the new generation.

    A retired generation is only dropped once it has no lease and the retired
    count exceeds ``keep``. Dropping releases its resources; an explicit
    ``close`` callback, when supplied, runs at exactly that point.
    """

    def __init__(self, state: dict[str, Any] | None = None, *, keep: int = DEFAULT_KEEP_GENERATIONS) -> None:
        self._entries: OrderedDict[int, _Generation] = OrderedDict()
        self._next_generation = 0
        self._keep = keep
        self._switches = 0
        self._closed = 0
        self._active: int | None = None
        #: Optional release hook applied to every generation opened through
        #: ``switch`` when the caller does not pass its own ``close``.
        self.release_hook: Callable[[dict[str, Any]], None] | None = None
        if state is not None:
            self.install(state)

    # -- properties ---------------------------------------------------
    @property
    def active_generation(self) -> int | None:
        return self._active

    @property
    def keep(self) -> int:
        return self._keep

    def set_keep(self, keep: int) -> None:
        """Change how many retired generations may stay resident."""
        self._validate_keep(keep)
        self._keep = keep
        self._evict()

    @property
    def state(self) -> GenerationState:
        """The active generation's mapping. Installs an empty one if needed."""
        self._ensure_installed()
        assert self._active is not None
        return self._entries[self._active].state

    # -- lifecycle ----------------------------------------------------
    def install(self, state: dict[str, Any] | None = None) -> GenerationState:
        """Adopt ``state`` as the first generation.

        The lifespan implementation calls this before application startup fills
        the mapping. Because the returned object is the mapping handed to the
        lifespan scope and exposed as ``lifespan.state``, in-place mutations by
        startup hooks keep the historical behaviour.
        """
        entry = self._create(state)
        self._entries[entry.number] = entry
        self._active = entry.number
        return entry.state

    def switch(
        self,
        state: dict[str, Any] | None = None,
        *,
        keep: int | None = None,
        close: Callable[[dict[str, Any]], None] | None = None,
    ) -> GenerationState:
        """Publish a new generation; the previous one becomes transitional."""
        self._ensure_installed()
        if keep is not None:
            self.set_keep(keep)
        entry = self._create(state, close=close if close is not None else self.release_hook)
        self._entries[entry.number] = entry
        previous = self._active
        if previous is not None:
            self._entries[previous].retired = True
        self._active = entry.number
        self._switches += 1
        self._evict()
        logger.info(
            "Lifespan state switched to generation %d (previous %s, %d live, keep=%d)",
            entry.number,
            "-" if previous is None else previous,
            len(self._entries),
            self._keep,
        )
        return entry.state

    def rollback(self, generation: int | None = None) -> GenerationState:
        """Make a retained generation active again without recreating resources."""
        self._ensure_installed()
        if generation is None:
            generation = self._rollback_target()
        entry = self._entries.get(generation)
        if entry is None:
            raise KeyError(f"lifespan generation {generation} is no longer retained")
        previous = self._active
        if previous is not None and previous != generation:
            self._entries[previous].retired = True
        entry.retired = False
        self._active = generation
        self._switches += 1
        self._evict()
        logger.info(
            "Lifespan state rolled back to generation %d (previous %s, %d live, keep=%d)",
            generation,
            "-" if previous is None else previous,
            len(self._entries),
            self._keep,
        )
        return entry.state

    def close_all(self) -> None:
        """Release every retained generation (process shutdown)."""
        for entry in list(self._entries.values()):
            self._close(entry)
        self._entries.clear()
        self._active = None

    # -- leases -------------------------------------------------------
    def acquire(self) -> GenerationLease:
        """Bind a new request to the generation active right now."""
        self._ensure_installed()
        assert self._active is not None
        entry = self._entries[self._active]
        entry.leases += 1
        return GenerationLease(generation=entry.number, state=entry.state, registry=self)

    def release(self, generation: int) -> None:
        entry = self._entries.get(generation)
        if entry is None:
            return
        if entry.leases > 0:
            entry.leases -= 1
        self._evict()

    # -- introspection ------------------------------------------------
    def live_generations(self) -> list[dict[str, Any]]:
        return [entry.as_dict() for entry in self._entries.values()]

    def snapshot(self) -> dict[str, Any]:
        return {
            "wall_time": time.time(),
            "active_generation": self._active,
            "keep": self._keep,
            "switches": self._switches,
            "closed": self._closed,
            "live_generations": self.live_generations(),
        }

    # -- internals ----------------------------------------------------
    @staticmethod
    def _validate_keep(keep: int) -> None:
        if isinstance(keep, bool) or not isinstance(keep, int):
            raise TypeError("keep must be an integer")
        if keep < 0:
            raise ValueError("keep must be non-negative")

    def _create(
        self, state: dict[str, Any] | None, close: Callable[[dict[str, Any]], None] | None = None
    ) -> _Generation:
        number = self._next_generation
        self._next_generation += 1
        values = dict(state) if state is not None else {}
        stamped = GenerationState(values)
        stamped.generation = number
        stamped._registry = self
        return _Generation(number=number, state=stamped, close=close)

    def _evict(self) -> None:
        """Drop the oldest idle retired generations while above the cap.

        A generation with an outstanding lease is never dropped, because its
        resources belong to an in-flight response. It is retired as soon as its
        last lease releases, and then counts against ``keep`` like any other.
        """
        while True:
            retired = [entry for entry in self._entries.values() if entry.retired]
            if len(retired) <= self._keep:
                return
            # Evict the oldest idle generation, so a generation that just
            # released stays reachable for a rollback until its slot is needed.
            victim = next((entry for entry in retired if entry.leases == 0), None)
            if victim is None:
                return
            self._close(victim)
            del self._entries[victim.number]

    def _close(self, entry: _Generation) -> None:
        if entry.closed:
            return
        entry.closed = True
        self._closed += 1
        hook = entry.close if entry.close is not None else self.release_hook
        if hook is not None:
            try:
                hook(entry.state)
            except Exception:  # pragma: no cover - a user callback must not break serving
                logger.error("Error releasing lifespan generation %d", entry.number, exc_info=True)
        logger.debug("Lifespan generation %d released", entry.number)

    def _rollback_target(self) -> int:
        candidates = [number for number, entry in self._entries.items() if entry.retired]
        if not candidates:
            raise KeyError("no previous lifespan generation is retained to roll back to")
        return max(candidates)

    def _ensure_installed(self) -> None:
        if self._active is None:
            self.install({})
