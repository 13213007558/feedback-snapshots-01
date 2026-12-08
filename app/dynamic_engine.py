"""A SQLAlchemy engine whose PostgreSQL session defaults reload online.

The engine keeps a monotonically increasing *generation*. Every physical
connection is opened with the GUCs (for example ``search_path``) that were
current when it connected, and its backend is tagged with the generation in
``application_name`` so old and new sessions are distinguishable from the
server side.

A refresh never recreates the engine and never changes the process PID:

* A refresh *freeze* barrier (a condition variable) parks every fresh checkout
  before it touches QueuePool, while the transactions already in flight finish
  under the snapshot/GUCs they started with. They shrink to at most
  ``refresh_overflow`` (default 4) before the cutover proceeds, bounding how
  many old transactions can still be winding down afterwards.
* Instead of ``Pool.dispose()`` -- which resets the pool's overflow/capacity
  counters and lets old plus new generations double the backend count -- we
  advance the pool's invalidation timestamp. Idle and returned backends are
  then transparently recreated on their next checkout (see
  ``_ConnectionRecord.get_connection``), re-running the connect event that
  installs the new GUCs, *without* resetting capacity accounting. QueuePool
  therefore enforces a hard PostgreSQL-backend ceiling of
  pool_size + max_overflow, so the peak always stays within cap + 4.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine


@dataclass(frozen=True)
class SessionConfig:
    """Session defaults applied to every newly opened PostgreSQL backend."""

    generation: int
    search_path: str
    work_mem: str = "4MB"
    extra: Mapping[str, str] = field(default_factory=dict)

    def gucs(self) -> dict[str, str]:
        return {
            "search_path": self.search_path,
            "work_mem": self.work_mem,
            **{key: str(val) for key, val in self.extra.items()},
        }


class RefreshInProgress(RuntimeError):
    """Raised when a refresh starts while another one is still draining."""


class DynamicEngine:
    """Wraps one SQLAlchemy :class:`Engine` and adds online GUC refresh."""

    def __init__(
        self,
        url: str,
        initial: SessionConfig,
        *,
        pool_size: int = 8,
        max_overflow: int = 8,
        refresh_overflow: int = 4,
        application_prefix: str = "dynengine",
        drain_timeout: float = 30.0,
        checkout_timeout: float = 60.0,
        **engine_kwargs: Any,
    ) -> None:
        self._lock = threading.Lock()
        self._config = initial
        self.pool_size = pool_size
        self.max_overflow = max_overflow
        self.refresh_overflow = refresh_overflow
        self.drain_timeout = drain_timeout
        self.checkout_timeout = checkout_timeout
        self.application_prefix = application_prefix

        # Refresh barrier built on a condition variable, not a pool checkout.
        # While a cutover drains, fresh checkouts park here *before* touching
        # QueuePool, so a queued request never holds a connection the refresh
        # is waiting to reclaim. The hard PostgreSQL-backend ceiling is
        # enforced by QueuePool itself: we advance the pool invalidation
        # timestamp instead of dispose(), so a checked-out old backend keeps
        # its capacity slot and the pool can never grow beyond pool_size +
        # max_overflow (hence always within the cap + 4 acceptance bound).
        # ``_in_flight`` counts checked-out backends; ``_stale`` counts those
        # that predate the current generation.
        self._cond = threading.Condition()
        self._draining = False
        self._in_flight = 0
        self._stale = 0

        self.engine: Engine = create_engine(
            url,
            pool_size=pool_size,
            max_overflow=max_overflow,
            # Bounded wait: under sustained overload callers get a clear error
            # instead of blocking forever behind a long-running transaction.
            pool_timeout=engine_kwargs.pop("pool_timeout", 10.0),
            **engine_kwargs,
        )
        event.listen(self.engine, "connect", self._on_connect)
        event.listen(self.engine, "checkout", self._on_checkout)
        event.listen(self.engine, "checkin", self._on_checkin)

    # ------------------------------------------------------------------ config
    @property
    def config(self) -> SessionConfig:
        with self._lock:
            return self._config

    @property
    def generation(self) -> int:
        with self._lock:
            return self._config.generation

    @property
    def is_draining(self) -> bool:
        with self._cond:
            return self._draining

    def application_name(self, generation: int) -> str:
        return f"{self.application_prefix}-gen{generation}"

    # ----------------------------------------------------------- engine events
    def _on_connect(self, dbapi_connection, connection_record) -> None:
        config = self.config
        autocommit = getattr(dbapi_connection, "autocommit", None)
        if autocommit is not None:
            dbapi_connection.autocommit = True
        with dbapi_connection.cursor() as cur:
            cur.execute(
                "SELECT set_config('application_name', %s, false)",
                (self.application_name(config.generation),),
            )
            for name, value in config.gucs().items():
                cur.execute("SELECT set_config(%s, %s, false)", (name, value))
        if autocommit is not None:
            dbapi_connection.autocommit = False
        connection_record.info["generation"] = config.generation
        connection_record.info["gucs"] = config.gucs()

    def _on_checkout(
        self, dbapi_connection, connection_record, connection_proxy
    ) -> None:
        # Barrier runs before QueuePool hands out any backend, so a queued
        # request never occupies a connection while a cutover is draining.
        with self._cond:
            if self._draining:
                admitted = self._cond.wait_for(
                    lambda: not self._draining,
                    timeout=self.checkout_timeout,
                )
                if not admitted:
                    raise TimeoutError(
                        "timed out waiting for a connection during refresh"
                    )
            self._in_flight += 1
        # Remember the generation this backend actually carries; whether it is
        # stale is decided against the current generation at checkin time, so a
        # refresh happening mid-transaction is still accounted for correctly.
        gen = connection_record.info.get("generation")
        connection_record.info["checked_out_generation"] = gen

    def _on_checkin(self, dbapi_connection, connection_record) -> None:
        gen = connection_record.info.pop("checked_out_generation", None)
        with self._cond:
            self._in_flight -= 1
            # A backend is stale while open if it was born before the current
            # generation; the refresh seeds _stale and these decrements bring
            # it to zero as the lingering transactions finish.
            if gen is not None and gen < self.generation:
                self._stale = max(0, self._stale - 1)
            self._cond.notify_all()

    # ------------------------------------------------------------------ access
    def connect(self):
        """Open a SQLAlchemy connection (pool checkout, refresh-aware)."""
        return self.engine.connect()

    # ----------------------------------------------------------------- refresh
    def refresh(
        self,
        new_config: SessionConfig,
        *,
        timeout: float | None = None,
    ) -> int:
        """Apply ``new_config`` to every connection handed out afterwards.

        Already-running transactions keep their backend and finish under their
        original snapshot/GUCs. Every other backend is recycled on its next
        checkout: the pool's invalidation timestamp is advanced, so idle and
        returned connections are transparently recreated (running the connect
        event that installs the new GUCs) without resetting the pool's
        capacity accounting.

        Returns the number of stale backends still checked out at cutover
        (always <= ``refresh_overflow``).
        """
        with self._cond:
            if self._draining:
                raise RefreshInProgress("another refresh is still draining")
            # Enter draining *before* swapping the config so no checkout can
            # observe the new generation from an about-to-be-recycled backend.
            self._draining = True

        with self._lock:
            if new_config.generation <= self._config.generation:
                with self._cond:
                    self._draining = False
                    self._cond.notify_all()
                raise ValueError(
                    f"generation must increase: got {new_config.generation}, "
                    f"current {self._config.generation}"
                )
            self._config = new_config

        # Drain in-flight work to the overlap budget. Everything checked out
        # right now predates the new generation, so it is all stale; checkouts
        # admitted after the barrier lifts carry the new GUCs.
        with self._cond:
            self._stale = self._in_flight
            drained = self._cond.wait_for(
                lambda: self._stale <= self.refresh_overflow,
                timeout=self.drain_timeout if timeout is None else timeout,
            )
            if not drained:
                self._draining = False
                self._cond.notify_all()
                raise TimeoutError(
                    "stale transactions did not drain within timeout"
                )
            stale_in_flight = self._stale

        self._mark_pool_generation()

        with self._cond:
            self._draining = False
            self._cond.notify_all()
        return stale_in_flight

    def _mark_pool_generation(self) -> None:
        """Recycle every pre-existing backend on its next checkout.

        Advancing ``_invalidate_time`` (the same field ``Pool._invalidate``
        bumps) leaves the pool's overflow/capacity counters untouched, so the
        total number of PostgreSQL backends never exceeds pool_size +
        max_overflow even while old and new generations briefly coexist.
        """
        self.engine.pool._invalidate_time = time.time()

    def finish_drain(self) -> None:
        """No-op kept for API symmetry; refresh() lifts the barrier itself."""
        with self._cond:
            self._draining = False
            self._cond.notify_all()

    def reap_idle(self, *, timeout: float | None = None) -> int:
        """Close idle backends once every stale transaction has finished.

        Safe to call after the cutover's lingering transactions end: with no
        stale backend checked out, disposing idle connections cannot overlap
        an old generation, so the backend peak is unaffected. Returns the
        number of stale backends still open (0 once fully drained).
        """
        deadline = time.monotonic() + (
            self.drain_timeout if timeout is None else timeout
        )
        with self._cond:
            while self._stale > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self._stale
                self._cond.wait(timeout=remaining)
        self.engine.dispose()
        return 0

    # ----------------------------------------------------------------- metrics
    def in_flight_count(self) -> int:
        with self._cond:
            return self._in_flight

    def stale_count(self) -> int:
        """Backends still checked out that predate the current generation."""
        with self._cond:
            return self._stale

    def checked_out_count(self) -> int:
        return self.engine.pool.checkedout()

    def checked_in_count(self) -> int:
        return self.engine.pool.checkedin()

    def dispose(self) -> None:
        self.engine.dispose()
