"""
Generation-aware history retention for cache regions.

The standard :class:`.CacheRegion` keeps exactly one value per key.  When a
value is replaced (a refresh) or hidden by region invalidation, the previous
value is overwritten in the backend and can no longer be inspected.  The
:class:`.HistoryCacheRegion` in this module keeps the displaced values around
for a configurable *history retention window* so that an on-call engineer can
still look up the result that a previous report run produced.

The two concerns are intentionally independent:

* Business reads (:meth:`.HistoryCacheRegion.get`,
  :meth:`.HistoryCacheRegion.get_or_create`) keep honoring the existing
  expiration and invalidation rules and only ever see the current generation.
* History reads (:meth:`.HistoryCacheRegion.get_history`) and history
  reclamation (:meth:`.HistoryCacheRegion.plan_cleanup`) operate on previous
  generations and never affect what a business read returns.

Every successful write advances a monotonically increasing *generation* for
the key.  A reclamation :class:`.CleanupPlan` records the concrete
generations it is allowed to remove.  If another worker refreshes the key
while a plan is pending, executing the stale plan still reclaims its own
(older) generations while the freshly written generation keeps following the
normal invalidation rules.

The retention logic relies on an injectable :class:`.Clock`.  Production code
uses the wall clock (:func:`.system_clock`) while tests drive a
:class:`.ManualClock` deterministically.

History entries are stored as Python objects through the backend's object
``get``/``set`` interface.  The in-process object backends
(``dogpile.cache.memory`` and ``dogpile.cache.memory_pickle``) support this
directly, which also matches the backends used for the local report workers.

"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Mapping
from dataclasses import dataclass
import datetime
import threading
import time
from typing import Any
from typing import cast
from typing import Protocol
from typing import runtime_checkable

from .api import CachedValue
from .api import KeyType
from .api import NO_VALUE
from .api import ValuePayload
from .exception import DogpileCacheException
from .exception import ValidationError
from .region import CacheRegion

__all__ = [
    "CleanupPlan",
    "CleanupReport",
    "Clock",
    "Generation",
    "HistoryCacheRegion",
    "HistoryEntry",
    "HistoryRefreshError",
    "ManualClock",
    "ReclaimedEntry",
    "RefreshResult",
    "make_history_region",
    "system_clock",
]

_INDEX_PREFIX = "|dogpile_history_index|"
_ENTRY_PREFIX = "|dogpile_history_entry|"


@runtime_checkable
class Clock(Protocol):
    """A source of the current time.

    The protocol only requires a parameterless ``time()`` callable returning
    epoch seconds, mirroring :func:`time.time`.  :class:`.ManualClock` provides
    a controllable implementation for tests.

    """

    def time(self) -> float:
        """Return the current time in epoch seconds."""
        raise NotImplementedError()


@dataclass(frozen=True)
class _SystemClock:
    """The default :class:`.Clock`, backed by the wall clock."""

    def time(self) -> float:
        return time.time()


def system_clock() -> Clock:
    """Return a :class:`.Clock` backed by :func:`time.time`."""

    return _SystemClock()


class ManualClock:
    """A controllable :class:`.Clock` for deterministic tests.

    Time only moves when :meth:`.ManualClock.advance` or
    :meth:`.ManualClock.set` is called, so retention window behavior can be
    exercised without real ``sleep`` calls.

    """

    def __init__(self, start: float = 0.0):
        self._now = float(start)

    def time(self) -> float:
        return self._now

    def set(self, value: float) -> float:
        """Move the clock to ``value`` epoch seconds and return that value."""

        self._now = float(value)
        return self._now

    def advance(self, seconds: float) -> float:
        """Advance the clock by ``seconds`` and return the new time."""

        self._now += float(seconds)
        return self._now


@dataclass(frozen=True)
class Generation:
    """Identify one successfully written generation of a key.

    :ivar gen: the monotonically increasing generation number.
    :ivar written_at: the time the generation was written.  For the live value
     this is its creation time; for a historical value it is the time the value
     was retired into the history store, which the retention window is measured
     from.

    """

    gen: int
    written_at: float


@dataclass(frozen=True)
class HistoryEntry:
    """A previous generation retained for on-call lookups.

    :ivar gen: the generation number of the retained value.
    :ivar written_at: the time the value was retired into history.
    :ivar payload: the cached value as returned to business callers at the
     time.
    :ivar metadata: the metadata that accompanied the cached value.

    """

    gen: int
    written_at: float
    payload: ValuePayload
    metadata: Mapping[str, Any]


@dataclass(frozen=True)
class RefreshResult:
    """Outcome of a successful :meth:`.HistoryCacheRegion.refresh` call.

    :ivar payload: the value produced by the creator.
    :ivar generation: the generation that was just written, or ``None`` when
     history retention is disabled.
    :ivar history: the historical generations still inside the retention window
     after the write, newest first.

    """

    payload: ValuePayload
    generation: Generation | None
    history: tuple[HistoryEntry, ...]


class HistoryRefreshError(DogpileCacheException):
    """Raised when a refresh creator fails.

    The original exception is preserved as the cause (``raise ... from err``)
    and remains available as :attr:`.original`.  Because a failing creator does
    not write anything, the state visible before the failed attempt is reported
    so the caller can tell which generation last succeeded and which historical
    values are still inside the retention window.

    """

    def __init__(
        self,
        key: KeyType,
        original: BaseException,
        last_generation: Generation | None,
        history: tuple[HistoryEntry, ...],
    ):
        super().__init__("Refresh failed for key %r: %s" % (key, original))
        self.key = key
        self.original = original
        self.last_generation = last_generation
        self.history = history


@dataclass(frozen=True)
class ReclaimedEntry:
    """A single historical generation removed by a cleanup."""

    key: KeyType
    gen: int
    written_at: float


@dataclass(frozen=True)
class CleanupReport:
    """The result of executing a :class:`.CleanupPlan`.

    :ivar planned: number of candidates the plan captured.
    :ivar reclaimed: generations actually removed by this execution.
    :ivar missing: candidates that were already gone when executed, for example
     because an earlier execution or another worker already removed them.

    """

    planned: int
    reclaimed: tuple[ReclaimedEntry, ...]
    missing: int


@dataclass(frozen=True)
class _CleanupItem:
    key: KeyType
    mangled_key: KeyType
    gen: int
    written_at: float


@dataclass(frozen=True)
class CleanupPlan:
    """A generation-scoped reclamation plan.

    A plan is a point-in-time snapshot: it captures only the generations whose
    retention window has elapsed at planning time.  Each item carries its
    generation number, so executing the plan later never touches a generation a
    concurrent worker wrote in the meantime.  Execution is idempotent; running
    the same plan twice yields no additional reclamation.

    Construct plans through :meth:`.HistoryCacheRegion.plan_cleanup` rather
    than instantiating this class directly.

    """

    region: HistoryCacheRegion
    items: tuple[_CleanupItem, ...]
    planned_at: float
    missing_at_plan: int = 0

    def __len__(self) -> int:
        return len(self.items)

    def execute(self) -> CleanupReport:
        """Reclaim the generations captured by this plan.

        Only generations still present and still retired are removed.  A live
        generation is never removed, even if a stale plan happens to reference
        its number.

        """

        return self.region._execute_cleanup(self)


class HistoryCacheRegion(CacheRegion):
    """A :class:`.CacheRegion` with an optional history retention window.

    :param history_retention_window: number of seconds, or a
     :class:`datetime.timedelta`, that displaced generations remain readable
     through :meth:`.get_history` before becoming eligible for reclamation.
     ``None`` (the default) disables history retention entirely and the region
     behaves exactly like a plain :class:`.CacheRegion`.
    :param clock: optional :class:`.Clock` used for retention bookkeeping.
     Defaults to the wall clock.  Tests pass a :class:`.ManualClock`.

    Remaining constructor and :meth:`.configure` arguments are identical to
    :class:`.CacheRegion`.

    """

    def __init__(
        self,
        *arg: Any,
        history_retention_window: float | datetime.timedelta | None = None,
        clock: Clock | None = None,
        **kw: Any,
    ):
        super().__init__(*arg, **kw)

        self.history_retention_window: float | None = self._validate_window(
            history_retention_window
        )
        self._history_enabled = self.history_retention_window is not None
        self._clock: Clock = clock if clock is not None else system_clock()
        self._history_lock = threading.RLock()

        # best-effort, in-process generation counters; the value stored in the
        # backend remains the source of truth when another worker is involved.
        self._gen_counters: dict[KeyType, int] = {}
        self._tracked_index_keys: set[KeyType] = set()

    @staticmethod
    def _validate_window(
        window: float | datetime.timedelta | None,
    ) -> float | None:
        if window is None:
            return None
        if isinstance(window, datetime.timedelta):
            seconds = window.total_seconds()
        elif isinstance(window, (int, float)):
            seconds = float(window)
        else:
            raise ValidationError(
                "history_retention_window must be a number, timedelta or None"
            )
        if seconds < 0:
            raise ValidationError(
                "history_retention_window must not be negative"
            )
        return seconds

    @property
    def history_enabled(self) -> bool:
        """Return ``True`` when history retention is configured."""

        return self._history_enabled

    @property
    def clock(self) -> Clock:
        """Return the clock used for retention bookkeeping."""

        return self._clock

    # ------------------------------------------------------------------
    # key / storage helpers
    # ------------------------------------------------------------------
    def _mangle(self, key: KeyType) -> KeyType:
        return self.key_mangler(key) if self.key_mangler else key

    def _index_key(self, mangled_key: KeyType) -> KeyType:
        return f"{_INDEX_PREFIX}{mangled_key}"

    def _entry_key(self, mangled_key: KeyType, gen: int) -> KeyType:
        return f"{_ENTRY_PREFIX}{mangled_key}#{gen}"

    @staticmethod
    def _strip_index_prefix(index_key: KeyType) -> KeyType:
        return index_key[len(_INDEX_PREFIX) :]

    def _read_index_gens(self, mangled_key: KeyType) -> list[int]:
        raw = self.backend.get(self._index_key(mangled_key))
        if raw is NO_VALUE or raw is None:
            return []
        return list(raw["gens"])

    def _write_index_gens(self, mangled_key: KeyType, gens: list[int]) -> None:
        index_key = self._index_key(mangled_key)
        self._tracked_index_keys.add(index_key)
        self.backend.set(index_key, {"gens": sorted(gens)})

    def _read_entry(
        self, mangled_key: KeyType, gen: int
    ) -> HistoryEntry | None:
        entry = self.backend.get(self._entry_key(mangled_key, gen))
        if entry is NO_VALUE or entry is None:
            return None
        return cast(HistoryEntry, entry)

    def _delete_entry(self, mangled_key: KeyType, gen: int) -> None:
        self.backend.delete(self._entry_key(mangled_key, gen))

    def _advance_generation(self, mangled_key: KeyType, old_value: Any) -> int:
        old_gen = (
            old_value.metadata.get("gen")
            if isinstance(old_value, CachedValue)
            else None
        )
        next_gen = (
            max(self._gen_counters.get(mangled_key, 0), old_gen or 0) + 1
        )
        self._gen_counters[mangled_key] = next_gen
        return next_gen

    @staticmethod
    def _with_gen(value: CachedValue, gen: int) -> CachedValue:
        metadata = dict(value.metadata)
        metadata["gen"] = gen
        return CachedValue(value.payload, metadata)

    def _store_history(
        self, mangled_key: KeyType, old_value: CachedValue
    ) -> None:
        gen = old_value.metadata.get("gen")
        if gen is None:
            return

        entry = HistoryEntry(
            gen=gen,
            written_at=self._clock.time(),
            payload=old_value.payload,
            metadata=dict(old_value.metadata),
        )
        gens = self._read_index_gens(mangled_key)
        if gen not in gens:
            gens.append(gen)
        self.backend.set(self._entry_key(mangled_key, gen), entry)
        self._write_index_gens(mangled_key, gens)

    # ------------------------------------------------------------------
    # write path
    # ------------------------------------------------------------------
    def _write_generation(
        self, mangled_key: KeyType, value: CachedValue
    ) -> Generation | None:
        """Archive the current value, then write ``value`` as a new
        generation."""

        if not self._history_enabled:
            super()._set_cached_value_to_backend(mangled_key, value)
            return None

        with self._history_lock:
            old_value = self._get_from_backend(mangled_key)
            new_gen = self._advance_generation(mangled_key, old_value)

            if old_value is not NO_VALUE and isinstance(
                old_value, CachedValue
            ):
                self._store_history(mangled_key, old_value)

            stamped = self._with_gen(value, new_gen)
            super()._set_cached_value_to_backend(mangled_key, stamped)
            return Generation(new_gen, self._clock.time())

    def set(self, key: KeyType, value: ValuePayload) -> None:
        if not self._history_enabled:
            super().set(key, value)
            return

        mangled_key = self._mangle(key)
        self._write_generation(mangled_key, self._value(value))

    def _set_cached_value_to_backend(
        self, key: KeyType, value: CachedValue
    ) -> None:
        self._write_generation(key, value)

    def set_multi(self, mapping: Mapping[KeyType, ValuePayload]) -> None:
        if not self._history_enabled:
            super().set_multi(mapping)
            return
        for key, value in mapping.items():
            self.set(key, value)

    def _set_multi_cached_value_to_backend(
        self, mapping: Mapping[KeyType, CachedValue]
    ) -> None:
        if not self._history_enabled:
            super()._set_multi_cached_value_to_backend(mapping)
            return
        for key, value in mapping.items():
            self._write_generation(key, value)

    # ------------------------------------------------------------------
    # explicit refresh with observable outcome
    # ------------------------------------------------------------------
    def refresh(
        self, key: KeyType, creator: Callable[[], ValuePayload]
    ) -> RefreshResult:
        """Force regeneration of ``key`` and report the written generation.

        Unlike :meth:`.get_or_create`, this always invokes ``creator`` and
        writes its result, bypassing the dogpile lock and the expiration check.
        The current generation is archived according to the retention window
        before the new one becomes visible to business reads.

        When the creator raises, nothing is written and a
        :class:`.HistoryRefreshError` is raised describing the generation that
        last succeeded and the history still within the window.

        """

        if not self._history_enabled:
            payload = creator()
            self.set(key, payload)
            return RefreshResult(payload, None, ())

        try:
            payload = creator()
        except Exception as err:
            raise HistoryRefreshError(
                key,
                err,
                self.current_generation(key),
                self.get_history(key),
            ) from err

        generation = self.set_with_generation(key, payload)
        return RefreshResult(payload, generation, self.get_history(key))

    def set_with_generation(
        self, key: KeyType, value: ValuePayload
    ) -> Generation:
        """Set ``value`` and return the :class:`.Generation` written."""

        if not self._history_enabled:
            self.set(key, value)
            return Generation(0, self._clock.time())

        mangled_key = self._mangle(key)
        result = self._write_generation(mangled_key, self._value(value))
        assert result is not None
        return result

    # ------------------------------------------------------------------
    # history reads
    # ------------------------------------------------------------------
    def _history_entries(
        self, mangled_key: KeyType, within_window_only: bool
    ) -> tuple[HistoryEntry, ...]:
        if not self._history_enabled:
            return ()

        now = self._clock.time()
        cutoff = (
            now - self.history_retention_window
            if self.history_retention_window is not None
            else now
        )
        entries: list[HistoryEntry] = []
        for gen in self._read_index_gens(mangled_key):
            entry = self._read_entry(mangled_key, gen)
            if entry is None:
                continue
            if within_window_only and entry.written_at <= cutoff:
                continue
            entries.append(entry)
        entries.sort(key=lambda item: item.gen, reverse=True)
        return tuple(entries)

    def get_history(self, key: KeyType) -> tuple[HistoryEntry, ...]:
        """Return retained generations for ``key`` still within the window.

        Entries are returned newest generation first.  Entries older than the
        retention window remain physically stored until a cleanup runs, but are
        not returned here.  Returns an empty tuple when retention is disabled.

        """

        if not self._history_enabled:
            return ()
        return self._history_entries(self._mangle(key), True)

    def get_all_history(self, key: KeyType) -> tuple[HistoryEntry, ...]:
        """Return every retained generation for ``key``, including expired
        ones.

        This includes entries that have aged out of the retention window but
        have not yet been reclaimed by a cleanup.

        """

        if not self._history_enabled:
            return ()
        return self._history_entries(self._mangle(key), False)

    def current_generation(self, key: KeyType) -> Generation | None:
        """Return the live generation for ``key`` or ``None`` if absent.

        A value written while history retention was disabled carries no
        generation marker and also reports ``None``.

        """

        cache_value = self._get_cache_value(key, ignore_expiration=True)
        if cache_value is NO_VALUE or not isinstance(cache_value, CachedValue):
            return None
        gen = cache_value.metadata.get("gen")
        if gen is None:
            return None
        return Generation(gen, cache_value.cached_time)

    def generations_in_window(self, key: KeyType) -> tuple[Generation, ...]:
        """Return the generations still inside the retention window."""

        return tuple(
            Generation(entry.gen, entry.written_at)
            for entry in self.get_history(key)
        )

    # ------------------------------------------------------------------
    # reclamation
    # ------------------------------------------------------------------
    def _iter_managed_index_keys(self) -> list[KeyType]:
        keys = set(self._tracked_index_keys)

        actual = self.actual_backend
        cache_dict = getattr(actual, "_cache", None)
        if isinstance(cache_dict, dict):
            for stored_key in cache_dict:
                if isinstance(stored_key, str) and stored_key.startswith(
                    _INDEX_PREFIX
                ):
                    keys.add(stored_key)
        return sorted(keys)

    def plan_cleanup(self, key: KeyType | None = None) -> CleanupPlan:
        """Capture a :class:`.CleanupPlan` of generations past their window.

        :param key: restrict the plan to one business key, or plan across every
         managed key when ``None``.
        :return: a plan whose items reference concrete generations.  Passing
         the plan to :meth:`.CleanupPlan.execute` performs the actual removal.

        """

        if not self._history_enabled:
            return CleanupPlan(
                region=self, items=(), planned_at=self._clock.time()
            )

        now = self._clock.time()
        assert self.history_retention_window is not None
        cutoff = now - self.history_retention_window

        if key is None:
            index_keys = self._iter_managed_index_keys()
        else:
            index_keys = [self._index_key(self._mangle(key))]

        items: list[_CleanupItem] = []
        missing = 0
        with self._history_lock:
            for index_key in index_keys:
                mangled_key = self._strip_index_prefix(index_key)
                for gen in self._read_index_gens(mangled_key):
                    entry = self._read_entry(mangled_key, gen)
                    if entry is None:
                        missing += 1
                    elif entry.written_at <= cutoff:
                        items.append(
                            _CleanupItem(
                                key=key if key is not None else mangled_key,
                                mangled_key=mangled_key,
                                gen=gen,
                                written_at=entry.written_at,
                            )
                        )

        return CleanupPlan(
            region=self,
            items=tuple(items),
            planned_at=now,
            missing_at_plan=missing,
        )

    def _execute_cleanup(self, plan: CleanupPlan) -> CleanupReport:
        reclaimed: list[ReclaimedEntry] = []
        missing = 0

        with self._history_lock:
            for item in plan.items:
                live = self._get_from_backend(item.mangled_key)
                if (
                    isinstance(live, CachedValue)
                    and live.metadata.get("gen") == item.gen
                ):
                    # never reclaim a generation that is the current value
                    continue

                entry = self._read_entry(item.mangled_key, item.gen)
                if (
                    entry is None
                    or entry.gen != item.gen
                    or entry.written_at != item.written_at
                ):
                    missing += 1
                    continue

                self._delete_entry(item.mangled_key, item.gen)
                gens = [
                    existing
                    for existing in self._read_index_gens(item.mangled_key)
                    if existing != item.gen
                ]
                if gens:
                    self._write_index_gens(item.mangled_key, gens)
                else:
                    self.backend.delete(self._index_key(item.mangled_key))
                    self._tracked_index_keys.discard(
                        self._index_key(item.mangled_key)
                    )
                reclaimed.append(
                    ReclaimedEntry(
                        key=item.key,
                        gen=item.gen,
                        written_at=item.written_at,
                    )
                )

        return CleanupReport(
            planned=len(plan.items),
            reclaimed=tuple(reclaimed),
            missing=missing,
        )

    def reclaim_expired(self, key: KeyType | None = None) -> CleanupReport:
        """Plan and immediately execute reclamation in one step."""

        return self.plan_cleanup(key).execute()


def make_history_region(
    *arg: Any,
    history_retention_window: float | datetime.timedelta | None = None,
    clock: Clock | None = None,
    **kw: Any,
) -> HistoryCacheRegion:
    """Instantiate a new :class:`.HistoryCacheRegion`.

    Arguments mirror :func:`.make_region`, plus the history-specific
    ``history_retention_window`` and ``clock`` parameters.

    """

    return HistoryCacheRegion(
        *arg,
        history_retention_window=history_retention_window,
        clock=clock,
        **kw,
    )
