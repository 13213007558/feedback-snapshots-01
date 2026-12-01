"""In-memory fragment cache backend with an append-only invalidation ledger.

``RecordingMemoryStore`` is deliberately framework-agnostic: it stores the
rendered fragment strings keyed by the structured keys from
:mod:`email_fragment.keys`, records every hit / recovery (miss + recompute)
/ write / invalidation / stale-write disposition, and keeps monotonic
fence epochs per ``(purpose, fragment, provider)`` selector so that a late
write-back from a producer of an older rule generation can never reinstall
stale content.

``RecordingMemoryCacheImpl`` adapts the store to Mako's
:class:`mako.cache.CacheImpl` API and is registered as the
``"email-fragment-recording"`` plugin.  A single shared store is injected
through ``Template(cache_args={"recording_store": store})`` (or
``TemplateLookup(..., cache_args=...)``); every template in the scenario --
child and shared parent alike -- therefore reports into one ledger.
"""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from mako.cache import CacheImpl

from email_fragment.keys import parse_key

STEP_VAR: ContextVar[str] = ContextVar("email_fragment_step", default="-")
PURPOSE_VAR: ContextVar[str | None] = ContextVar(
    "email_fragment_purpose", default=None
)


@dataclass
class CacheEntry:
    key: str
    purpose: str
    fragment: str
    provider: str
    revision: str
    value: str
    created_seq: int
    created_step: str
    recovery_location: str | None = None
    producer: str = "mako-render"
    hits: int = 0
    hit_steps: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "purpose": self.purpose,
            "fragment": self.fragment,
            "provider": self.provider,
            "revision": self.revision,
            "created_seq": self.created_seq,
            "created_step": self.created_step,
            "recovery_location": self.recovery_location,
            "producer": self.producer,
            "hits": self.hits,
            "hit_steps": list(self.hit_steps),
            "value_preview": self.value,
        }


class RecordingMemoryStore:
    """Shared in-memory cache plus the acceptance ledger."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.entries: dict[str, CacheEntry] = {}
        self.events: list[dict[str, Any]] = []
        self.invalidations: list[dict[str, Any]] = []
        self.quarantine: list[dict[str, Any]] = []
        self.fences: dict[tuple[str, str, str], int] = {}
        self.retired_keys: set[str] = set()
        self.catalog: Any = None
        self._seq = 0

    # -- context / ledger helpers -------------------------------------

    @contextmanager
    def step_scope(self, step: str, purpose: str | None = None):
        """Context manager tagging all cache events of one render step."""

        token_step = STEP_VAR.set(step)
        token_purpose = PURPOSE_VAR.set(purpose)
        try:
            yield self
        finally:
            STEP_VAR.reset(token_step)
            PURPOSE_VAR.reset(token_purpose)

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _record(self, kind: str, key: str | None = None, **fields: Any) -> dict[str, Any]:
        record: dict[str, Any] = {
            "seq": self._next_seq(),
            "ts": round(time.time(), 6),
            "step": STEP_VAR.get(),
            "kind": kind,
            "key": key,
        }
        parsed = parse_key(key) if key else None
        if parsed:
            record.update(parsed)
        record.update(fields)
        self.events.append(record)
        return record

    def _recovery_location(self, parsed: dict[str, str]) -> str | None:
        if self.catalog is None:
            return None
        return self.catalog.recovery_location(parsed["provider"], parsed["fragment"])

    # -- Mako CacheImpl surface ----------------------------------------

    def get_or_create(
        self, key: str, creation_function, **_kw: Any
    ) -> str:
        with self._lock:
            parsed = parse_key(key)
            if parsed is None:
                # Stock/default-style keys (e.g. plain render_<def>) still
                # work through the recording backend, just without the
                # purpose/version coordinates.
                if key in self.entries:
                    entry = self.entries[key]
                    entry.hits += 1
                    entry.hit_steps.append(STEP_VAR.get())
                    self._record("cache_hit", key, legacy=True)
                    return entry.value
                value = creation_function()
                entry = CacheEntry(
                    key=key,
                    purpose="-",
                    fragment=key,
                    provider="-",
                    revision="-",
                    value=value,
                    created_seq=self._seq + 1,
                    created_step=STEP_VAR.get(),
                )
                self.entries[key] = entry
                self._record("cache_miss_recover", key, legacy=True)
                self._record("cache_write_create", key, legacy=True)
                return value

            current_purpose = PURPOSE_VAR.get()
            if current_purpose is not None and current_purpose != parsed["purpose"]:
                raise PermissionError(
                    "purpose isolation violation: request purpose %r tried to "
                    "read key purpose %r (key=%s)"
                    % (current_purpose, parsed["purpose"], key)
                )

            entry = self.entries.get(key)
            if entry is not None:
                entry.hits += 1
                entry.hit_steps.append(STEP_VAR.get())
                self._record(
                    "cache_hit",
                    key,
                    entry_created_seq=entry.created_seq,
                    hit_no=entry.hits,
                )
                return entry.value

            recovery_location = self._recovery_location(parsed)
            self._record(
                "cache_miss_recover",
                key,
                recovery_location=recovery_location,
                reason="entry absent for purpose/provider revision",
            )
            value = creation_function()
            entry = CacheEntry(
                key=key,
                purpose=parsed["purpose"],
                fragment=parsed["fragment"],
                provider=parsed["provider"],
                revision=parsed["rev"],
                value=value,
                created_seq=self._seq + 1,
                created_step=STEP_VAR.get(),
                recovery_location=recovery_location,
            )
            self.entries[key] = entry
            self._record(
                "cache_write_create",
                key,
                entry_seq=entry.created_seq,
                recovery_location=recovery_location,
                value_preview=value,
            )
            return value

    def set(self, key: str, value: str, **kw: Any) -> None:
        with self._lock:
            parsed = parse_key(key)
            if parsed is None:
                self.entries[key] = CacheEntry(
                    key=key, purpose="-", fragment=key, provider="-",
                    revision="-", value=value, created_seq=self._seq + 1,
                    created_step=STEP_VAR.get(),
                    producer=kw.get("producer", "cache.set"),
                )
                self._record("cache_write_set", key, producer=kw.get("producer"))
                return
            self.entries[key] = CacheEntry(
                key=key,
                purpose=parsed["purpose"],
                fragment=parsed["fragment"],
                provider=parsed["provider"],
                revision=parsed["rev"],
                value=value,
                created_seq=self._seq + 1,
                created_step=STEP_VAR.get(),
                producer=kw.get("producer", "cache.set"),
            )
            self._record("cache_write_set", key, producer=kw.get("producer"))

    def get(self, key: str, **_kw: Any) -> str | None:
        with self._lock:
            entry = self.entries.get(key)
            if entry is None:
                self._record("cache_get_miss", key)
                return None
            entry.hits += 1
            entry.hit_steps.append(STEP_VAR.get())
            self._record("cache_hit", key, entry_created_seq=entry.created_seq)
            return entry.value

    def invalidate(self, key: str, **_kw: Any) -> None:
        """Exact-key invalidation matching the Mako ``CacheImpl`` API."""

        with self._lock:
            entry = self.entries.pop(key, None)
            self.retired_keys.add(key)
            record = self._record(
                "invalidation",
                key,
                scope="exact-key",
                removed=entry is not None,
                location=_kw.get("location"),
            )
            self.invalidations.append(record)

    # -- business-level selector invalidation with records -------------

    def invalidate_selector(
        self,
        purpose: str,
        fragment: str,
        provider: str,
        reason: str,
        location: str,
    ) -> dict[str, Any]:
        """Invalidate every revision of one ``(purpose, fragment, provider)``.

        Bumps the monotonic fence epoch for the selector and records where
        the invalidation was requested.  Entries for other purposes or for
        other providing templates are untouched (partial invalidation).
        """

        selector = (purpose, fragment, provider)
        with self._lock:
            epoch = self.fences.get(selector, 0) + 1
            self.fences[selector] = epoch
            removed_keys: list[str] = []
            for key in list(self.entries):
                parsed = parse_key(key)
                if parsed is None:
                    continue
                if (
                    parsed["purpose"],
                    parsed["fragment"],
                    parsed["provider"],
                ) == selector:
                    self.entries.pop(key)
                    self.retired_keys.add(key)
                    removed_keys.append(key)
            record = self._record(
                "invalidation",
                None,
                scope="selector",
                purpose=purpose,
                fragment=fragment,
                provider=provider,
                reason=reason,
                location=location,
                fence_epoch=epoch,
                removed_keys=removed_keys,
            )
            self.invalidations.append(record)
            return record

    # -- late producer write-back with fencing --------------------------

    def write_back(
        self,
        *,
        key: str,
        value: str,
        selector: tuple[str, str, str],
        fence_epoch: int,
        producer: str,
        location: str,
    ) -> dict[str, Any]:
        """Accept or fence a late write from an older producer generation.

        A producer captures the selector fence epoch when it starts.  When
        it writes back after a rule-update invalidation, the current epoch
        is newer (or the exact key was retired); the payload is quarantined
        and never installed as a live entry.  Versioned keys provide a second
        line of defence: the stale producer writes the old revision key,
        which current requests never read.
        """

        purpose, fragment, provider = selector
        with self._lock:
            current_epoch = self.fences.get(selector, 0)
            stale = fence_epoch < current_epoch or key in self.retired_keys
            if stale:
                quarantine_record = {
                    "key": key,
                    "value_preview": value,
                    "producer": producer,
                    "selector": list(selector),
                    "fence_epoch": fence_epoch,
                    "current_epoch": current_epoch,
                    "location": location,
                    "step": STEP_VAR.get(),
                    "quarantined_at": time.time(),
                }
                self.quarantine.append(quarantine_record)
                record = self._record(
                    "late_write_rejected_stale",
                    key,
                    purpose=purpose,
                    fragment=fragment,
                    provider=provider,
                    producer=producer,
                    fence_epoch=fence_epoch,
                    current_epoch=current_epoch,
                    location=location,
                    disposition="quarantined_not_installed",
                )
                return {
                    "accepted": False,
                    "disposition": "stale_fence_rejected",
                    "record": record,
                    "quarantine": quarantine_record,
                }

            entry = CacheEntry(
                key=key,
                purpose=purpose,
                fragment=fragment,
                provider=provider,
                revision=(parse_key(key) or {}).get("rev", "-"),
                value=value,
                created_seq=self._seq + 1,
                created_step=STEP_VAR.get(),
                producer=producer,
            )
            self.entries[key] = entry
            record = self._record(
                "late_write_accepted",
                key,
                purpose=purpose,
                fragment=fragment,
                provider=provider,
                producer=producer,
                fence_epoch=fence_epoch,
                location=location,
            )
            return {"accepted": True, "disposition": "installed", "record": record}

    # -- reporting -----------------------------------------------------

    def entry_rows(self) -> list[dict[str, Any]]:
        with self._lock:
            return [entry.to_dict() for entry in sorted(
                self.entries.values(), key=lambda e: e.created_seq
            )]

    def ledger(self) -> dict[str, Any]:
        with self._lock:
            return {
                "entries": [e.to_dict() for e in sorted(
                    self.entries.values(), key=lambda e: e.created_seq
                )],
                "events": list(self.events),
                "invalidations": list(self.invalidations),
                "quarantine": list(self.quarantine),
                "fences": {
                    f"{p}|{f}|{pr}": epoch
                    for (p, f, pr), epoch in sorted(self.fences.items())
                },
            }


class RecordingMemoryCacheImpl(CacheImpl):
    """Mako :class:`CacheImpl` adapter for :class:`RecordingMemoryStore`.

    The shared store is supplied via ``cache_args={"recording_store": ...}``
    on the owning :class:`mako.template.Template` /
    :class:`mako.lookup.TemplateLookup`.
    """

    pass_context = True

    def __init__(self, cache) -> None:
        super().__init__(cache)
        try:
            self.store: RecordingMemoryStore = cache.template.cache_args[
                "recording_store"
            ]
        except KeyError as exc:  # pragma: no cover - configuration guard
            raise RuntimeError(
                "RecordingMemoryCacheImpl requires cache_args['recording_store']"
            ) from exc
        if self.store.catalog is None:
            self.store.catalog = getattr(
                cache.template, "_email_fragment_catalog", None
            )

    def get_or_create(self, key, creation_function, **kw):
        kw.pop("context", None)
        return self.store.get_or_create(key, creation_function, **kw)

    def set(self, key, value, **kw):
        kw.pop("context", None)
        return self.store.set(key, value, **kw)

    def get(self, key, **kw):
        kw.pop("context", None)
        return self.store.get(key, **kw)

    def invalidate(self, key, **kw):
        kw.pop("context", None)
        return self.store.invalidate(key, **kw)
