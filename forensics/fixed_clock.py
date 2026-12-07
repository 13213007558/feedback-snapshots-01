"""Fixed-clock fixture for the FB-20261208-WORK-57437 recovery audit.

APScheduler 4 reads the wall clock through module-level ``datetime`` names in
the decision modules (``_schedulers.async_``, ``datastores.memory`` and
``_structures``).  To replay the recovery at one deterministic instant we
swap those names for a ``datetime`` subclass whose :meth:`now` returns the
controller's frozen value.

Only the scheduler's decision clock is frozen.  AnyIO/asyncio still use the
real monotonic clock for the harness's own timeouts and event delivery, so the
experiment stays responsive and deadlock-free.
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import ModuleType
from typing import Any

from datetime import UTC

RECOVERY_CLOCK = datetime(2026, 12, 8, 0, 0, 0, tzinfo=UTC)


class FixedClock:
    """Mutable holder for the single frozen instant used by a run."""

    def __init__(self, now: datetime = RECOVERY_CLOCK) -> None:
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        self.now = now

    def set(self, now: datetime) -> None:
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        self.now = now


class FixedDateTime(datetime):
    """``datetime`` replacement that reports the clock holder's instant."""

    clock: FixedClock | None = None

    @classmethod
    def now(cls, tz: Any = None) -> "FixedDateTime":  # type: ignore[override]
        value = cls.clock.now if cls.clock is not None else RECOVERY_CLOCK
        if tz is not None:
            if value.tzinfo is None:
                value = value.replace(tzinfo=tz)
            else:
                value = value.astimezone(tz)
        return value


_PATCHED_MODULES: tuple[str, ...] = (
    "apscheduler._schedulers.async_",
    "apscheduler.datastores.memory",
    "apscheduler._structures",
)

_original_datetime: dict[ModuleType, type[datetime]] = {}


def install(clock: FixedClock) -> None:
    """Replace the decision modules' ``datetime`` with the fixed clock."""
    FixedDateTime.clock = clock
    for module_name in _PATCHED_MODULES:
        module = __import__(module_name, fromlist=["datetime"])
        if module not in _original_datetime:
            _original_datetime[module] = module.datetime
        module.datetime = FixedDateTime


def restore() -> None:
    """Restore the real ``datetime`` classes in the patched modules."""
    for module, original in _original_datetime.items():
        module.datetime = original
    _original_datetime.clear()
    FixedDateTime.clock = None
