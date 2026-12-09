"""Immutable device-group routing rules.

A :class:`RuleSnapshot` is the complete routing decision set for one rule
version.  Requests capture the snapshot that is current at acceptance time and
keep using its plan even if an operator switches the temporary audit scope
while the per-sink queues are still draining.  Snapshots are frozen and shared
immutably; the :class:`RuleTable` only publishes new references atomically.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, replace
from typing import FrozenSet, Optional, Tuple

DEST_PUBLIC = "public"
DEST_STANDING = "standing"
DEST_TEMP = "temp"

# Canonical fan-out order.  The order is irrelevant to delivery semantics but
# makes expected-copy lists deterministic in reports and tests.
DESTINATION_ORDER: Tuple[str, ...] = (DEST_PUBLIC, DEST_STANDING, DEST_TEMP)


@dataclass(frozen=True)
class RuleSnapshot:
    """Routing rules in force for a single rule version."""

    version: int
    temp_group: Optional[str]
    standing_groups: FrozenSet[str]
    public_all_groups: bool = True
    public_groups: FrozenSet[str] = frozenset()
    updated_mono: float = 0.0

    def covers_public(self, group: str) -> bool:
        return self.public_all_groups or group in self.public_groups

    def plan_for(self, group: str) -> Tuple[str, ...]:
        """Return the destinations that must receive an accepted request.

        The decision is pure data derived from this frozen snapshot, so it is
        safe to attach to a Loguru record and evaluated by per-sink filters
        after the rule table has moved on.
        """
        plan = []
        if self.covers_public(group):
            plan.append(DEST_PUBLIC)
        if group in self.standing_groups:
            plan.append(DEST_STANDING)
        if self.temp_group is not None and group == self.temp_group:
            plan.append(DEST_TEMP)
        return tuple(destination for destination in DESTINATION_ORDER if destination in plan)


class RuleTable:
    """Atomic publisher of :class:`RuleSnapshot` versions."""

    def __init__(self, standing_groups=(), *, public_all_groups: bool = True,
                 public_groups=()):
        self._standing_groups = frozenset(standing_groups)
        self._public_all_groups = bool(public_all_groups)
        self._public_groups = frozenset(public_groups)
        self._lock = threading.RLock()
        self._current = self._make_snapshot(version=0, temp_group=None)

    def _make_snapshot(self, *, version: int, temp_group: Optional[str]) -> RuleSnapshot:
        return RuleSnapshot(
            version=version,
            temp_group=temp_group,
            standing_groups=self._standing_groups,
            public_all_groups=self._public_all_groups,
            public_groups=self._public_groups,
            updated_mono=time.monotonic(),
        )

    def snapshot(self) -> RuleSnapshot:
        """Return the current immutable snapshot (safe to retain)."""
        return self._current

    def enable_temp(self, group: str) -> RuleSnapshot:
        """Publish a new version that scopes the temporary audit to ``group``."""
        if not isinstance(group, str) or not group:
            raise ValueError("temporary audit group must be a non-empty string")
        with self._lock:
            if self._current.temp_group == group:
                return self._current
            self._current = self._make_snapshot(
                version=self._current.version + 1, temp_group=group
            )
            return self._current

    def revoke_temp(self) -> RuleSnapshot:
        """Publish a new version with no temporary audit scope."""
        with self._lock:
            if self._current.temp_group is None:
                return self._current
            self._current = self._make_snapshot(
                version=self._current.version + 1, temp_group=None
            )
            return self._current

    def replace_current(self, snapshot: RuleSnapshot) -> None:
        """Testing hook: publish an arbitrary snapshot version."""
        with self._lock:
            self._current = snapshot
