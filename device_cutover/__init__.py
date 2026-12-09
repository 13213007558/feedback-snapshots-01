"""Per-field versioned cutover for the device-registration hash.

Two independent Redis deployments hold the same device registration hash.
Every hash field carries its own lifetime (native Redis 7.4 hash-field TTL
for short-lived registrations, no TTL for long-lived ones).  Migrating the
whole key with a snapshot is what resurrects expired fields and makes an
updated field inherit a stale deadline.  This package instead replicates
*per field*, orders every accepted change with a monotonic fencing version
assigned atomically by the authoritative side, keeps a version tombstone for
every deleted/expired field, and fences the outgoing authority during a
switch so a stale writer is redirected and retried exactly-once.

Public entry points:

* :class:`Endpoint` -- one Redis deployment plus the cutover key layout.
* :class:`CutoverManager` -- routed writes, dual-side fanout, cutover and
  rollback, and version-fenced reconciliation.
* :mod:`device_cutover.scenario` -- the three-peer acceptance drill.
"""

from .protocol import (
    ACTION_DELETE,
    ACTION_EXPIRE,
    ACTION_PERSIST,
    ACTION_SET,
    CHANGE_APPLIED,
    CHANGE_DUPLICATE,
    CHANGE_FENCED,
    CHANGE_STALE,
    Change,
    Receipt,
    now_ms,
)
from .store import CutoverError, CutoverManager, Endpoint, FencedError, ReconcileReport

__all__ = [
    "ACTION_DELETE",
    "ACTION_PERSIST",
    "ACTION_EXPIRE",
    "ACTION_SET",
    "CHANGE_APPLIED",
    "CHANGE_DUPLICATE",
    "CHANGE_FENCED",
    "CHANGE_STALE",
    "Change",
    "Receipt",
    "now_ms",
    "CutoverManager",
    "CutoverError",
    "Endpoint",
    "FencedError",
    "ReconcileReport",
]

__version__ = "1.0.0"
