"""Cross-domain JetStream KV migration client.

Two independent JetStream KV domains each assign their own per-key stream
sequence (the NATS *revision*). When both domains run independently the same
revision number can refer to different values, so a bare revision cannot be used
as an optimistic-concurrency token across a cut-over.

This package solves that by wrapping every stored value in an :class:`Envelope`
that carries a globally monotonic per-key *logical version* and an *epoch*
identifying the domain that wrote it. All compare-and-swap behaviour, watcher
deduplication and ordering are expressed in terms of that logical version,
which makes migration between two equally-numbered-but-independent domains
safe.
"""

from kv_migration.client import MigrationKV, ObservedState, WriteResult
from kv_migration.coordinator import CutoverCoordinator, CutoverPhase
from kv_migration.envelope import Envelope, decode_envelope, encode_envelope
from kv_migration.errors import (
    CutoverError,
    EnvelopeDecodeError,
    LogicalConflictError,
    MigrationError,
    WatcherClosedError,
)
from kv_migration.watcher import MirrorWatcher, WatchEvent

__all__ = [
    "Envelope",
    "encode_envelope",
    "decode_envelope",
    "MigrationError",
    "EnvelopeDecodeError",
    "LogicalConflictError",
    "CutoverError",
    "WatcherClosedError",
    "MigrationKV",
    "ObservedState",
    "WriteResult",
    "CutoverCoordinator",
    "CutoverPhase",
    "MirrorWatcher",
    "WatchEvent",
]
