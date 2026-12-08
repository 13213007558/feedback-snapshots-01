"""Pluggable KV backends.

A backend is the narrow transport surface the migration logic depends on. The
in-memory backend is fully deterministic and runs without sockets, which makes
the whole acceptance scenario executable inside a sandbox that forbids local
port binding. The NATS backend adapts the same interface to two real brokers.
"""

from kv_migration.backends.base import (
    Backend,
    BackendUnavailable,
    RawEntry,
    RevisionConflict,
)
from kv_migration.backends.memory import InMemoryBackend, InMemoryDomain

__all__ = [
    "Backend",
    "RawEntry",
    "RevisionConflict",
    "BackendUnavailable",
    "InMemoryBackend",
    "InMemoryDomain",
]
