"""Reliable dual-write inventory service across two PostgreSQL authorities.

The package implements the cutover protocol described in docs/design.rst:
deferred-referential-integrity batches, idempotent dual write, reconciliation
of incomplete batches, and pool failover that never treats a target-side
validation as a business-level commit.
"""

from .schema import SCHEMA_SQL, DSN_FROM_ENV, dsn_for
from .batch import Batch, BatchRejected, BatchOutcome
from .store import InventoryStore
from .dualwrite import DualWriter, WriterUnavailable, CutoverState
from .reconcile import reconcile_authority, find_orphans, sweep

__all__ = (
    "SCHEMA_SQL",
    "DSN_FROM_ENV",
    "dsn_for",
    "Batch",
    "BatchRejected",
    "BatchOutcome",
    "InventoryStore",
    "DualWriter",
    "WriterUnavailable",
    "CutoverState",
    "reconcile_authority",
    "find_orphans",
    "sweep",
)
