"""Dual-Redis migration coordination for RQ scheduled jobs.

The package only relies on generic Redis data structures (hashes, sorted sets,
lists and a SET-NX fence), so the same coordination code runs against two real
Redis servers in production and against the in-memory double in
:mod:`rq_migration.memredis` for tests and local demos.
"""

from .coordinator import (
    CancelOutcome,
    MigrationCoordinator,
    MigrationPhase,
    Reservation,
)
from .factory import build_coordinator

__all__ = [
    'CancelOutcome',
    'MigrationCoordinator',
    'MigrationPhase',
    'Reservation',
    'build_coordinator',
]
