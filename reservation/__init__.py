"""Idempotent, concurrency-safe reservation service built on asyncpg.

The service lets several writers reserve a shared set of resource time slots
while guaranteeing that:

* a confirmed reservation occupies a slot exactly once, even under retries;
* genuine conflicts, retriable failures and in-doubt submissions surface as
  distinct, queryable states;
* every reservation number reaches a single terminal state, including after a
  database cutover, a crash mid-commit or a client retry;
* independent (non-conflicting) writes never block or fail each other.

The public surface is intentionally small and framework agnostic.
"""

from .enums import ReservationState, ReservationOutcome
from .errors import (
    ReservationError,
    ConflictError,
    AlreadyOccupiedError,
    DuplicateReservationError,
    RetryableReservationError,
    InDoubtError,
    UnknownReservationError,
)
from .schema import SCHEMA_SQL
from .service import ReservationService, ReservationRequest
from .receipt import Receipt, ReceiptStore
from .database import Database, ReservationDB, InMemoryReservationDB, ReservationRow
from .recovery import RecoveryCoordinator, InMemoryReceiptStore, RecoveryResult
from .faults import FaultInjectingGateway, TransientConnectionError, CommitInDoubtError
from .cutover import CutoverRouter, CutoverTopology

__all__ = [
    "ReservationState",
    "ReservationOutcome",
    "ReservationError",
    "ConflictError",
    "AlreadyOccupiedError",
    "DuplicateReservationError",
    "RetryableReservationError",
    "InDoubtError",
    "UnknownReservationError",
    "SCHEMA_SQL",
    "ReservationService",
    "ReservationRequest",
    "Receipt",
    "ReceiptStore",
    "Database",
    "ReservationDB",
    "InMemoryReservationDB",
    "ReservationRow",
    "RecoveryCoordinator",
    "InMemoryReceiptStore",
    "RecoveryResult",
    "FaultInjectingGateway",
    "TransientConnectionError",
    "CommitInDoubtError",
    "CutoverRouter",
    "CutoverTopology",
]
