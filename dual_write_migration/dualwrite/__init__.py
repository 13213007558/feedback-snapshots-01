"""Dual-target Psycopg COPY writer for a two-database migration.

Two PostgreSQL clusters receive the same stream of segmented acquisition
records during a migration window:

* the *legacy* target keeps the original column types and a loose text COPY;
* the *staging* target uses finer timestamp precision and a strict binary COPY.

The package is deliberately built only on :mod:`psycopg` and the standard
library so that the same code runs inside several independent writer
containers sharing nothing but the two databases.
"""

from .model import Segment, SegmentRecord, Target, WriteOutcome, Ack
from .ledger import SegmentLedger, LedgerClosed
from .endpoints import EndpointConfig, LegacyEndpoint, StagingEndpoint
from .router import DualWriteRouter, RouterConfig, RouteResult

__all__ = [
    "Segment",
    "SegmentRecord",
    "Target",
    "WriteOutcome",
    "Ack",
    "SegmentLedger",
    "LedgerClosed",
    "EndpointConfig",
    "LegacyEndpoint",
    "StagingEndpoint",
    "DualWriteRouter",
    "RouterConfig",
    "RouteResult",
]
