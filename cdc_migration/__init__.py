"""Exactly-once logical-replication CDC across an old/new PostgreSQL cutover.

The package implements a crash-safe receiver built on psycopg2's logical
replication protocol.  The central invariant is that a replication slot is
*only* advanced to an LSN whose transaction has already been durably recorded
in the local journal, so a disconnect can never make committed changes
unreachable.  Re-delivered changes are de-duplicated by a stable per-tuple key,
which makes retries traceable and idempotent.
"""

from .journal import ReceiverJournal, AppliedRecord
from .lsn import LSN, lsn_int, lsn_str
from .receiver import LogicalReceiver, ReceiverConfig, DeliveredTransaction
from .topology import Server, Topology, CutoverPlan

__all__ = [
    "LSN",
    "lsn_int",
    "lsn_str",
    "ReceiverJournal",
    "AppliedRecord",
    "LogicalReceiver",
    "ReceiverConfig",
    "DeliveredTransaction",
    "Server",
    "Topology",
    "CutoverPlan",
]
