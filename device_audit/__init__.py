"""Device-group temporary audit routing built on top of Loguru.

The package implements the incident described in FB-20261209-SS-R01:

* three destinations are kept alive in one service PID -- the public output
  (``public``), the permanent/standing audit (``standing``) and a scoped
  temporary audit (``temp``) that is added and removed at runtime;
* every request is routed from an immutable device-group rule snapshot taken
  at acceptance time, so a rule switch while queues are backlogged can never
  mix groups, drop sequence numbers or duplicate copies;
* per-destination Loguru handlers with ``enqueue=True`` isolate a slow output
  from the query path, and the in-memory ledger answers reconciliation queries
  without touching any sink.

Public entry point: :class:`DeviceAuditService`.
"""

from .ledger import (
    AcceptanceRecord,
    DeliveryEntry,
    ReconciliationReport,
    QueryResult,
)
from .rules import RuleSnapshot, RuleTable
from .service import (
    DEST_PUBLIC,
    DEST_STANDING,
    DEST_TEMP,
    DeviceAuditService,
    ServiceClosedError,
    create_service_logger,
)

__all__ = [
    "AcceptanceRecord",
    "DeliveryEntry",
    "ReconciliationReport",
    "QueryResult",
    "RuleSnapshot",
    "RuleTable",
    "DEST_PUBLIC",
    "DEST_STANDING",
    "DEST_TEMP",
    "DeviceAuditService",
    "ServiceClosedError",
    "create_service_logger",
]

__version__ = "1.0.0"
