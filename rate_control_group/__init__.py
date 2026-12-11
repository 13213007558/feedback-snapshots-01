"""Rate-controlled Dramatiq execution group: reference hotfix artifact.

This package reproduces the incident described in the feedback record
(UID 77800, R063) and provides the corrected online rate-control topology:

* :class:`~rate_control_group.service.RateControlService` runs one
  rate-limited Dramatiq Worker group for the controlled queue and an
  independent healthy Worker for the neighbor queue, in a single process.
* Starts are paced by a single shared
  :class:`dramatiq.rate_limits.PacedRateLimiter` and enforced through
  :class:`dramatiq.middleware.RateLimitMiddleware`.
* Pause/resume only gates new starts; jobs holding permits from before a
  throttle keep running their I/O to completion.
* Every business item (slow, cancelled or completed) is recorded in a
  :class:`~rate_control_group.ledger.BusinessLedger` keyed by its business
  id and remains queryable after the run.

The package has no third-party dependencies beyond Dramatiq itself.
"""

from __future__ import annotations

from .ledger import BusinessLedger, BusinessRecord, CancellationRegistry, InflightRegistry, LedgerEvent
from .service import RateControlService, ScenarioReport, StartEvent

__all__ = [
    "RateControlService",
    "ScenarioReport",
    "StartEvent",
    "BusinessLedger",
    "BusinessRecord",
    "LedgerEvent",
    "CancellationRegistry",
    "InflightRegistry",
]

__version__ = "1.0.0"
