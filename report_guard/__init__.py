"""Field-level authorization for deferred Tortoise QuerySet report jobs.

See ``report_guard/scenario.py`` for the end-to-end acceptance scenario and
``report_guard/README.md`` for the walkthrough.
"""

from .guard import (
    ColumnRef,
    FieldAccessDenied,
    FieldGuard,
    FieldPolicy,
    Permit,
    PreviewSnapshot,
    QueryUsage,
    active_label,
    active_permit,
    collect_query_columns,
)
from .recorder import Barrier, StatementRecord, StatementRecorder, TimelineMarker
from .worker import JobOutcome, ReportWorker

__all__ = [
    "Barrier",
    "ColumnRef",
    "FieldAccessDenied",
    "FieldGuard",
    "FieldPolicy",
    "JobOutcome",
    "Permit",
    "PreviewSnapshot",
    "QueryUsage",
    "ReportWorker",
    "StatementRecord",
    "StatementRecorder",
    "TimelineMarker",
    "active_label",
    "active_permit",
    "collect_query_columns",
]
