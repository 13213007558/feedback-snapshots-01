"""The archived hourly job audited in case FB-20261208-WORK-57437.

This is the real callable registered as the APScheduler task
``archive_job:archive_hourly_archive``.  APScheduler sets the
:data:`apscheduler.current_job` context variable while executing a job, so the
callable records which trigger fire time (original vs jitter-adjusted) it was
actually invoked for.  The in-process ``EXECUTIONS`` log is consumed by
``reproduce.py`` as the execution-side reconciliation evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from apscheduler import current_job

EXECUTIONS: list[dict[str, Any]] = []


def archive_hourly_archive() -> dict[str, Any]:
    """Perform the (simulated) hourly archive and leave a forensic marker."""
    job = current_job.get(None)
    record: dict[str, Any] = {
        "function": "archive_job:archive_hourly_archive",
        "recorded_real_utc": datetime.now(timezone.utc).isoformat(),
        "job_id": str(job.id) if job is not None else None,
        "schedule_id": job.schedule_id if job is not None else None,
        "original_scheduled_time": (
            job.original_scheduled_time.isoformat()
            if job is not None and job.original_scheduled_time is not None
            else None
        ),
        "scheduled_fire_time": (
            job.scheduled_fire_time.isoformat()
            if job is not None and job.scheduled_fire_time is not None
            else None
        ),
        "jitter_seconds": job.jitter.total_seconds() if job is not None else None,
        "start_deadline": (
            job.start_deadline.isoformat()
            if job is not None and job.start_deadline is not None
            else None
        ),
    }
    EXECUTIONS.append(record)
    return {"archived_original_fire_time": record["original_scheduled_time"]}
