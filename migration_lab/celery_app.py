"""Shared Celery application for producer and worker processes."""
from __future__ import annotations

from celery import Celery
from celery.app import backends as celery_backends

from migration_lab.endpoints import load_run_env

# Register the migration-aware backend scheme before any app resolves it.
celery_backends.BACKEND_ALIASES["migcross"] = (
    "migration_lab.backend:CrossGenerationBackend")

ENV = load_run_env()

app = Celery(
    "migration-lab",
    broker=ENV.broker.url,
    result_backend="migcross://migration",
)

app.conf.update(
    task_serializer="json",
    result_serializer="json",
    result_accept_content=["json"],
    accept_content=["json"],
    result_expires=7200,
    timezone="UTC",
    enable_utc=True,
    broker_connection_retry_on_startup=True,
    worker_prefetch_multiplier=1,
    task_acks_late=False,
    task_reject_on_worker_lost=True,
    worker_concurrency=6,
)

# Import tasks so they are registered on this app in every process.
from migration_lab import tasks  # noqa: E402,F401
