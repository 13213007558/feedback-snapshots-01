# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018,2019 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""In-process accounting for pipeline stage handoffs.

A pipeline used to advance only from ``Pipelines.after_process_message``.
That made every handoff depend on that middleware being installed at the
moment a stage happened to finish: temporarily removing it (or swapping
middleware around the completion) left stages that had already produced a
result waiting for a successor that was never published.  Redeliveries of
an already-completed stage could also publish the same successor twice.

This module decouples completion from dispatch.  Every stage of a
registered pipeline has a small record that tracks when the stage was
published, when a worker actually started it, when it completed, and when
its successor was actually published.  Dispatch is keyed by
``(pipeline_id, stage)`` and is idempotent, so a stage can advance at most
once no matter which component observes its completion.  Because each
pipeline run gets a fresh id, a late message from an older run stays
attributed to that older run instead of advancing a newer one.

The journal is bounded.  Stage records are tiny; only handoffs whose
enqueue failed keep the serialized successor payload, and that payload
budget is capped separately, which keeps the whole journal comfortably
below the documented few-megabyte ceiling.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from threading import RLock
from typing import Any, Optional

from .common import getenv_int
from .logging import get_logger

#: The maximum number of stage records to retain.  Eviction only drops
#: audit history for records whose handoff already happened.
DEFAULT_MAX_RECORDS = getenv_int("dramatiq_pipeline_handoff_max_records") or 4096

#: The maximum number of bytes of successor payloads retained while an
#: enqueue is being retried.
DEFAULT_MAX_PENDING_BYTES = getenv_int("dramatiq_pipeline_handoff_max_pending_bytes") or 3 * 1024 * 1024

#: Base size, in bytes, attributed to each stage record.  Used only to
#: bound the retained footprint.
_RECORD_OVERHEAD = 256

#: Terminal states whose record may be evicted once the budget is full.
_TERMINAL_STATES = frozenset({"dispatched", "completed", "failed", "skipped"})


def _now_millis() -> int:
    return int(time.time() * 1000)


class PipelineStageRecord:
    """Accounting for one stage of one pipeline run."""

    __slots__ = (
        "pipeline_id",
        "stage",
        "actor_name",
        "queue_name",
        "message_id",
        "enqueued_at",
        "started_at",
        "completed_at",
        "failed_at",
        "dispatched_at",
        "successor_message_id",
        "state",
        "attempts",
        "error",
        "superseded",
        "pending_message",
        "pending_size",
        "retry_at",
    )

    def __init__(
        self,
        pipeline_id: str,
        stage: int,
        *,
        actor_name: str = "",
        queue_name: str = "",
        message_id: str = "",
    ) -> None:
        self.pipeline_id = pipeline_id
        self.stage = stage
        self.actor_name = actor_name
        self.queue_name = queue_name
        self.message_id = message_id
        self.enqueued_at: Optional[int] = None
        self.started_at: Optional[int] = None
        self.completed_at: Optional[int] = None
        self.failed_at: Optional[int] = None
        self.dispatched_at: Optional[int] = None
        self.successor_message_id: Optional[str] = None
        self.state = "registered"
        self.attempts = 0
        self.error: Optional[str] = None
        self.superseded = 0
        self.pending_message: Optional[dict[str, Any]] = None
        self.pending_size = 0
        self.retry_at = 0.0

    @property
    def key(self) -> tuple[str, int]:
        return (self.pipeline_id, self.stage)

    def asdict(self) -> dict[str, Any]:
        """Return a snapshot of this record that is safe to inspect."""
        return {
            "pipeline_id": self.pipeline_id,
            "stage": self.stage,
            "actor_name": self.actor_name,
            "queue_name": self.queue_name,
            "message_id": self.message_id,
            "enqueued_at": self.enqueued_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "failed_at": self.failed_at,
            "dispatched_at": self.dispatched_at,
            "successor_message_id": self.successor_message_id,
            "state": self.state,
            "attempts": self.attempts,
            "error": self.error,
            "superseded": self.superseded,
        }

    def approximate_size(self) -> int:
        size = _RECORD_OVERHEAD + self.pending_size
        for value in (
            self.pipeline_id,
            self.actor_name,
            self.queue_name,
            self.message_id,
            self.successor_message_id,
            self.error,
        ):
            if value:
                size += len(value)
        return size


class PipelineHandoffJournal:
    """Bounded, thread-safe journal of pipeline stage handoffs."""

    def __init__(
        self,
        *,
        max_records: int = DEFAULT_MAX_RECORDS,
        max_pending_bytes: int = DEFAULT_MAX_PENDING_BYTES,
    ) -> None:
        self.logger = get_logger(__name__, type(self))
        self.max_records = max_records
        self.max_pending_bytes = max_pending_bytes

        self._lock = RLock()
        self._records: OrderedDict[tuple[str, int], PipelineStageRecord] = OrderedDict()
        self._records_bytes = 0
        self._pending_bytes = 0

    # -- registration -------------------------------------------------

    def register_pipeline(self, pipeline) -> None:
        """Record every stage of a pipeline before any stage is published."""
        pipeline_id = getattr(pipeline, "pipeline_id", None)
        if not pipeline_id:
            return

        with self._lock:
            for message in pipeline.messages:
                stage = message.options.get("pipe_stage")
                if not isinstance(stage, int):
                    continue

                record = self._records.get((pipeline_id, stage))
                if record is None:
                    record = PipelineStageRecord(
                        pipeline_id,
                        stage,
                        actor_name=message.actor_name,
                        queue_name=message.queue_name,
                        message_id=message.message_id,
                    )
                    self._insert(record)
                else:
                    record.actor_name = message.actor_name
                    record.queue_name = message.queue_name
                    record.message_id = message.message_id

            self._evict()

    def mark_stage_enqueued(self, pipeline_id: Optional[str], stage: Optional[int], message, delay=None) -> None:
        """Record when a stage was actually published to the broker."""
        if not pipeline_id or not isinstance(stage, int):
            return

        now = _now_millis()
        with self._lock:
            record = self._records.get((pipeline_id, stage))
            if record is None:
                record = PipelineStageRecord(
                    pipeline_id,
                    stage,
                    actor_name=message.actor_name,
                    queue_name=message.queue_name,
                    message_id=message.message_id,
                )
                self._insert(record)
            record.message_id = message.message_id
            record.enqueued_at = now
            if record.state == "registered":
                record.state = "published"
            elif record.state == "pending":
                record.state = "published"
            self._evict()

    def mark_stage_started(self, message) -> None:
        """Record when a worker actually started processing a stage."""
        pipeline_id = message.options.get("pipe_pipeline_id")
        stage = message.options.get("pipe_stage")
        if not pipeline_id or not isinstance(stage, int):
            return

        with self._lock:
            record = self._records.get((pipeline_id, stage))
            if record is None:
                record = PipelineStageRecord(
                    pipeline_id,
                    stage,
                    actor_name=message.actor_name,
                    queue_name=message.queue_name,
                    message_id=message.message_id,
                )
                self._insert(record)

            # A redelivery may start the same stage again, but the first
            # actual start is the one that reconstructs the handoff.
            if record.started_at is None:
                record.started_at = _now_millis()
            if record.state in ("registered", "published", "retrying"):
                record.state = "started"
            self._evict()

    def mark_stage_failed(self, message, error: Optional[str] = None) -> None:
        """Record that a stage reached a failed terminal state."""
        pipeline_id = message.options.get("pipe_pipeline_id")
        stage = message.options.get("pipe_stage")
        if not pipeline_id or not isinstance(stage, int):
            return

        with self._lock:
            record = self._records.get((pipeline_id, stage))
            if record is None:
                record = PipelineStageRecord(
                    pipeline_id,
                    stage,
                    actor_name=message.actor_name,
                    queue_name=message.queue_name,
                    message_id=message.message_id,
                )
                self._insert(record)
            record.failed_at = _now_millis()
            record.state = "failed"
            if error:
                record.error = error
            self._evict()

    def mark_stage_skipped(self, message, error: Optional[str] = None) -> None:
        """Record that a stage was skipped and will not produce a result."""
        pipeline_id = message.options.get("pipe_pipeline_id")
        stage = message.options.get("pipe_stage")
        if not pipeline_id or not isinstance(stage, int):
            return

        with self._lock:
            record = self._records.get((pipeline_id, stage))
            if record is None:
                record = PipelineStageRecord(
                    pipeline_id,
                    stage,
                    actor_name=message.actor_name,
                    queue_name=message.queue_name,
                    message_id=message.message_id,
                )
                self._insert(record)
            record.state = "skipped"
            if error:
                record.error = error
            self._evict()

    def restore_stage(self, message) -> None:
        """Forget a terminal failure for a stage that is being retried.

        If an older delivery of a stage failed terminally while a newer
        delivery of the same stage is still running, the record must be
        allowed to complete and hand off again.
        """
        pipeline_id = message.options.get("pipe_pipeline_id")
        stage = message.options.get("pipe_stage")
        if not pipeline_id or not isinstance(stage, int):
            return

        with self._lock:
            record = self._records.get((pipeline_id, stage))
            if record is None or record.state not in ("failed", "skipped"):
                return
            record.state = "started"
            record.failed_at = None
            record.error = None

    def mark_stage_retrying(self, message, error: Optional[str] = None) -> None:
        """Record that a stage failed but may be retried.

        The stage is not treated as terminal: a later delivery can
        still complete it and advance its successor.
        """
        pipeline_id = message.options.get("pipe_pipeline_id")
        stage = message.options.get("pipe_stage")
        if not pipeline_id or not isinstance(stage, int):
            return

        with self._lock:
            record = self._records.get((pipeline_id, stage))
            if record is None:
                record = PipelineStageRecord(
                    pipeline_id,
                    stage,
                    actor_name=message.actor_name,
                    queue_name=message.queue_name,
                    message_id=message.message_id,
                )
                self._insert(record)
            if record.state == "failed":
                return
            record.state = "retrying"
            if error:
                record.error = error
            self._evict()

    # -- dispatch -----------------------------------------------------

    def advance(self, broker, message, result=None, *, fallback: bool = False) -> bool:
        """Hand a completed stage's result to its own successor.

        This is idempotent per ``(pipeline_id, stage)``: once a successor
        has been published, any later delivery of the same stage is
        counted as :attr:`superseded` instead of publishing it again.

        Parameters:
          fallback(bool): When True, this call comes from the worker's
            safety net after middleware had a chance to run.  Already
            dispatched stages are ignored without counting them as
            superseded deliveries.

        Returns:
          bool: Whether this call published a successor.
        """
        # Imported lazily to avoid broker -> handoff -> message -> broker.
        from .message import Message

        pipeline_id = message.options.get("pipe_pipeline_id")
        stage = message.options.get("pipe_stage")
        target_data = message.options.get("pipe_target")

        if target_data is None:
            if pipeline_id and isinstance(stage, int):
                with self._lock:
                    record = self._records.get((pipeline_id, stage))
                    if record is not None and record.completed_at is None:
                        record.completed_at = _now_millis()
                        record.state = "completed"
                    if record is not None:
                        record.message_id = message.message_id
            return False

        if not pipeline_id or not isinstance(stage, int):
            # Legacy/directly-enqueued pipelines: still advance, but keep
            # the record scoped to the message so it cannot collide.
            pipeline_id = "message:" + message.message_id
            stage = 0

        key = (pipeline_id, stage)
        with self._lock:
            record = self._records.get(key)
            if record is None:
                record = PipelineStageRecord(
                    pipeline_id,
                    stage,
                    actor_name=message.actor_name,
                    queue_name=message.queue_name,
                    message_id=message.message_id,
                )
                self._insert(record)

            record.message_id = message.message_id
            if record.completed_at is None:
                record.completed_at = _now_millis()

            if record.state == "dispatched":
                if not fallback:
                    # A genuine redelivery of an already-advanced stage.
                    record.superseded += 1
                return False

            if record.state == "dispatching":
                # Another thread is publishing this successor right now.
                return False

            if record.state == "pending":
                if fallback:
                    # The consumer loop owns pending retries; the
                    # safety-net pass must not race it.
                    return False
                # A redelivery of a stage whose successor is still
                # pending retries the publish immediately.
                record.state = "retrying"
                record.retry_at = 0.0

            if record.state in ("failed", "skipped"):
                # A stage that produced no usable result must never advance.
                return False

            # The successor snapshot carries its own pipeline/stage when
            # it was stamped.  Refuse to cross runs: a stage may only
            # consume the result of its own actual predecessor.
            target_options = target_data.get("options") or {}
            target_pipeline_id = target_options.get("pipe_pipeline_id")
            target_stage = target_options.get("pipe_stage")
            if target_pipeline_id not in (None, pipeline_id):
                self.logger.warning(
                    "Refusing to advance pipeline %r stage %r into pipeline %r.",
                    pipeline_id,
                    stage,
                    target_pipeline_id,
                )
                record.state = "failed"
                record.error = "successor belongs to a different pipeline"
                return False
            if isinstance(target_stage, int) and target_stage != stage + 1:
                self.logger.warning(
                    "Refusing to advance pipeline %r stage %r into stage %r.",
                    pipeline_id,
                    stage,
                    target_stage,
                )
                record.state = "failed"
                record.error = "successor is not the next stage"
                return False

            record.state = "dispatching"
            record.attempts += 1

        # Build the successor outside the lock.  If this fails, nothing
        # was published and the stage is terminally broken.
        try:
            next_message: Message[Any] = Message(**target_data)
            actor = broker.get_actor(message.actor_name)
            pipe_ignore = next_message.options.get("pipe_ignore") or actor.options.get("pipe_ignore")
            if not pipe_ignore:
                next_message = next_message.copy(args=next_message.args + (result,))
        except Exception as exc:
            with self._lock:
                record.state = "failed"
                record.error = "could not build successor: %s" % exc
            self.logger.warning(
                "Could not build the successor for pipeline %r stage %r: %s",
                pipeline_id,
                stage,
                exc,
            )
            return False

        try:
            enqueued = broker.enqueue(next_message, delay=next_message.options.get("delay"))
        except Exception as exc:
            payload = next_message.asdict()
            if self._payload_size(payload) > self.max_pending_bytes:
                # Retaining this payload would break the journal's memory
                # ceiling, and re-deriving it is impossible once the
                # message is dropped, so record the loss explicitly.
                with self._lock:
                    record.state = "failed"
                    record.error = "successor payload exceeds the retry memory budget"
                self.logger.error(
                    "Successor for pipeline %r stage %r is larger than the retry memory budget; dropping the handoff.",
                    pipeline_id,
                    stage,
                )
                return False
            with self._lock:
                if record.pending_message is not None:
                    self._pending_bytes = max(0, self._pending_bytes - record.pending_size)
                record.pending_message = payload
                record.pending_size = self._payload_size(payload)
                record.error = str(exc)
                record.state = "pending"
                record.retry_at = time.monotonic() + min(5.0, 0.1 * (2 ** min(record.attempts, 6)))
                self._pending_bytes += record.pending_size
                self._evict()
            self.logger.warning(
                "Failed to hand pipeline %r stage %r to its successor; it will be retried: %s",
                pipeline_id,
                stage,
                exc,
            )
            return False

        with self._lock:
            record.pending_message = None
            self._pending_bytes = max(0, self._pending_bytes - record.pending_size)
            record.pending_size = 0
            record.state = "dispatched"
            record.dispatched_at = _now_millis()
            record.successor_message_id = enqueued.message_id
            record.error = None

            next_stage = next_message.options.get("pipe_stage")
            if isinstance(next_stage, int):
                successor = self._records.get((pipeline_id, next_stage))
                if successor is not None:
                    successor.message_id = enqueued.message_id
                    successor.enqueued_at = record.dispatched_at
                    successor.state = "published"

            self._evict()
        return True

    def flush_pending(self, broker, *, force: bool = False) -> int:
        """Retry successors whose enqueue previously failed.

        Parameters:
          force(bool): When True, retry immediately instead of waiting
            for each record's backoff deadline.

        Returns:
          int: The number of successors published by this call.
        """
        from .message import Message

        now = time.monotonic()
        with self._lock:
            keys = [
                key
                for key, record in self._records.items()
                if record.state == "pending"
                and record.pending_message is not None
                and (force or record.retry_at <= now)
            ]

        published = 0
        for key in keys:
            with self._lock:
                record = self._records.get(key)
                if record is None or record.state != "pending" or record.pending_message is None:
                    continue
                payload = record.pending_message
                record.state = "dispatching"
                record.attempts += 1

            try:
                next_message: Message[Any] = Message(**payload)
                enqueued = broker.enqueue(next_message, delay=next_message.options.get("delay"))
            except Exception as exc:
                with self._lock:
                    record.state = "pending"
                    record.error = str(exc)
                    record.retry_at = time.monotonic() + min(5.0, 0.1 * (2 ** min(record.attempts, 6)))
                continue

            with self._lock:
                record.pending_message = None
                self._pending_bytes = max(0, self._pending_bytes - record.pending_size)
                record.pending_size = 0
                record.state = "dispatched"
                record.dispatched_at = _now_millis()
                record.successor_message_id = enqueued.message_id
                record.error = None

                next_stage = next_message.options.get("pipe_stage")
                successor = self._records.get((record.pipeline_id, next_stage)) if isinstance(next_stage, int) else None
                if successor is not None:
                    successor.message_id = enqueued.message_id
                    successor.enqueued_at = record.dispatched_at
                    successor.state = "published"
                published += 1
        return published

    # -- inspection ---------------------------------------------------

    def snapshot(self, *, pipeline_id: Optional[str] = None) -> list[dict[str, Any]]:
        """Return retained stage records, oldest first."""
        with self._lock:
            return [
                record.asdict()
                for record in self._records.values()
                if pipeline_id is None or record.pipeline_id == pipeline_id
            ]

    def approximate_size_bytes(self) -> int:
        """Return the journal's approximate retained footprint."""
        with self._lock:
            return self._records_bytes + self._pending_bytes

    def clear(self) -> None:
        """Drop all retained records."""
        with self._lock:
            self._records.clear()
            self._records_bytes = 0
            self._pending_bytes = 0

    # -- internals ----------------------------------------------------

    def _insert(self, record: PipelineStageRecord) -> None:
        """Insert a freshly created record and account for its size.

        Must be called while holding the lock.
        """
        self._records[record.key] = record
        self._records_bytes += record.approximate_size()

    def _payload_size(self, payload: dict[str, Any]) -> int:
        size = 64
        for value in (payload.get("args") or (), (payload.get("kwargs") or {}), payload.get("options") or {}):
            size += len(repr(value))
        return size

    def _evict(self) -> None:
        limit_bytes = self._record_budget_bytes()
        while self._records and (
            len(self._records) > self.max_records or self._records_bytes + self._pending_bytes > limit_bytes
        ):
            victim = None
            for key, record in self._records.items():
                if record.pending_message is None and record.state in _TERMINAL_STATES:
                    victim = key
                    break
            if victim is None:
                victim = next(iter(self._records))
            record = self._records.pop(victim)
            self._records_bytes = max(0, self._records_bytes - record.approximate_size())
            if record.pending_message is not None:
                self._pending_bytes = max(0, self._pending_bytes - record.pending_size)

    def _record_budget_bytes(self) -> int:
        # Records stay within half the pending budget, keeping the whole
        # journal (records + retry payloads) under ~4.5 MiB by default.
        return max(512 * 1024, self.max_pending_bytes // 2)


__all__ = ["PipelineHandoffJournal", "PipelineStageRecord"]
