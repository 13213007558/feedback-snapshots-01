"""
End-to-end verification for explicitly opt-in argument snapshots.

Scenario (FB-20261208-WORK-57435)
---------------------------------
A reusable nested configuration object (``NestedConfig`` with nested dict slots and a
mutable list) is handed to two APScheduler schedules that share the same object at
registration time.  Both registrations opt in with ``snapshot_arguments=True``.

* A *counting executor* runs every task in a worker thread and records the exact
  parameters delivered to each call.
* A *controllable clock* drives a scripted trigger, so the whole interleaving is
  deterministic and fast (APScheduler's ``datetime.now`` used by the scheduling loops
  is redirected to the controlled clock for the duration of the run).
* Schedule ``scene-one`` fires twice at virtual offsets +10s and +20s; its first run is
  delayed and, in the SQLite scene, is only executed by a **restarted** scheduler
  against the same local database file.  Schedule ``scene-two`` fires once at +12s.
* The original configuration object is mutated between/around registrations and runs,
  and the worker task mutates the arguments it received (including a simulated
  transient failure followed by an in-task retry).
* The same timeline is replayed against ``MemoryDataStore`` (direct in-memory delivery)
  and ``SQLAlchemyDataStore`` with ``sqlite+aiosqlite`` (persisted, recovered after
  restart).  Every delivered parameter and every retry result is appended to a ledger
  and written to ``reports/argument-snapshot-evidence.json``.
* A final arm registers a job **without** the snapshot flag to prove the historical
  pass-through integration keeps working.

Run from the repository root with the project virtualenv::

    .venv/bin/python examples/standalone/argument_snapshot_isolation.py

The process exits with code 0 only when every isolation/reconciliation invariant holds.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

import attrs
from anyio import CapacityLimiter, fail_after, sleep, to_thread

from apscheduler import (
    AsyncScheduler,
    CoalescePolicy,
    JobReleased,
    ScheduleUpdated,
)
from apscheduler.abc import JobExecutor, Trigger
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.datastores.sqlalchemy import SQLAlchemyDataStore
from apscheduler.eventbrokers.local import LocalEventBroker

REPO_ROOT = Path(__file__).resolve().parents[2]
REPORT_DIR = REPO_ROOT / "reports"
EVIDENCE_PATH = REPORT_DIR / "argument-snapshot-evidence.json"
SQLITE_PATH = REPORT_DIR / "argument-snapshot-demo.sqlite3"

T0 = datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
ONE_OFFSETS = (10, 20)
TWO_OFFSET = 12
TASK_REF = "__main__:shared_config_task"
LEGACY_TASK_REF = "__main__:legacy_mutating_task"


# ---------------------------------------------------------------------------
# Controllable clock
# ---------------------------------------------------------------------------


class ControlledClock:
    """Manual clock whose value is read by the patched APScheduler datetime."""

    def __init__(self, start: datetime) -> None:
        self._now = start

    def now(self) -> datetime:
        return self._now

    def reset(self) -> None:
        self._now = T0

    def set(self, value: datetime) -> None:
        self._now = value

    def advance(self, seconds: float) -> datetime:
        self._now += timedelta(seconds=seconds)
        return self._now


class ControlledDateTime(datetime):
    """``datetime`` replacement whose ``now()`` follows the controlled clock."""

    clock: ControlledClock | None = None

    @classmethod
    def now(cls, tz=None):  # type: ignore[override]
        if ControlledDateTime.clock is not None:
            current = ControlledDateTime.clock.now()
            if tz is not None and current.tzinfo is None:
                current = current.replace(tzinfo=tz)
            return current
        return datetime.now(tz)


@contextmanager
def controlled_apscheduler_clock(clock: ControlledClock):
    """Redirect ``datetime.now`` in the scheduler/data-store modules to *clock*."""
    import apscheduler._schedulers.async_ as async_scheduler_module
    import apscheduler.datastores.memory as memory_store_module
    import apscheduler.datastores.sqlalchemy as sqlalchemy_store_module

    modules = (
        async_scheduler_module,
        memory_store_module,
        sqlalchemy_store_module,
    )
    originals = {module: module.datetime for module in modules}
    ControlledDateTime.clock = clock
    for module in modules:
        module.datetime = ControlledDateTime
    try:
        yield
    finally:
        for module, original in originals.items():
            module.datetime = original
        ControlledDateTime.clock = None


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else None


# ---------------------------------------------------------------------------
# Scripted trigger (deterministic virtual fire times; picklable for SQLite)
# ---------------------------------------------------------------------------


@attrs.define
class ScriptedTrigger(Trigger):
    """Trigger that yields a fixed script of absolute fire times."""

    fire_times: list[datetime] = attrs.field(factory=list)
    _index: int = attrs.field(init=False, default=0)

    def next(self) -> datetime | None:
        if self._index < len(self.fire_times):
            fire_time = self.fire_times[self._index]
            self._index += 1
            return fire_time
        return None

    def __getstate__(self) -> dict[str, Any]:
        return {
            "version": 1,
            "fire_times": self.fire_times,
            "index": self._index,
        }

    def __setstate__(self, state: dict[str, Any]) -> None:
        self.fire_times = list(state["fire_times"])
        self._index = state.get("index", 0)

    def __repr__(self) -> str:
        return f"ScriptedTrigger({[iso(t) for t in self.fire_times]})"


# ---------------------------------------------------------------------------
# Reusable nested configuration object (the "含嵌套槽位" config)
# ---------------------------------------------------------------------------


@attrs.define
class NestedConfig:
    tenant: str
    revision: str
    slot: dict[str, str]
    tags: list[str]

    def view(self) -> dict[str, Any]:
        return {
            "tenant": self.tenant,
            "revision": self.revision,
            "slot": dict(self.slot),
            "tags": list(self.tags),
        }

    def revise(self, revision: str, slot_value: str, added_tag: str) -> None:
        self.revision = revision
        self.slot["value"] = slot_value
        self.tags.append(added_tag)


def initial_config() -> NestedConfig:
    return NestedConfig(
        tenant="acme",
        revision="r0",
        slot={"value": "slot-v0", "path": "nested.slot"},
        tags=["alpha"],
    )


def apply_external_mutation(
    ledger: Ledger,
    offset_s: float,
    config: NestedConfig,
    revision: str,
    slot_value: str,
    added_tag: str,
    note: str,
) -> None:
    """Mutate the reusable original object, then record the resulting view."""
    config.revise(revision, slot_value, added_tag)
    ledger.add_external_mutation(offset_s, config, note)


# ---------------------------------------------------------------------------
# Ledger / retry gate / context propagation
# ---------------------------------------------------------------------------


class Ledger:
    """Thread-safe append-only record of every delivered parameter and retry."""

    def __init__(self, backend: str) -> None:
        self.backend = backend
        self._lock = threading.Lock()
        self._seq = 0
        self.deliveries: list[dict[str, Any]] = []
        self.completed: list[dict[str, Any]] = []
        self.attempts: list[dict[str, Any]] = []
        self.retry_results: list[dict[str, Any]] = []
        self.external_mutations: list[dict[str, Any]] = []
        self.scheduler_outcomes: list[dict[str, Any]] = []

    def next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def record(self, bucket: list[dict[str, Any]], entry: dict[str, Any]) -> None:
        with self._lock:
            bucket.append(entry)

    def add_external_mutation(
        self, offset_s: float, config: NestedConfig, note: str
    ) -> None:
        self.record(
            self.external_mutations,
            {
                "offset_s": offset_s,
                "note": note,
                "thread_id": threading.get_ident(),
                "config_view": config.view(),
                "clock_time": iso(ControlledDateTime.clock.now())
                if ControlledDateTime.clock
                else None,
            },
        )


class RetryGate:
    """Fails the first attempt of the first ``one`` delivery exactly once."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._armed = True

    def maybe_fail(self, attempt: int, run_key: str) -> None:
        with self._lock:
            if self._armed and attempt == 1 and run_key.startswith("one@"):
                self._armed = False
                raise RuntimeError("simulated transient failure before retry")


CURRENT_LEDGER: Ledger | None = None
CURRENT_GATE: RetryGate | None = None
CURRENT_CALL_SEQ: ContextVar[int | None] = ContextVar("snapshot_call_seq", default=None)


def _jsonable(value: Any) -> Any:
    if isinstance(value, NestedConfig):
        return value.view()
    if isinstance(value, datetime):
        return iso(value)
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    return value


def shared_config_task(config: NestedConfig, run_label: str) -> dict[str, Any]:
    """
    Worker task. Records every attempt's actual parameters, mutates its own received
    nested slots, and retries once after the simulated transient failure.
    """
    ledger = CURRENT_LEDGER
    call_seq = CURRENT_CALL_SEQ.get()
    try:
        from apscheduler import current_job

        job = current_job.get()
        schedule_id = job.schedule_id
        fire_time = job.scheduled_fire_time
    except Exception:
        schedule_id = None
        fire_time = None

    run_key = f"{run_label}@{iso(fire_time) or 'immediate'}"
    max_attempts = 3
    last_error: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        entry_view = config.view()
        if ledger is not None:
            ledger.record(
                ledger.attempts,
                {
                    "call_seq": call_seq,
                    "run_label": run_label,
                    "schedule_id": schedule_id,
                    "run_key": run_key,
                    "attempt": attempt,
                    "phase": "entry",
                    "thread_id": threading.get_ident(),
                    "params": _jsonable(entry_view),
                },
            )

        # The task mutates the arguments it was actually given, inside the worker
        # thread. With snapshot_arguments=True this is a private delivery copy.
        config.revise(
            revision=f"worker-{run_label}-a{attempt}",
            slot_value=f"worker-value-{run_label}-{attempt}",
            added_tag=f"worker-tag-{run_label}-{attempt}",
        )
        mutated_view = config.view()
        if ledger is not None:
            ledger.record(
                ledger.attempts,
                {
                    "call_seq": call_seq,
                    "run_label": run_label,
                    "schedule_id": schedule_id,
                    "run_key": run_key,
                    "attempt": attempt,
                    "phase": "after_worker_mutation",
                    "thread_id": threading.get_ident(),
                    "params": _jsonable(mutated_view),
                },
            )

        try:
            if CURRENT_GATE is not None:
                CURRENT_GATE.maybe_fail(attempt, run_key)
        except RuntimeError as exc:
            last_error = exc
            if ledger is not None:
                ledger.record(
                    ledger.retry_results,
                    {
                        "call_seq": call_seq,
                        "run_key": run_key,
                        "attempt": attempt,
                        "result": "retry",
                        "error": f"{type(exc).__name__}: {exc}",
                        "params_at_failure": _jsonable(mutated_view),
                    },
                )
            continue

        if ledger is not None:
            ledger.record(
                ledger.retry_results,
                {
                    "call_seq": call_seq,
                    "run_key": run_key,
                    "attempt": attempt,
                    "result": "success",
                    "error": None,
                    "params_at_success": _jsonable(mutated_view),
                },
            )
        return {"run_key": run_key, "attempts": attempt, "final": mutated_view}

    raise RuntimeError(f"task exhausted retries: {last_error!r}")


def legacy_mutating_task(config: NestedConfig) -> dict[str, Any]:
    """Plain task used by the non-snapshot compatibility arm."""
    config.revise("legacy-worker", "legacy-worker-value", "legacy-worker-tag")
    return config.view()


# ---------------------------------------------------------------------------
# Counting executor
# ---------------------------------------------------------------------------


class CountingExecutor(JobExecutor):
    """
    Executor that counts submissions and records the exact parameters delivered.

    The target callable runs in a worker thread (via AnyIO's thread pool, which also
    propagates the scheduler's ``current_job`` context).
    """

    def __init__(self, ledger: Ledger) -> None:
        self.ledger = ledger
        self._limiter: CapacityLimiter | None = None
        self.submissions = 0

    async def start(self, exit_stack) -> None:  # type: ignore[override]
        self._limiter = CapacityLimiter(8)

    async def run_job(self, func, job) -> Any:  # type: ignore[override]
        self.submissions += 1
        seq = self.ledger.next_seq()
        config = job.kwargs.get("config") if isinstance(job.kwargs, dict) else None
        delivery = {
            "seq": seq,
            "job_id": str(job.id),
            "schedule_id": job.schedule_id,
            "scheduled_fire_time": iso(job.scheduled_fire_time),
            "executor": job.executor,
            "snapshot_arguments": bool(job.snapshot_arguments),
            "args_view": [_jsonable(arg) for arg in job.args],
            "kwargs_view": {key: _jsonable(value) for key, value in job.kwargs.items()},
            "delivered_config_id": id(config) if config is not None else None,
            "clock_time": iso(ControlledDateTime.clock.now())
            if ControlledDateTime.clock
            else None,
        }
        self.ledger.record(self.ledger.deliveries, delivery)

        call_token = CURRENT_CALL_SEQ.set(seq)
        try:
            assert self._limiter is not None
            result = await to_thread.run_sync(
                partial(func, *job.args, **job.kwargs), limiter=self._limiter
            )
        except BaseException as exc:  # recorded in the ledger and re-raised
            self.ledger.record(
                self.ledger.completed,
                {
                    "seq": seq,
                    "job_id": str(job.id),
                    "outcome": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )
            raise
        else:
            self.ledger.record(
                self.ledger.completed,
                {
                    "seq": seq,
                    "job_id": str(job.id),
                    "outcome": "success",
                    "return_value": _jsonable(result),
                },
            )
            return result
        finally:
            CURRENT_CALL_SEQ.reset(call_token)


# ---------------------------------------------------------------------------
# Clock driving / synchronization helpers
# ---------------------------------------------------------------------------


async def nudge_schedule_loop(scheduler: AsyncScheduler, fire_time: datetime) -> None:
    """
    Kick the schedule processing loop out of its timed wait.

    The controlled clock makes the loop compute a (virtual) sleep until the next fire;
    a local ``ScheduleUpdated`` notification whose ``next_fire_time`` is slightly
    earlier than the cached deadline wakes the loop immediately, exactly like a
    schedule change event would.
    """
    wake_event = ScheduleUpdated(
        schedule_id="clock-driver-nudge",
        task_id=TASK_REF,
        next_fire_time=fire_time - timedelta(seconds=1),
    )
    await scheduler.event_broker.publish_local(wake_event)
    await sleep(0.1)


async def drive_to(
    scheduler: AsyncScheduler,
    clock: ControlledClock,
    offset_s: float,
) -> None:
    target = T0 + timedelta(seconds=offset_s)
    clock.set(target)
    await nudge_schedule_loop(scheduler, target)


async def wait_for_completions(
    ledger: Ledger, expected: int, timeout: float = 20.0
) -> None:
    with fail_after(timeout):
        while len(ledger.completed) < expected:
            await sleep(0.02)
    # Give event publication / ledger bookkeeping a moment to settle.
    await sleep(0.15)


async def attach_outcome_recorder(scheduler: AsyncScheduler, ledger: Ledger):
    async def on_released(event: JobReleased) -> None:
        ledger.record(
            ledger.scheduler_outcomes,
            {
                "job_id": str(event.job_id),
                "schedule_id": event.schedule_id,
                "scheduled_start": iso(event.scheduled_start),
                "outcome": event.outcome.name
                if hasattr(event.outcome, "name")
                else str(event.outcome),
                "exception_type": event.exception_type,
                "exception_message": event.exception_message,
            },
        )

    return scheduler.subscribe(on_released, {JobReleased})


async def read_schedule_views(
    scheduler: AsyncScheduler, schedule_ids: list[str]
) -> dict[str, Any]:
    views: dict[str, Any] = {}
    for schedule_id in schedule_ids:
        schedule = await scheduler.get_schedule(schedule_id)
        config = schedule.kwargs.get("config")
        views[schedule_id] = {
            "snapshot_arguments": schedule.snapshot_arguments,
            "next_fire_time": iso(schedule.next_fire_time),
            "config_view": _jsonable(config) if config is not None else None,
            "config_id": id(config) if config is not None else None,
        }
    return views


def evaluate_scene_invariants(
    scene_name: str,
    ledger: Ledger,
    readback: dict[str, Any],
    *,
    restarted: bool = False,
    sqlite_flags: list[dict[str, Any]] | None = None,
    legacy: bool = False,
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def check(
        check_id: str, description: str, passed: bool, detail: Any = None
    ) -> None:
        checks.append(
            {
                "id": check_id,
                "description": description,
                "passed": bool(passed),
                "detail": detail,
            }
        )

    if legacy:
        delivery = ledger.deliveries[0] if ledger.deliveries else None
        check(
            "legacy-runs",
            "non-snapshot registration still executes and records its parameters",
            delivery is not None
            and len(ledger.completed) == 1
            and ledger.completed[0]["outcome"] == "success",
            delivery,
        )
        check(
            "legacy-flag-off",
            "the default integration keeps snapshot_arguments disabled",
            delivery is not None and delivery["snapshot_arguments"] is False,
            delivery["snapshot_arguments"] if delivery else None,
        )
        return checks

    expected = [
        ("scene-one", 10, "r0"),
        ("scene-two", 12, "r1"),
        ("scene-one", 20, "r0"),
    ]
    check(
        "delivery-count",
        "three deliveries were recorded (one twice, two once)",
        len(ledger.deliveries) == 3,
        [
            {
                "seq": d["seq"],
                "schedule_id": d["schedule_id"],
                "fire": d["scheduled_fire_time"],
            }
            for d in ledger.deliveries
        ],
    )

    order_ok = True
    order_detail = []
    for delivery, (schedule_id, offset, _generation) in zip(
        ledger.deliveries, expected, strict=True
    ):
        expected_fire = iso(T0 + timedelta(seconds=offset))
        ok = (
            delivery["schedule_id"] == schedule_id
            and delivery["scheduled_fire_time"] == expected_fire
        )
        order_ok = order_ok and ok
        order_detail.append(
            {
                "seq": delivery["seq"],
                "expected": f"{schedule_id}@{offset}s",
                "actual": f"{delivery['schedule_id']}@{delivery['scheduled_fire_time']}",
                "ok": ok,
            }
        )
    check(
        "delivery-order",
        "deliveries occur in the controlled clock order",
        order_ok,
        order_detail,
    )

    def delivered_config(delivery: dict[str, Any]) -> dict[str, Any]:
        return delivery["kwargs_view"]["config"]

    d1, d2, d3 = ledger.deliveries
    check(
        "one-generation-r0",
        "both runs of scene-one receive the registration-time r0 snapshot despite later "
        "external and worker mutations",
        delivered_config(d1)["revision"] == "r0"
        and delivered_config(d1)["slot"]["value"] == "slot-v0"
        and delivered_config(d1)["tags"] == ["alpha"]
        and delivered_config(d3)["revision"] == "r0"
        and delivered_config(d3)["slot"]["value"] == "slot-v0"
        and delivered_config(d3)["tags"] == ["alpha"],
        {"run1": delivered_config(d1), "run2": delivered_config(d3)},
    )
    check(
        "two-generation-r1",
        "scene-two receives the r1 generation captured at its later registration",
        delivered_config(d2)["revision"] == "r1"
        and delivered_config(d2)["slot"]["value"] == "slot-external-r1"
        and delivered_config(d2)["tags"] == ["alpha", "beta"],
        delivered_config(d2),
    )
    distinct_ids = {d["delivered_config_id"] for d in ledger.deliveries}
    check(
        "private-delivery-copies",
        "each execution receives its own nested object copy (distinct identities)",
        len(distinct_ids) == 3 and None not in distinct_ids,
        sorted(distinct_ids),
    )
    check(
        "schedule-readback-stable",
        "schedules still store their original snapshot generations after all runs",
        readback["scene-one"]["config_view"]["revision"] == "r0"
        and readback["scene-one"]["config_view"]["tags"] == ["alpha"]
        and readback["scene-two"]["config_view"]["revision"] == "r1"
        and readback["scene-two"]["config_view"]["tags"] == ["alpha", "beta"]
        and readback["scene-one"]["snapshot_arguments"] is True
        and readback["scene-two"]["snapshot_arguments"] is True,
        readback,
    )

    retry_by_seq: dict[int, list[dict[str, Any]]] = {}
    for result in ledger.retry_results:
        retry_by_seq.setdefault(result["call_seq"], []).append(result)
    seq1 = retry_by_seq.get(1, [])
    later_retry_results = [
        result["result"] for seq in (2, 3) for result in retry_by_seq.get(seq, [])
    ]
    check(
        "retry-recorded",
        "the delayed first job records one transient failure, one retry and success; "
        "the other two deliveries succeed on their first attempt",
        len(seq1) == 2
        and seq1[0]["result"] == "retry"
        and "transient" in (seq1[0]["error"] or "")
        and seq1[1]["result"] == "success"
        and later_retry_results == ["success", "success"]
        and all(len(retry_by_seq.get(seq, [])) == 1 for seq in (2, 3)),
        retry_by_seq,
    )
    check(
        "scheduler-outcomes-success",
        "all three scheduler-level job outcomes are success (retries resolved inside task)",
        len(ledger.scheduler_outcomes) == 3
        and all(event["outcome"] == "success" for event in ledger.scheduler_outcomes),
        ledger.scheduler_outcomes,
    )
    check(
        "worker-mutation-contained",
        "worker mutations are visible in attempt records but never in later deliveries",
        any(
            attempt["phase"] == "after_worker_mutation"
            and attempt["params"].get("revision") == "worker-one-a1"
            for attempt in ledger.attempts
        )
        and delivered_config(d3)["slot"]["value"] == "slot-v0"
        and delivered_config(d3)["tags"] == ["alpha"],
        [
            {
                "call_seq": a["call_seq"],
                "attempt": a["attempt"],
                "phase": a["phase"],
                "revision": a["params"].get("revision"),
                "slot_value": a["params"].get("slot", {}).get("value"),
                "tags": a["params"].get("tags"),
            }
            for a in ledger.attempts
            if a["run_label"] == "one"
        ],
    )

    if restarted:
        check(
            "restart-recovery",
            "both schedules were recovered from the local SQLite store after restart",
            sqlite_flags is not None
            and {row["id"]: row["snapshot_arguments"] for row in sqlite_flags}
            == {"scene-one": 1, "scene-two": 1},
            sqlite_flags,
        )

    return checks


# ---------------------------------------------------------------------------
# Scenes
# ---------------------------------------------------------------------------


async def run_memory_scene(clock: ControlledClock) -> dict[str, Any]:
    ledger = Ledger("memory")
    global CURRENT_LEDGER, CURRENT_GATE
    CURRENT_LEDGER = ledger
    CURRENT_GATE = RetryGate()

    config = initial_config()
    executor = CountingExecutor(ledger)
    async with AsyncScheduler(
        data_store=MemoryDataStore(),
        event_broker=LocalEventBroker(),
        identity="snapshot-scene-memory",
        job_executors={"counting": executor},
        cleanup_interval=None,
    ) as scheduler:
        await scheduler.start_in_background()
        await sleep(0.1)
        unsubscribe = await attach_outcome_recorder(scheduler, ledger)

        trigger_one = ScriptedTrigger([T0 + timedelta(seconds=o) for o in ONE_OFFSETS])
        await scheduler.add_schedule(
            shared_config_task,
            trigger_one,
            id="scene-one",
            kwargs={"config": config, "run_label": "one"},
            job_executor="counting",
            coalesce=CoalescePolicy.latest,
            snapshot_arguments=True,
        )

        apply_external_mutation(
            ledger,
            2,
            config,
            "r1",
            "slot-external-r1",
            "beta",
            "original config revised to r1 before the second registration",
        )

        trigger_two = ScriptedTrigger([T0 + timedelta(seconds=TWO_OFFSET)])
        await scheduler.add_schedule(
            shared_config_task,
            trigger_two,
            id="scene-two",
            kwargs={"config": config, "run_label": "two"},
            job_executor="counting",
            coalesce=CoalescePolicy.latest,
            snapshot_arguments=True,
        )

        apply_external_mutation(
            ledger,
            5,
            config,
            "r2",
            "slot-external-r2",
            "gamma",
            "original config revised to r2 after both registrations",
        )

        await drive_to(scheduler, clock, 10)
        await wait_for_completions(ledger, 1)

        apply_external_mutation(
            ledger,
            11,
            config,
            "r3",
            "slot-external-r3",
            "delta",
            "original config mutated right after the first job ran",
        )

        await drive_to(scheduler, clock, 12)
        await wait_for_completions(ledger, 2)

        apply_external_mutation(
            ledger,
            18,
            config,
            "r4",
            "slot-external-r4",
            "epsilon",
            "original config mutated before the first schedule's second run",
        )

        await drive_to(scheduler, clock, 20)
        await wait_for_completions(ledger, 3)

        readback = await read_schedule_views(scheduler, ["scene-one", "scene-two"])
        unsubscribe.unsubscribe()

    checks = evaluate_scene_invariants("memory", ledger, readback, restarted=False)
    return {
        "backend": "memory",
        "mode": "MemoryDataStore -> counting executor (in-process delivery)",
        "restart": False,
        "external_mutations": ledger.external_mutations,
        "deliveries": ledger.deliveries,
        "attempts": ledger.attempts,
        "retry_results": ledger.retry_results,
        "scheduler_outcomes": ledger.scheduler_outcomes,
        "schedule_readback": readback,
        "invariants": checks,
        "all_passed": all(check["passed"] for check in checks),
        "executor_submissions": executor.submissions,
    }


async def run_sqlite_scene(clock: ControlledClock) -> dict[str, Any]:
    # The memory scene may have advanced the shared clock to +20s; the persistence
    # scene must start its pre-restart registration phase at the base clock so the
    # delayed schedules are genuinely future until phase B drives the clock.
    clock.reset()

    if SQLITE_PATH.exists():
        SQLITE_PATH.unlink()
    db_url = f"sqlite+aiosqlite:///{SQLITE_PATH}"

    ledger = Ledger("sqlite")
    global CURRENT_LEDGER, CURRENT_GATE
    CURRENT_LEDGER = ledger
    CURRENT_GATE = RetryGate()

    config = initial_config()

    # ---- Phase A: register with the persistent store, then shut down fully ----
    executor_a = CountingExecutor(ledger)
    store_a = SQLAlchemyDataStore(db_url)
    async with AsyncScheduler(
        data_store=store_a,
        event_broker=LocalEventBroker(),
        identity="snapshot-scene-sqlite",
        job_executors={"counting": executor_a},
        cleanup_interval=None,
    ) as scheduler_a:
        await scheduler_a.start_in_background()
        await sleep(0.1)

        await scheduler_a.add_schedule(
            shared_config_task,
            ScriptedTrigger([T0 + timedelta(seconds=o) for o in ONE_OFFSETS]),
            id="scene-one",
            kwargs={"config": config, "run_label": "one"},
            job_executor="counting",
            coalesce=CoalescePolicy.latest,
            snapshot_arguments=True,
        )

        apply_external_mutation(
            ledger,
            2,
            config,
            "r1",
            "slot-external-r1",
            "beta",
            "phase A: original revised to r1 before second registration",
        )

        await scheduler_a.add_schedule(
            shared_config_task,
            ScriptedTrigger([T0 + timedelta(seconds=TWO_OFFSET)]),
            id="scene-two",
            kwargs={"config": config, "run_label": "two"},
            job_executor="counting",
            coalesce=CoalescePolicy.latest,
            snapshot_arguments=True,
        )

        apply_external_mutation(
            ledger,
            5,
            config,
            "r2",
            "slot-external-r2",
            "gamma",
            "phase A: original revised to r2 before shutdown",
        )
        await sleep(0.2)

    # Engine is disposed by the store's exit callback; the file now holds the rows.
    phase_a_deliveries = len(ledger.deliveries)

    # ---- Phase B: restart a fresh scheduler against the same database file ----
    clock.reset()
    baseline_completed = len(ledger.completed)
    executor_b = CountingExecutor(ledger)
    store_b = SQLAlchemyDataStore(db_url)
    async with AsyncScheduler(
        data_store=store_b,
        event_broker=LocalEventBroker(),
        identity="snapshot-scene-sqlite",
        job_executors={"counting": executor_b},
        cleanup_interval=None,
    ) as scheduler_b:
        await scheduler_b.start_in_background()
        await sleep(0.15)
        unsubscribe = await attach_outcome_recorder(scheduler_b, ledger)

        recovered = {
            schedule.id: schedule for schedule in await scheduler_b.get_schedules()
        }
        recovery = {
            schedule_id: {
                "present": schedule_id in recovered,
                "snapshot_arguments": recovered[schedule_id].snapshot_arguments
                if schedule_id in recovered
                else None,
                "next_fire_time": iso(
                    recovered[schedule_id].next_fire_time
                    if schedule_id in recovered
                    else None
                ),
            }
            for schedule_id in ("scene-one", "scene-two")
        }

        await drive_to(scheduler_b, clock, 10)
        await wait_for_completions(ledger, baseline_completed + 1)

        apply_external_mutation(
            ledger,
            11,
            config,
            "r3",
            "slot-external-r3",
            "delta",
            "phase B: original object mutated after restarted first job ran",
        )

        await drive_to(scheduler_b, clock, 12)
        await wait_for_completions(ledger, baseline_completed + 2)

        apply_external_mutation(
            ledger,
            18,
            config,
            "r4",
            "slot-external-r4",
            "epsilon",
            "phase B: original mutated before the delayed schedule's second run",
        )

        await drive_to(scheduler_b, clock, 20)
        await wait_for_completions(ledger, baseline_completed + 3)

        readback = await read_schedule_views(scheduler_b, ["scene-one", "scene-two"])
        unsubscribe.unsubscribe()

    await sleep(0.2)
    sqlite_flags = query_sqlite_flags(SQLITE_PATH)

    checks = evaluate_scene_invariants(
        "sqlite", ledger, readback, restarted=True, sqlite_flags=sqlite_flags
    )
    return {
        "backend": "sqlite",
        "mode": "SQLAlchemyDataStore (sqlite+aiosqlite), scheduler restarted on same file",
        "restart": True,
        "db_path": str(SQLITE_PATH),
        "phase_a_unexpected_deliveries": phase_a_deliveries,
        "recovery_after_restart": recovery,
        "external_mutations": ledger.external_mutations,
        "deliveries": ledger.deliveries,
        "attempts": ledger.attempts,
        "retry_results": ledger.retry_results,
        "scheduler_outcomes": ledger.scheduler_outcomes,
        "schedule_readback": readback,
        "sqlite_flags": sqlite_flags,
        "invariants": checks,
        "all_passed": all(check["passed"] for check in checks),
        "executor_submissions": executor_b.submissions,
    }


def query_sqlite_flags(db_path: Path) -> list[dict[str, Any]]:
    connection = sqlite3.connect(str(db_path))
    try:
        rows = connection.execute(
            "SELECT id, snapshot_arguments FROM schedules ORDER BY id"
        ).fetchall()
    finally:
        connection.close()
    return [{"id": row[0], "snapshot_arguments": int(row[1])} for row in rows]


async def run_legacy_scene(clock: ControlledClock) -> dict[str, Any]:
    ledger = Ledger("legacy")
    global CURRENT_LEDGER, CURRENT_GATE
    CURRENT_LEDGER = ledger
    CURRENT_GATE = None

    config = NestedConfig(
        tenant="legacy",
        revision="r0",
        slot={"value": "legacy-v0", "path": "nested.slot"},
        tags=["legacy-alpha"],
    )
    executor = CountingExecutor(ledger)
    async with AsyncScheduler(
        data_store=MemoryDataStore(),
        event_broker=LocalEventBroker(),
        identity="snapshot-scene-legacy",
        job_executors={"counting": executor},
        cleanup_interval=None,
    ) as scheduler:
        await scheduler.start_in_background()
        await sleep(0.1)
        return_value = await scheduler.run_job(
            legacy_mutating_task,
            kwargs={"config": config},
            job_executor="counting",
            snapshot_arguments=False,
        )
        await sleep(0.1)

    checks = evaluate_scene_invariants("legacy", ledger, {}, legacy=True)
    return {
        "backend": "legacy-default",
        "mode": "add_job without snapshot_arguments (historical pass-through)",
        "restart": False,
        "return_value": _jsonable(return_value),
        "deliveries": ledger.deliveries,
        "completed": ledger.completed,
        "invariants": checks,
        "all_passed": all(check["passed"] for check in checks),
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def print_report(evidence: dict[str, Any]) -> None:
    line = "=" * 78
    print(line)
    print("APScheduler argument-snapshot isolation verification")
    print(line)
    for scene in evidence["scenes"]:
        print(f"\n[scene] {scene['backend']} — {scene['mode']}")
        if scene.get("recovery_after_restart"):
            for sid, info in scene["recovery_after_restart"].items():
                print(f"  restart recovery {sid}: {info}")
        for mutation in scene.get("external_mutations", []):
            view = mutation["config_view"]
            print(
                f"  external mutation @+{mutation['offset_s']:>4}s {mutation['note']}: "
                f"revision={view['revision']} slot={view['slot']['value']!r} tags={view['tags']}"
            )
        for delivery in scene.get("deliveries", []):
            config_view = delivery["kwargs_view"].get("config", {})
            print(
                f"  delivery seq={delivery['seq']} {delivery['schedule_id']} "
                f"fire={delivery['scheduled_fire_time']} snap={delivery['snapshot_arguments']} "
                f"cfg_id={delivery['delivered_config_id']} -> "
                f"revision={config_view.get('revision')} slot={config_view.get('slot', {}).get('value')!r} "
                f"tags={config_view.get('tags')}"
            )
        for result in scene.get("retry_results", []):
            print(
                f"  retry seq={result['call_seq']} attempt={result['attempt']} "
                f"-> {result['result']}"
                + (f" ({result['error']})" if result["error"] else "")
            )
        for event in scene.get("scheduler_outcomes", []):
            print(
                f"  job released {event['schedule_id']} outcome={event['outcome']} "
                f"at={event['scheduled_start']}"
            )
        for check in scene["invariants"]:
            mark = "PASS" if check["passed"] else "FAIL"
            print(f"  [{mark}] {check['id']}: {check['description']}")
            if not check["passed"]:
                print(
                    f"         detail: {json.dumps(check['detail'], ensure_ascii=False)[:600]}"
                )

    legacy = evidence["legacy"]
    print(f"\n[scene] {legacy['backend']} — {legacy['mode']}")
    for check in legacy["invariants"]:
        mark = "PASS" if check["passed"] else "FAIL"
        print(f"  [{mark}] {check['id']}: {check['description']}")

    print("\n" + line)
    print(f"Evidence written to {EVIDENCE_PATH}")
    print(f"SQLite persistence file: {SQLITE_PATH}")
    print(
        f"OVERALL: {'ALL INVARIANTS PASSED' if evidence['all_passed'] else 'FAILURES PRESENT'}"
    )
    print(line)


async def main_async() -> int:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    clock = ControlledClock(T0)

    with controlled_apscheduler_clock(clock):
        memory_scene = await run_memory_scene(clock)
        sqlite_scene = await run_sqlite_scene(clock)
        legacy_scene = await run_legacy_scene(clock)

    try:
        import importlib.metadata

        apscheduler_version = importlib.metadata.version("APScheduler")
    except Exception:
        apscheduler_version = "unknown"

    evidence = {
        "question_id": "FB-20261208-WORK-57435",
        "generated_at_real": datetime.now(UTC).isoformat(),
        "apscheduler_version": apscheduler_version,
        "controlled_clock_start": T0.isoformat(),
        "snapshot_option": "snapshot_arguments=True (explicit opt-in; default False)",
        "scenes": [memory_scene, sqlite_scene],
        "legacy": legacy_scene,
        "all_passed": (
            memory_scene["all_passed"]
            and sqlite_scene["all_passed"]
            and legacy_scene["all_passed"]
        ),
    }
    EVIDENCE_PATH.write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    print_report(evidence)
    return 0 if evidence["all_passed"] else 1


def main() -> None:
    sys.exit(asyncio.run(main_async()))


if __name__ == "__main__":
    main()
