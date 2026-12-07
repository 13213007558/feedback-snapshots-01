#!/usr/bin/env python3
"""
FB-20261208-WORK-57437 — APScheduler recovery coalescing forensics replay.

This script replays, against the *real* APScheduler 4 code in ``src/``, the
recovery of one archived hourly schedule after downtime:

* a fixed clock frozen at R = 2026-12-08T00:00:00Z;
* exactly three trigger original times T1/T2/T3 during the outage
  (21:07 / 22:07 / 23:07 on 2026-12-07 UTC), next plan T4 = 00:07;
* one deterministic jitter (+17.5 s) distinguishing trigger original time
  (``Job.original_scheduled_time``) from the executable time stored in
  ``Job.scheduled_fire_time`` (includes jitter);
* a 2 h misfire grace whose ``start_deadline`` is anchored on the jittered
  executable time — only T1's deadline (23:07:17.5) is already past at R;
* six runs: an ``all`` control plus ``earliest`` vs ``latest`` merge policies,
  each in scheduler-only role (authoritative queue after merge) and in both
  roles (acquisition / execution / deadline outcomes).

Outputs (all under ``forensics/``):
  out/event-ledger.jsonl        full event stream of every run
  out/evidence-bundle.json      structured observations + invariant checks
  AUDIT_REPORT.md               generated Chinese audit report
  evidence/forensic-record-57437.json   sealed read-only evidence record
  evidence/MANIFEST.sha256      SHA-256 manifest for verification

Run from the repository root:
    .venv/bin/python forensics/reproduce.py
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import random
import subprocess
import sys
import traceback
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from uuid import UUID

import anyio
import attrs

FORENSICS_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = FORENSICS_DIR.parent
OUT_DIR = FORENSICS_DIR / "out"
EVIDENCE_DIR = FORENSICS_DIR / "evidence"
OUT_DIR.mkdir(parents=True, exist_ok=True)
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

sys.path.insert(0, str(FORENSICS_DIR))

import archive_job  # noqa: E402
from fixed_clock import (  # noqa: E402
    FixedClock,
    install as install_fixed_clock,
    restore as restore_fixed_clock,
)

import apscheduler  # noqa: E402
from apscheduler._enums import CoalescePolicy, SchedulerRole  # noqa: E402
from apscheduler._events import Event  # noqa: E402
from apscheduler._schedulers.async_ import AsyncScheduler  # noqa: E402
from apscheduler.datastores.memory import MemoryDataStore  # noqa: E402
from apscheduler.eventbrokers.local import LocalEventBroker  # noqa: E402
from apscheduler.triggers.interval import IntervalTrigger  # noqa: E402

CASE_ID = "FB-20261208-WORK-57437"
TASK_UID = "57437"
PLAN_REF = "forensics/PLAN.md#plan-v1"
SCHEDULE_PREFIX = "archive-hourly-57437"
TASK_REF = "archive_job:archive_hourly_archive"
SOURCE_UPSTREAM_COMMIT = "a37e6c970419a29588818dd91bd2052776849b2b"

UTC = timezone.utc


def _ts(year: int, month: int, day: int, hour: int, minute: int, second: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, second, tzinfo=UTC)


# --- Fixed scenario timeline (all UTC, deterministic) -----------------------
RECOVERY_CLOCK = _ts(2026, 12, 8, 0, 0, 0)          # R: scheduler recovery instant
T1 = _ts(2026, 12, 7, 21, 7, 0)                     # earliest missed trigger
T2 = _ts(2026, 12, 7, 22, 7, 0)                     # middle missed trigger
T3 = _ts(2026, 12, 7, 23, 7, 0)                     # latest missed trigger
T4 = _ts(2026, 12, 8, 0, 7, 0)                      # first future trigger / next plan
JITTER_SECONDS = 17.5
JITTER_DELTA = timedelta(seconds=JITTER_SECONDS)
GRACE_DELTA = timedelta(hours=2)
MAX_JITTER_DELTA = timedelta(seconds=30)

POINTS = [
    {
        "key": "T1",
        "label": "最早触发",
        "original": T1,
        "executable": T1 + JITTER_DELTA,
        "deadline": T1 + JITTER_DELTA + GRACE_DELTA,
    },
    {
        "key": "T2",
        "label": "中间触发",
        "original": T2,
        "executable": T2 + JITTER_DELTA,
        "deadline": T2 + JITTER_DELTA + GRACE_DELTA,
    },
    {
        "key": "T3",
        "label": "最晚触发",
        "original": T3,
        "executable": T3 + JITTER_DELTA,
        "deadline": T3 + JITTER_DELTA + GRACE_DELTA,
    },
]
for point in POINTS:
    point["original_iso"] = point["original"].isoformat()
    point["executable_iso"] = point["executable"].isoformat()
    point["deadline_iso"] = point["deadline"].isoformat()
    point["deadline_elapsed_before_recovery_seconds"] = (
        (RECOVERY_CLOCK - point["deadline"]).total_seconds()
    )

CLOCK = FixedClock(RECOVERY_CLOCK)

SOURCE_BASIS = [
    {
        "path": "src/apscheduler/_enums.py",
        "lines": "117-137",
        "mechanism": "CoalescePolicy.earliest（保留最早）/ latest（保留最晚，默认）/ all（每个时点一个作业）",
    },
    {
        "path": "src/apscheduler/_structures.py",
        "lines": "160-177",
        "mechanism": "Schedule.coalesce 默认 latest；max_jitter 字段",
    },
    {
        "path": "src/apscheduler/_structures.py",
        "lines": "261-327",
        "mechanism": "Job.scheduled_fire_time 含抖动、Job.jitter、Job.original_scheduled_time=原时间、Job.start_deadline",
    },
    {
        "path": "src/apscheduler/_enums.py",
        "lines": "55-88",
        "mechanism": "JobOutcome.missed_start_deadline 语义：超过 scheduled time + misfire grace 才启动",
    },
    {
        "path": "src/apscheduler/triggers/interval.py",
        "lines": "73-82",
        "mechanism": "IntervalTrigger.next() 状态化枚举；首次返回 start_time，之后每次加一个 interval",
    },
    {
        "path": "src/apscheduler/_schedulers/async_.py",
        "lines": "551",
        "mechanism": "add_schedule 用 trigger.next() 的结果初始化 Schedule.next_fire_time",
    },
    {
        "path": "src/apscheduler/datastores/memory.py",
        "lines": "144-173",
        "mechanism": "acquire_schedules 以 next_fire_time <= now 判定到期，未来排程之后的 schedule 直接停止扫描",
    },
    {
        "path": "src/apscheduler/_schedulers/async_.py",
        "lines": "967-995",
        "mechanism": "恢复枚举：fire_times 以持久化 next_fire_time 为种子；all 追加、latest 覆盖为最新、earliest 保留种子",
    },
    {
        "path": "src/apscheduler/_schedulers/async_.py",
        "lines": "998-1034",
        "mechanism": "按 max_jitter 计算确定性/随机抖动并加到可执行时间；start_deadline=抖动后时间+misfire_grace_time",
    },
    {
        "path": "src/apscheduler/_schedulers/async_.py",
        "lines": "1036-1061",
        "mechanism": "构造 Job 并 await data_store.add_job 入队；生成 ScheduleResult(last_fire_time=fire_times[-1], next_fire_time)",
    },
    {
        "path": "src/apscheduler/datastores/memory.py",
        "lines": "175-196",
        "mechanism": "release_schedules 回写 last_fire_time/next_fire_time 并发布 ScheduleUpdated",
    },
    {
        "path": "src/apscheduler/datastores/memory.py",
        "lines": "212-223",
        "mechanism": "add_job 写入 _jobs_by_id 实际队列并发布 JobAdded",
    },
    {
        "path": "src/apscheduler/datastores/memory.py",
        "lines": "236-299",
        "mechanism": "acquire_jobs：start_deadline < now 的作业直接生成 missed_start_deadline 结果并释放（不入执行）",
    },
    {
        "path": "src/apscheduler/datastores/memory.py",
        "lines": "301-336",
        "mechanism": "release_job 将作业移出队列并发布 JobReleased（含 outcome 与 scheduled_start）",
    },
    {
        "path": "src/apscheduler/_schedulers/async_.py",
        "lines": "1174-1183",
        "mechanism": "_run_job 启动前再次用固定/真实时钟核对 start_deadline",
    },
    {
        "path": "tests/test_schedulers.py",
        "lines": "585-639",
        "mechanism": "上游 test_coalesce_policy 以相对时间断言 all=4 作业、earliest=最早点、latest=最晚点",
    },
    {
        "path": "tests/test_schedulers.py",
        "lines": "680-737",
        "mechanism": "上游 test_jitter 用 mocker 固定 random.uniform，断言 scheduled_fire_time=原时间+抖动且 original_scheduled_time 还原",
    },
]


# --- serialization ----------------------------------------------------------
def jsonable(value: object) -> object:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Enum):
        return value.name
    if isinstance(value, BaseException):
        return f"{type(value).__name__}: {value}"
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [jsonable(item) for item in value]
    return value


def event_to_dict(event: Event) -> dict:
    data: dict = {"type": type(event).__name__}
    for field in attrs.fields(type(event)):
        data[field.name] = jsonable(getattr(event, field.name))
    return data


def job_to_dict(job) -> dict:
    return {
        "id": str(job.id),
        "task_id": job.task_id,
        "schedule_id": job.schedule_id,
        "executor": job.executor,
        "scheduled_fire_time": (
            job.scheduled_fire_time.isoformat() if job.scheduled_fire_time is not None else None
        ),
        "jitter_seconds": job.jitter.total_seconds(),
        "original_scheduled_time": (
            job.original_scheduled_time.isoformat()
            if job.original_scheduled_time is not None
            else None
        ),
        "start_deadline": job.start_deadline.isoformat() if job.start_deadline is not None else None,
        "created_at": job.created_at.isoformat() if job.created_at is not None else None,
        "acquired_by": job.acquired_by,
        "metadata": jsonable(job.metadata),
    }


def schedule_to_dict(schedule) -> dict:
    trigger = schedule.trigger
    start_time = getattr(trigger, "start_time", None)
    last_state = getattr(trigger, "_last_fire_time", None)
    return {
        "id": schedule.id,
        "task_id": schedule.task_id,
        "coalesce": schedule.coalesce.name,
        "paused": schedule.paused,
        "job_executor": schedule.job_executor,
        "misfire_grace_seconds": (
            schedule.misfire_grace_time.total_seconds()
            if schedule.misfire_grace_time is not None
            else None
        ),
        "max_jitter_seconds": (
            schedule.max_jitter.total_seconds() if schedule.max_jitter is not None else None
        ),
        "next_fire_time": schedule.next_fire_time.isoformat()
        if schedule.next_fire_time is not None
        else None,
        "last_fire_time": schedule.last_fire_time.isoformat()
        if schedule.last_fire_time is not None
        else None,
        "trigger_class": type(trigger).__name__,
        "trigger_repr": repr(trigger),
        "trigger_start_time": start_time.isoformat() if isinstance(start_time, datetime) else None,
        "trigger_last_fire_time_state": last_state.isoformat()
        if isinstance(last_state, datetime)
        else None,
    }


class ForensicMemoryStore(MemoryDataStore):
    """MemoryDataStore that keeps a race-free snapshot of every enqueued Job."""

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)
        self.forensic_added_jobs: list[dict] = []

    async def add_job(self, job) -> None:
        await super().add_job(job)
        self.forensic_added_jobs.append(job_to_dict(job))


class EventLedger:
    """Async event recorder; never lets a recording error touch the scheduler."""

    def __init__(self, run_name: str) -> None:
        self.run_name = run_name
        self.entries: list[dict] = []
        self._seq = 0

    async def record(self, event: Event) -> None:
        try:
            self._seq += 1
            self.entries.append(
                {
                    "seq": self._seq,
                    "clock_utc": CLOCK.now.isoformat(),
                    "event": event_to_dict(event),
                }
            )
        except Exception:  # pragma: no cover - recorder guard
            traceback.print_exc()

    def events_of(self, event_type: str | None = None, **filters: object) -> list[dict]:
        matched: list[dict] = []
        for entry in self.entries:
            event = entry["event"]
            if event_type is not None and event["type"] != event_type:
                continue
            if all(event.get(key) == value for key, value in filters.items()):
                matched.append(event)
        return matched


async def wait_until(predicate, timeout: float = 20.0, poll: float = 0.02) -> bool:
    deadline = anyio.current_time() + timeout
    while not predicate():
        if anyio.current_time() >= deadline:
            return False
        await anyio.sleep(poll)
    return True


# --- one scenario -----------------------------------------------------------
async def run_scenario(
    *,
    name: str,
    coalesce: CoalescePolicy,
    role: SchedulerRole,
    expected_released: int,
) -> dict:
    store = ForensicMemoryStore()
    broker = LocalEventBroker()
    ledger = EventLedger(name)
    scheduler = AsyncScheduler(
        data_store=store,
        event_broker=broker,
        identity=f"forensics-57437-{name}",
        role=role,
        cleanup_interval=None,
        lease_duration=timedelta(seconds=30),
    )
    schedule_id = f"{SCHEDULE_PREFIX}-{name}"
    executions_before = len(archive_job.EXECUTIONS)
    result: dict = {
        "name": name,
        "coalesce": coalesce.name,
        "role": role.name,
        "schedule_id": schedule_id,
    }
    try:
        async with scheduler:
            subscription = scheduler.subscribe(ledger.record)
            await scheduler.add_schedule(
                archive_job.archive_hourly_archive,
                IntervalTrigger(hours=1, start_time=T1),
                id=schedule_id,
                coalesce=coalesce,
                max_jitter=MAX_JITTER_DELTA,
                misfire_grace_time=GRACE_DELTA,
                metadata={
                    "case_id": CASE_ID,
                    "scenario": name,
                    "audit": "recovery-coalesce-forensics",
                },
            )
            result["schedule_before"] = schedule_to_dict(await scheduler.get_schedule(schedule_id))
            await scheduler.start_in_background()

            if role is SchedulerRole.scheduler:
                met = await wait_until(
                    lambda: bool(ledger.events_of("ScheduleUpdated", schedule_id=schedule_id))
                )
                result["terminal_condition_met"] = met
                await anyio.sleep(0.25)
                queue_jobs = await scheduler.get_jobs()
                result["queue_snapshot"] = [
                    job_to_dict(job)
                    for job in sorted(
                        queue_jobs,
                        key=lambda item: item.scheduled_fire_time
                        or datetime.max.replace(tzinfo=UTC),
                    )
                ]
                result["schedule_after"] = schedule_to_dict(
                    await scheduler.get_schedule(schedule_id)
                )
            else:
                met = await wait_until(
                    lambda: len(ledger.events_of("JobReleased", schedule_id=schedule_id))
                    >= expected_released
                )
                result["terminal_condition_met"] = met
                await anyio.sleep(0.4)
                remaining_jobs = await scheduler.get_jobs()
                result["queue_remaining_after"] = [job_to_dict(job) for job in remaining_jobs]
                result["schedule_after"] = schedule_to_dict(
                    await scheduler.get_schedule(schedule_id)
                )

            result["enqueued_jobs"] = store.forensic_added_jobs
            result["events"] = ledger.entries
            result["job_added_events"] = ledger.events_of("JobAdded", schedule_id=schedule_id)
            result["job_acquired_events"] = ledger.events_of(
                "JobAcquired", schedule_id=schedule_id
            )
            result["job_released_events"] = ledger.events_of(
                "JobReleased", schedule_id=schedule_id
            )
            result["executions"] = archive_job.EXECUTIONS[executions_before:]

            subscription.unsubscribe()
            await scheduler.stop()
            with anyio.move_on_after(5):
                await scheduler.wait_until_stopped()
    except Exception as exc:  # noqa: BLE001 - recorded as evidence
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["traceback"] = traceback.format_exc()
    return result


# --- verification + reporting ----------------------------------------------
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def md_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(lines)


def build_point_ledger(results_by_name: dict) -> list[dict]:
    merge_all = results_by_name["merge-all"]
    merge_earliest = results_by_name["merge-earliest"]
    merge_latest = results_by_name["merge-latest"]
    exec_all = results_by_name["exec-all"]
    exec_earliest = results_by_name["exec-earliest"]
    exec_latest = results_by_name["exec-latest"]

    released_all = {ev["scheduled_start"]: ev for ev in exec_all.get("job_released_events", [])}
    released_earliest = {
        ev["scheduled_start"]: ev for ev in exec_earliest.get("job_released_events", [])
    }
    released_latest = {
        ev["scheduled_start"]: ev for ev in exec_latest.get("job_released_events", [])
    }
    jobs_all = {job["original_scheduled_time"]: job for job in merge_all.get("enqueued_jobs", [])}
    jobs_earliest = {
        job["original_scheduled_time"]: job for job in merge_earliest.get("enqueued_jobs", [])
    }
    jobs_latest = {
        job["original_scheduled_time"]: job for job in merge_latest.get("enqueued_jobs", [])
    }

    ledger: list[dict] = []
    for point in POINTS:
        key_iso = point["original_iso"]
        executable_iso = point["executable_iso"]
        deadline_state = "expired_before_recovery" if point["deadline"] < RECOVERY_CLOCK else "open_at_recovery"

        all_job = jobs_all.get(key_iso)
        all_release = released_all.get(executable_iso)
        earliest_job = jobs_earliest.get(key_iso)
        earliest_release = released_earliest.get(executable_iso)
        latest_job = jobs_latest.get(key_iso)
        latest_release = released_latest.get(executable_iso)

        ledger.append(
            {
                "point": point["key"],
                "label": point["label"],
                "original_time": key_iso,
                "jitter_seconds": JITTER_SECONDS,
                "executable_time": executable_iso,
                "start_deadline": point["deadline_iso"],
                "deadline_state_at_R": deadline_state,
                "deadline_delta_seconds_at_R": point[
                    "deadline_elapsed_before_recovery_seconds"
                ],
                "all_control": {
                    "retained": all_job is not None,
                    "queue_job_id": all_job["id"] if all_job else None,
                    "release_outcome": all_release["outcome"] if all_release else None,
                    "started_at": all_release["started_at"] if all_release else None,
                    "acquired": any(
                        ev["job_id"] == (all_job["id"] if all_job else None)
                        for ev in exec_all.get("job_acquired_events", [])
                    ),
                    "archive_executed": any(
                        item.get("original_scheduled_time") == key_iso
                        for item in exec_all.get("executions", [])
                    ),
                },
                "earliest_policy": {
                    "disposition": "retained" if earliest_job else "omitted",
                    "queue_job_id": earliest_job["id"] if earliest_job else None,
                    "release_outcome": earliest_release["outcome"] if earliest_release else None,
                    "started_at": earliest_release["started_at"] if earliest_release else None,
                },
                "latest_policy": {
                    "disposition": "retained" if latest_job else "omitted",
                    "queue_job_id": latest_job["id"] if latest_job else None,
                    "release_outcome": latest_release["outcome"] if latest_release else None,
                    "started_at": latest_release["started_at"] if latest_release else None,
                },
            }
        )
    return ledger


def render_report(bundle: dict) -> str:
    timeline_rows = [
        [
            p["key"],
            p["original_iso"].replace("+00:00", "Z"),
            f"+{JITTER_SECONDS:g}s",
            p["executable_iso"].replace("+00:00", "Z"),
            p["deadline_iso"].replace("+00:00", "Z"),
            "已过期" if p["deadline"] < RECOVERY_CLOCK else "未到期",
        ]
        for p in POINTS
    ]

    queue_rows = []
    for name in ("merge-all", "merge-earliest", "merge-latest"):
        res = bundle["results_by_name"][name]
        for job in res.get("enqueued_jobs", []):
            queue_rows.append(
                [
                    name,
                    res["coalesce"],
                    job["id"][:8] + "…",
                    job["original_scheduled_time"].replace("+00:00", "Z"),
                    job["scheduled_fire_time"].replace("+00:00", "Z"),
                    f"{job['jitter_seconds']:g}s",
                    job["start_deadline"].replace("+00:00", "Z"),
                    len(res.get("queue_snapshot", [])),
                ]
            )

    outcome_rows = []
    for name in ("exec-all", "exec-earliest", "exec-latest"):
        res = bundle["results_by_name"][name]
        for ev in res.get("job_released_events", []):
            outcome_rows.append(
                [
                    name,
                    res["coalesce"],
                    ev["job_id"][:8] + "…",
                    (ev.get("scheduled_start") or "").replace("+00:00", "Z"),
                    ev["outcome"],
                    (ev.get("started_at") or "—").replace("+00:00", "Z") if ev.get("started_at") else "—（未启动）",
                    len(res.get("executions", [])),
                ]
            )

    plan_rows = []
    for name in ("merge-all", "merge-earliest", "merge-latest"):
        res = bundle["results_by_name"][name]
        after = res.get("schedule_after") or {}
        plan_rows.append(
            [
                name,
                res["coalesce"],
                (after.get("last_fire_time") or "—").replace("+00:00", "Z"),
                (after.get("next_fire_time") or "—").replace("+00:00", "Z"),
                after.get("trigger_last_fire_time_state", "—").replace("+00:00", "Z")
                if after.get("trigger_last_fire_time_state")
                else "—",
            ]
        )

    triage_rows = []
    for triage in bundle["canonical_triage"]:
        triage_rows.append(
            [triage["status"], triage["point"], triage["anchor_run"], triage["basis"]]
        )

    matrix_rows = []
    for point in bundle["point_ledger"]:
        matrix_rows.append(
            [
                f"{point['point']} {point['original_time'].replace('+00:00', 'Z')[11:16]}",
                point["all_control"]["release_outcome"] or "—",
                f"{point['earliest_policy']['disposition']}"
                + (f"/{point['earliest_policy']['release_outcome']}" if point["earliest_policy"]["release_outcome"] else ""),
                f"{point['latest_policy']['disposition']}"
                + (f"/{point['latest_policy']['release_outcome']}" if point["latest_policy"]["release_outcome"] else ""),
                point["deadline_state_at_R"],
            ]
        )

    check_rows = [[c["name"], "PASS" if c["ok"] else "FAIL", c["detail"]] for c in bundle["checks"]]
    artifact_rows = [
        [name, meta["sha256"][:16] + "…", f"{meta['bytes']} B"]
        for name, meta in bundle["artifact_hashes"].items()
    ]
    source_rows = [
        [f"{item['path']}:{item['lines']}", item["mechanism"], item["sha256"][:12] + "…"]
        for item in bundle["source_basis"]
    ]

    all_passed = all(c["ok"] for c in bundle["checks"])
    report = f"""# 取证审计报告：APScheduler 恢复后归档作业的触发合并与入队对账

- 案件编号：`{CASE_ID}`（题面 UID `{TASK_UID}`）
- 计划基线：`forensics/PLAN.md`（`plan-v1`，只读取证边界）
- 生成时间（真实墙钟）：`{bundle['generated_at_real_utc']}`
- 被测代码：APScheduler `{bundle['environment']['apscheduler_version']}`，
  可编辑安装自 `{bundle['environment']['apscheduler_file']}`
- 仓库种子提交：`{bundle['environment']['git_head']}`
  （上游基线 `{SOURCE_UPSTREAM_COMMIT[:12]}`）
- 固定恢复时钟 `R`：`2026-12-08T00:00:00Z`；全部时间为 UTC
- 内置不变量自检：**{'全部通过' if all_passed else '存在失败项，见文末'}**（{len(bundle['checks'])} 项）

## 一、审计结论

停机窗口内，归档小时作业 `{SCHEDULE_PREFIX}` 的触发器（`IntervalTrigger(hours=1, start_time=T1)`）
共产生 **三个原时点**：`T1=2026-12-07T21:07:00Z`、`T2=22:07:00Z`、`T3=23:07:00Z`；
恢复时刻 `R=2026-12-08T00:00:00Z` 之后的下一次计划为 `T4=2026-12-08T00:07:00Z`。

- **保留最早（`CoalescePolicy.earliest`）**：恢复循环以持久化的 `next_fire_time=T1`
  为唯一 `fire_times` 种子，枚举到的 `T2/T3` 仅用于推进触发器寻找未来点而被丢弃；
  实际队列中只有 **1 个作业**，其 `Job.original_scheduled_time=T1`，加入确定性抖动
  `+17.5s` 后的可执行时间为 `21:07:17.5Z`，`start_deadline=23:07:17.5Z`。
  该期限在恢复时已过期 52 分 42.5 秒，worker 获取队列时直接判定
  `JobOutcome.missed_start_deadline` 并丢弃——**这个时点入了队，但从未启动，执行未确认**。
- **保留最晚（`CoalescePolicy.latest`，也是本仓 `Schedule.coalesce` 的默认值）**：
  枚举循环用每个到期点覆盖 `fire_times[0]`，最终保留 `T3`；队列中只有 **1 个作业**，
  原时间 `T3=23:07:00Z`，可执行时间 `23:07:17.5Z`，`start_deadline=2026-12-08T01:07:17.5Z`
  在 `R` 之后，作业被 worker 获取并由归档函数真实执行成功（`JobReleased.outcome=success`，
  `started_at=R`）。**真正入队并执行的是 `T3`。**
- **`all` 对照**：三个时点各生成一个作业（原时间 `T1/T2/T3`）。worker 阶段 `T1` 被截止门禁
  丢弃（`missed_start_deadline`，无 `JobAcquired`、`started_at=None`），`T2`、`T3` 依次
  执行成功。这直接证明三次触发真实存在，且“一次因起始期限不能执行”精确落在 `T1`。
- 两种合并策略释放后，调度器的 `next_fire_time` 都回到触发器的下一个**原时间** `T4=00:07:00Z`
  （抖动只作用于作业的可执行时间，不回写计划）；`last_fire_time` 则分别为 `T1`（earliest）
  与 `T3`（latest/all），等于各策略实际保留的 `fire_times[-1]`。

## 二、固定时钟时间线：原时间 vs 抖动后可执行时间 vs 起始期限

抖动被确定性桩固定为 `+17.5s`（复刻上游 `tests/test_schedulers.py::test_jitter` 的
`random.uniform` 桩手法）；`misfire_grace_time=2h`。`start_deadline` 锚定在**抖动后**的
可执行时间上（`_schedulers/async_.py:1029-1034`）。

{md_table(["时点", "触发器原时间 T_k", "抖动", "可执行时间 E_k=T_k+J（Job.scheduled_fire_time）", "起始期限 D_k=E_k+2h（Job.start_deadline）", "R=00:00 时状态"], timeline_rows)}

## 三、机制分阶段与源码依据

合并、抖动、起始期限作用于三个不同阶段，只记最终入队时间会同时丢失被省略时点并误判截止：

{md_table(["源码位置", "机制", "证据文件哈希前缀"], source_rows)}

关键阶段链路（本仓真实代码，未改动）：

1. **到期判定**：`MemoryDataStore.acquire_schedules` 以 `schedule.next_fire_time <= now`
   取到期 schedule（`src/apscheduler/datastores/memory.py:151`）。
2. **枚举与合并**：`_process_schedules` 先放 `fire_times=[schedule.next_fire_time]`
   （`src/apscheduler/_schedulers/async_.py:971`），再反复调用有状态的
   `IntervalTrigger.next()`（`src/apscheduler/triggers/interval.py:73`）枚举后续点，
   直到返回 `None` 或晚于固定时钟 `R` 的 `T4`（`async_.py:987`）。`all` 追加、
   `latest` 覆盖 `fire_times[0]`（`async_.py:992-995`）；`earliest` 无分支，
   种子 `T1` 即保留值。
3. **抖动**：对每个保留的 `fire_time` 计算 `random.uniform(0, max_jitter)` 并
   `fire_time += jitter`（`async_.py:1026-1029`）；作业同时保存 `jitter` 与含抖动的
   `scheduled_fire_time`，`Job.original_scheduled_time` 属性用二者相减还原原时间
   （`src/apscheduler/_structures.py:321`）。
4. **入队**：`Job` 经 `data_store.add_job` 写入 `_jobs_by_id` 并发布 `JobAdded`
   （`src/apscheduler/datastores/memory.py:212`）。本报告队列行来自带快照的
   `ForensicMemoryStore.add_job` 子类，与 `scheduler.get_jobs()` 队列快照一致。
5. **起始期限门禁**：worker `acquire_jobs` 对 `job.start_deadline < now` 的作业直接构造
   `missed_start_deadline` 结果并 `release_job`（`memory.py:253-261`、`301-336`），
   作业不会被获取（无 `JobAcquired`）；`_run_job` 启动前还有一次同样的复核
   （`async_.py:1176-1183`）。
6. **计划回写**：`release_schedules` 把 `ScheduleResult.last_fire_time/next_fire_time`
   写回 schedule 并发布 `ScheduleUpdated`（`memory.py:186-196`）。

## 四、实际队列对账（合并后、worker 介入前）

`merge-*` 三个运行使用 `role=SchedulerRole.scheduler`（只处理 schedule、不跑作业），
因此下表就是恢复合并写入数据存储的**实际队列**；队列作业数与 `JobAdded` 事件数、
`get_jobs()` 快照三者一致（见第六节自检）。

{md_table(["运行", "策略", "队列 Job ID", "原时间（original_scheduled_time）", "入队可执行时间（含抖动）", "jitter", "start_deadline", "get_jobs 队列长度"], queue_rows)}

## 五、worker 结局对账（获取 / 执行 / 截止）

`exec-*` 三个运行使用 `role=SchedulerRole.both`，事件流逐笔记录 `JobAdded →
JobAcquired → JobReleased`。`started_at` 为 APScheduler 在固定时钟下读到的启动时刻；
截止丢弃路径没有 `JobAcquired` 且 `started_at=None`。

{md_table(["运行", "策略", "Job ID", "scheduled_start（含抖动）", "JobReleased.outcome", "started_at（固定时钟）", "归档函数执行次数"], outcome_rows)}

归档函数 `archive_job.archive_hourly_archive` 通过 `current_job` 上下文记录了每次真实执行
对应的原时点；`exec-latest` 记录 1 次（`T3`），`exec-all` 记录 2 次（`T2`、`T3`），
`exec-earliest` 记录 0 次（`T1` 在获取阶段被丢弃）。明细见
`out/evidence-bundle.json` 的 `results_by_name.<运行名>.executions`。

## 六、三个时点的处置矩阵与三类证据台账

矩阵单元格格式为 `策略处置/worker 结局`；`omitted` 表示合并省略（无 Job），
`retained` 表示合并保留（物化为 Job）。

{md_table(["时点（原时间）", "all 对照结局", "earliest 策略", "latest 策略", "起始期限在 R 时"], matrix_rows)}

审计要求的三类时点各有独立依据：

{md_table(["审计状态", "锚定时点", "证据运行", "依据（产物 + 源码契约）"], triage_rows)}

逐时点、逐策略的 Job ID、事件结局与执行记录完整保存在
`out/evidence-bundle.json` 的 `point_ledger` 与 `results_by_name` 各运行记录中；
全量事件在 `out/event-ledger.jsonl`（每行含运行名、序号、固定时钟读数与完整事件字段）。

## 七、下一次计划时间对账

{md_table(["运行", "策略", "Schedule.last_fire_time（回写）", "Schedule.next_fire_time（下一次计划）", "触发器内部枚举状态"], plan_rows)}

六个运行的 `next_fire_time` 均为 `T4=2026-12-08T00:07:00Z`——触发器原时间、不含抖动；
这与“抖动只加在每个 Job 的可执行时间上”的代码路径一致。`earliest` 的 `last_fire_time=T1`
而触发器内部状态已推进到 `T4`，二者分别对应“审计保留的合并点”和“触发器枚举游标”，
取证时不应混为一谈。

## 八、内置不变量自检

{md_table(["检查项", "结果", "明细"], check_rows)}

## 九、复现与证据校验

```sh
# 仓库根目录
.venv/bin/python forensics/reproduce.py
cd forensics
shasum -a 256 -c evidence/MANIFEST.sha256
```

- 脚本幂等：重跑会覆盖 `out/` 与报告，并在写密封记录前自动恢复其可写位。
- 脚本内置断言失败时以退出码 1 结束；控制台打印每项 PASS/FAIL。
- 本报告由脚本依据实跑结果生成；数字与 `out/evidence-bundle.json` 同源。

证据文件哈希（完整清单见 `evidence/MANIFEST.sha256`）：

{md_table(["文件", "SHA-256 前缀", "大小"], artifact_rows)}

## 十、取证结论对审计问题的直接回答

1. **停机间哪几个触发时点**：`T1 21:07`、`T2 22:07`、`T3 23:07`（UTC，2026-12-07），
   由 `all` 对照的三个队列作业与 `IntervalTrigger` 枚举序列双重证明。
2. **哪些被合并**：`earliest` 折叠 `T2/T3`，保留 `T1`；`latest` 折叠 `T1/T2`，保留 `T3`；
   合并省略的时点在对应策略运行中没有 `JobAdded`/队列行，其存在性由 `all` 对照与源码分支背书。
3. **哪一个真的入队**：按批准计划所采用的 `latest`（仓默认）策略，唯一入队作业对应 `T3`
   （Job ID 见第四节），且在固定恢复时钟下成功执行；若改用 `earliest`，入队的是 `T1`，
   但该作业因起始期限 `D1` 已过被 `missed_start_deadline` 丢弃，归档未执行——这正是
   “只看最终队列会误判”的反例。
4. **原时间与可执行时间**：所有作业均同时记录 `original_scheduled_time`（触发器原时间，
   如 `T3=23:07:00Z`）与 `scheduled_fire_time`（加 `+17.5s` 抖动后的可执行时间
   `23:07:17.5Z`），差值即 `Job.jitter`。
5. **下一次计划**：`next_fire_time=T4=2026-12-08T00:07:00Z`，与实际队列/事件流逐笔对账一致。
"""
    return report


async def main() -> int:
    install_fixed_clock(CLOCK)
    original_uniform = random.uniform
    random.uniform = lambda a, b: JITTER_SECONDS  # noqa: E731 - deterministic jitter stub

    results: list[dict] = []
    checks: list[dict] = []

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[check] {'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)

    try:
        scenarios = [
            ("merge-all", CoalescePolicy.all, SchedulerRole.scheduler, 0),
            ("merge-earliest", CoalescePolicy.earliest, SchedulerRole.scheduler, 0),
            ("merge-latest", CoalescePolicy.latest, SchedulerRole.scheduler, 0),
            ("exec-all", CoalescePolicy.all, SchedulerRole.both, 3),
            ("exec-earliest", CoalescePolicy.earliest, SchedulerRole.both, 1),
            ("exec-latest", CoalescePolicy.latest, SchedulerRole.both, 1),
        ]
        for name, policy, role, expected_released in scenarios:
            print(f"[run] {name} (coalesce={policy.name}, role={role.name})", flush=True)
            result = await run_scenario(
                name=name,
                coalesce=policy,
                role=role,
                expected_released=expected_released,
            )
            results.append(result)
            if result.get("error"):
                print(f"  ERROR: {result['error']}", flush=True)
                print(result.get("traceback", ""), flush=True)
            else:
                print(
                    f"  enqueued={len(result.get('enqueued_jobs', []))} "
                    f"released={len(result.get('job_released_events', []))} "
                    f"terminal={result.get('terminal_condition_met')}",
                    flush=True,
                )
    finally:
        random.uniform = original_uniform
        restore_fixed_clock()

    by_name = {result["name"]: result for result in results}

    # --- timeline invariant checks -----------------------------------------
    add_check(
        "timeline_three_points_ordered_before_recovery",
        T1 < T2 < T3 < RECOVERY_CLOCK < T4,
        f"{T1.isoformat()} < {T2.isoformat()} < {T3.isoformat()} < R={RECOVERY_CLOCK.isoformat()} < {T4.isoformat()}",
    )
    add_check(
        "deadline_gate_exactly_t1_expired",
        POINTS[0]["deadline"] < RECOVERY_CLOCK < POINTS[1]["deadline"]
        and RECOVERY_CLOCK < POINTS[2]["deadline"],
        "D1=23:07:17.5Z expired; D2=00:07:17.5Z and D3=01:07:17.5Z open at R",
    )
    add_check(
        "jitter_distinction_original_vs_executable",
        all(p["executable"] - p["original"] == JITTER_DELTA for p in POINTS),
        f"every executable time = original + {JITTER_SECONDS}s deterministic jitter",
    )

    def check_merge_run(name: str, expected_originals: list[datetime], expected_last: datetime) -> None:
        res = by_name.get(name, {})
        jobs = res.get("enqueued_jobs", [])
        after = res.get("schedule_after") or {}
        ok_count = len(jobs) == len(expected_originals)
        add_check(f"{name}_queue_job_count", ok_count, f"jobs={len(jobs)} expected={len(expected_originals)}")
        originals = [job["original_scheduled_time"] for job in jobs]
        expected_iso = [moment.isoformat() for moment in expected_originals]
        add_check(
            f"{name}_retained_original_times",
            originals == expected_iso,
            f"originals={originals} expected={expected_iso}",
        )
        jitter_ok = all(abs(job["jitter_seconds"] - JITTER_SECONDS) < 1e-9 for job in jobs)
        add_check(f"{name}_jitter_recorded", jitter_ok, f"jitter_seconds={[job['jitter_seconds'] for job in jobs]}")
        exec_ok = all(
            job["scheduled_fire_time"]
            == (datetime.fromisoformat(job["original_scheduled_time"]) + JITTER_DELTA).isoformat()
            for job in jobs
        )
        add_check(f"{name}_executable_equals_original_plus_jitter", exec_ok, "scheduled_fire_time == original + jitter")
        deadline_ok = all(
            job["start_deadline"]
            == (datetime.fromisoformat(job["scheduled_fire_time"]) + GRACE_DELTA).isoformat()
            for job in jobs
        )
        add_check(f"{name}_start_deadline_anchored_on_executable", deadline_ok, "start_deadline = scheduled_fire_time + 2h")
        queue_snapshot = res.get("queue_snapshot", [])
        add_check(
            f"{name}_get_jobs_snapshot_matches_add_queue",
            len(queue_snapshot) == len(jobs)
            and {job["id"] for job in queue_snapshot} == {job["id"] for job in jobs},
            f"snapshot={len(queue_snapshot)} enqueued={len(jobs)}",
        )
        add_check(
            f"{name}_next_fire_time_is_T4_original",
            after.get("next_fire_time") == T4.isoformat(),
            f"next={after.get('next_fire_time')} expected={T4.isoformat()}",
        )
        add_check(
            f"{name}_last_fire_time_matches_retained",
            after.get("last_fire_time") == expected_last.isoformat(),
            f"last={after.get('last_fire_time')} expected={expected_last.isoformat()}",
        )
        add_check(
            f"{name}_terminal_condition_and_no_error",
            res.get("terminal_condition_met") is True and not res.get("error"),
            f"terminal={res.get('terminal_condition_met')} error={res.get('error')}",
        )
        added_events = res.get("job_added_events", [])
        add_check(
            f"{name}_jobadded_event_count_matches_queue",
            len(added_events) == len(jobs),
            f"JobAdded={len(added_events)} jobs={len(jobs)}",
        )

    check_merge_run("merge-all", [T1, T2, T3], T3)
    check_merge_run("merge-earliest", [T1], T1)
    check_merge_run("merge-latest", [T3], T3)

    # --- execution / deadline checks ---------------------------------------
    exec_earliest = by_name.get("exec-earliest", {})
    released_earliest = exec_earliest.get("job_released_events", [])
    add_check(
        "exec_earliest_T1_discarded_missed_start_deadline",
        len(released_earliest) == 1
        and released_earliest[0]["outcome"] == "missed_start_deadline"
        and released_earliest[0].get("started_at") is None
        and released_earliest[0].get("scheduled_start") == (T1 + JITTER_DELTA).isoformat()
        and len(exec_earliest.get("job_acquired_events", [])) == 0
        and len(exec_earliest.get("executions", [])) == 0
        and not exec_earliest.get("error"),
        f"released={[(e['outcome'], e.get('started_at')) for e in released_earliest]} "
        f"acquired={len(exec_earliest.get('job_acquired_events', []))} "
        f"executions={len(exec_earliest.get('executions', []))}",
    )

    exec_latest = by_name.get("exec-latest", {})
    released_latest = exec_latest.get("job_released_events", [])
    latest_exec_originals = [item.get("original_scheduled_time") for item in exec_latest.get("executions", [])]
    add_check(
        "exec_latest_T3_runs_success",
        len(released_latest) == 1
        and released_latest[0]["outcome"] == "success"
        and released_latest[0].get("started_at") == RECOVERY_CLOCK.isoformat()
        and released_latest[0].get("scheduled_start") == (T3 + JITTER_DELTA).isoformat()
        and len(exec_latest.get("job_acquired_events", [])) == 1
        and latest_exec_originals == [T3.isoformat()]
        and len(exec_latest.get("queue_remaining_after", [])) == 0
        and not exec_latest.get("error"),
        f"released={[(e['outcome'], e.get('started_at')) for e in released_latest]} "
        f"exec_originals={latest_exec_originals}",
    )

    exec_all = by_name.get("exec-all", {})
    released_all = {ev.get("scheduled_start"): ev for ev in exec_all.get("job_released_events", [])}
    all_exec_originals = sorted(item.get("original_scheduled_time") for item in exec_all.get("executions", []))
    add_check(
        "exec_all_T1_deadline_T2_T3_success",
        len(exec_all.get("job_released_events", [])) == 3
        and released_all.get((T1 + JITTER_DELTA).isoformat(), {}).get("outcome") == "missed_start_deadline"
        and released_all.get((T1 + JITTER_DELTA).isoformat(), {}).get("started_at") is None
        and released_all.get((T2 + JITTER_DELTA).isoformat(), {}).get("outcome") == "success"
        and released_all.get((T3 + JITTER_DELTA).isoformat(), {}).get("outcome") == "success"
        and all(
            ev.get("started_at") == RECOVERY_CLOCK.isoformat()
            for key, ev in released_all.items()
            if key in ((T2 + JITTER_DELTA).isoformat(), (T3 + JITTER_DELTA).isoformat())
        )
        and all_exec_originals == sorted([T2.isoformat(), T3.isoformat()])
        and len(exec_all.get("queue_remaining_after", [])) == 0
        and not exec_all.get("error"),
        f"outcomes={ {k: v['outcome'] for k, v in released_all.items()} } exec={all_exec_originals}",
    )

    for name in ("exec-all", "exec-earliest", "exec-latest"):
        res = by_name.get(name, {})
        add_check(
            f"{name}_terminal_and_no_error",
            res.get("terminal_condition_met") is True and not res.get("error"),
            f"terminal={res.get('terminal_condition_met')} error={res.get('error')}",
        )

    point_ledger = build_point_ledger(by_name)

    # Anchor triage records (the three audit statuses, each with concrete ids).
    merge_earliest = by_name["merge-earliest"]
    merge_latest = by_name["merge-latest"]
    exec_earliest_res = by_name["exec-earliest"]
    exec_latest_res = by_name["exec-latest"]
    t1_job_earliest = merge_earliest["enqueued_jobs"][0]
    t3_job_latest = merge_latest["enqueued_jobs"][0]
    t1_release = released_earliest[0] if released_earliest else {}
    t3_release = released_latest[0] if released_latest else {}
    t2_all_job = next(job for job in by_name["merge-all"]["enqueued_jobs"] if job["original_scheduled_time"] == T2.isoformat())

    canonical_triage = [
        {
            "status": "未确认（起始期限阻断）",
            "point": f"T1 {T1.isoformat().replace('+00:00', 'Z')}",
            "anchor_run": "exec-earliest（并见 exec-all）",
            "basis": (
                f"earliest 策略保留的作业 {t1_job_earliest['id']}（原时间 T1，"
                f"可执行 {t1_job_earliest['scheduled_fire_time']}，start_deadline "
                f"{t1_job_earliest['start_deadline']}）在 R={RECOVERY_CLOCK.isoformat()} 时已过期；"
                f"事件 {t1_release.get('type')}({t1_release.get('job_id', '')[:8]}) "
                f"outcome=missed_start_deadline、started_at=None、无 JobAcquired；"
                f"依据 src/apscheduler/datastores/memory.py:253-261 的截止丢弃分支与 "
                f"src/apscheduler/_enums.py:67-70 的结局定义；归档函数零执行。"
            ),
        },
        {
            "status": "合并省略",
            "point": f"T2 {T2.isoformat().replace('+00:00', 'Z')}",
            "anchor_run": "merge-earliest 与 merge-latest（并由 merge-all 对照证实）",
            "basis": (
                f"恢复枚举确实算出 T2：all 对照队列中存在作业 {t2_all_job['id']}"
                f"（original_scheduled_time={T2.isoformat()}）；但 earliest 运行队列仅含 T1 作业、"
                f"latest 运行队列仅含 T3 作业，二者均无 T2 的 JobAdded；"
                f"依据 src/apscheduler/_schedulers/async_.py:992-995 的合并分支"
                f"（all 追加 / latest 覆盖；earliest 无保留分支、种子 fire_times[0]=T1）。"
            ),
        },
        {
            "status": "合并保留",
            "point": f"T3 {T3.isoformat().replace('+00:00', 'Z')}",
            "anchor_run": "merge-latest + exec-latest（批准计划采用仓默认 latest）",
            "basis": (
                f"latest 策略把 fire_times[0] 最终覆盖为 T3，队列作业 {t3_job_latest['id']} 的 "
                f"original_scheduled_time={t3_job_latest['original_scheduled_time']}、"
                f"scheduled_fire_time（含 +{JITTER_SECONDS:g}s 抖动）="
                f"{t3_job_latest['scheduled_fire_time']}、start_deadline="
                f"{t3_job_latest['start_deadline']} 晚于 R；JobReleased "
                f"{t3_release.get('job_id', '')[:8]} outcome=success、started_at="
                f"{t3_release.get('started_at')}；归档函数执行记录原时点=T3。"
            ),
        },
    ]

    try:
        git_head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=WORKSPACE_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        git_subject = subprocess.run(
            ["git", "log", "-1", "--format=%s"],
            cwd=WORKSPACE_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except Exception:  # pragma: no cover
        git_head = "unknown"
        git_subject = "unknown"

    source_basis = []
    for item in SOURCE_BASIS:
        source_path = WORKSPACE_ROOT / item["path"]
        source_basis.append(
            {
                **item,
                "exists": source_path.exists(),
                "sha256": sha256_file(source_path) if source_path.exists() else None,
            }
        )

    bundle = {
        "case_id": CASE_ID,
        "task_uid": TASK_UID,
        "plan_ref": PLAN_REF,
        "generated_at_real_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "apscheduler_version": importlib.metadata.version("apscheduler"),
            "apscheduler_file": apscheduler.__file__,
            "git_head": git_head,
            "git_subject": git_subject,
            "upstream_source_commit": SOURCE_UPSTREAM_COMMIT,
        },
        "fixed_clock": {
            "recovery_R": RECOVERY_CLOCK.isoformat(),
            "mechanism": "patched datetime.now in apscheduler._schedulers.async_, "
            "apscheduler.datastores.memory, apscheduler._structures via forensics/fixed_clock.py",
            "jitter_stub_seconds": JITTER_SECONDS,
            "misfire_grace_seconds": GRACE_DELTA.total_seconds(),
            "max_jitter_seconds": MAX_JITTER_DELTA.total_seconds(),
        },
        "timeline": [
            {
                "key": p["key"],
                "label": p["label"],
                "original_time": p["original_iso"],
                "jitter_seconds": JITTER_SECONDS,
                "executable_time": p["executable_iso"],
                "start_deadline": p["deadline_iso"],
                "deadline_expired_at_R": p["deadline"] < RECOVERY_CLOCK,
            }
            for p in POINTS
        ]
        + [
            {
                "key": "T4",
                "label": "恢复后下一次计划",
                "original_time": T4.isoformat(),
                "jitter_seconds": 0,
                "executable_time": T4.isoformat(),
                "start_deadline": None,
                "deadline_expired_at_R": False,
            }
        ],
        "source_basis": source_basis,
        "checks": checks,
        "point_ledger": point_ledger,
        "canonical_triage": canonical_triage,
        "results_by_name": by_name,
    }

    # --- write event ledger -------------------------------------------------
    ledger_path = OUT_DIR / "event-ledger.jsonl"
    with ledger_path.open("w", encoding="utf-8") as handle:
        for result in results:
            for entry in result.get("events", []):
                handle.write(json.dumps({"run": result["name"], **entry}, ensure_ascii=False) + "\n")

    # --- write evidence bundle ----------------------------------------------
    bundle_path = OUT_DIR / "evidence-bundle.json"
    with bundle_path.open("w", encoding="utf-8") as handle:
        json.dump(bundle, handle, ensure_ascii=False, indent=2, default=str)
        handle.write("\n")

    # --- write generated report ---------------------------------------------
    # The bundle is already final on disk and is never rewritten, so hashes
    # computed here describe the exact bytes the manifest/record will seal.
    report_path = FORENSICS_DIR / "AUDIT_REPORT.md"
    report_artifact_files = {
        "PLAN.md": FORENSICS_DIR / "PLAN.md",
        "README.md": FORENSICS_DIR / "README.md",
        "reproduce.py": FORENSICS_DIR / "reproduce.py",
        "fixed_clock.py": FORENSICS_DIR / "fixed_clock.py",
        "archive_job.py": FORENSICS_DIR / "archive_job.py",
        "out/evidence-bundle.json": bundle_path,
        "out/event-ledger.jsonl": ledger_path,
    }
    bundle["artifact_hashes"] = {
        name: {"sha256": sha256_file(path), "bytes": path.stat().st_size}
        for name, path in report_artifact_files.items()
        if path.exists()
    }
    report_path.write_text(render_report(bundle), encoding="utf-8")

    # --- sealed forensic record --------------------------------------------
    record_path = EVIDENCE_DIR / "forensic-record-57437.json"
    if record_path.exists():
        os.chmod(record_path, 0o644)
    sealed_artifact_names = [
        "PLAN.md",
        "README.md",
        "AUDIT_REPORT.md",
        "reproduce.py",
        "fixed_clock.py",
        "archive_job.py",
        "out/evidence-bundle.json",
        "out/event-ledger.jsonl",
    ]
    record_artifact_sha256 = {
        name: sha256_file(FORENSICS_DIR / name)
        for name in sealed_artifact_names
        if (FORENSICS_DIR / name).exists()
    }
    record = {
        "record_type": "read_only_forensic_evidence",
        "case_id": CASE_ID,
        "task_uid": TASK_UID,
        "plan_ref": PLAN_REF,
        "report_path": "forensics/AUDIT_REPORT.md",
        "sealed_at_real_utc": datetime.now(UTC).isoformat(),
        "fixed_clock_R": RECOVERY_CLOCK.isoformat(),
        "policy_comparison": {
            "earliest_retained": T1.isoformat(),
            "latest_retained": T3.isoformat(),
            "next_fire_time": T4.isoformat(),
            "blocked_point": "T1",
            "blocked_reason": "start_deadline D1 expired before R -> missed_start_deadline",
        },
        "checks_passed": all(check["ok"] for check in checks),
        "checks_total": len(checks),
        "point_ledger": point_ledger,
        "canonical_triage": canonical_triage,
        "source_sha256": {item["path"]: item["sha256"] for item in source_basis},
        "artifact_sha256": record_artifact_sha256,
        "manifest": "forensics/evidence/MANIFEST.sha256",
        "event_ledger": "forensics/out/event-ledger.jsonl",
        "evidence_bundle": "forensics/out/evidence-bundle.json",
    }
    record_path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # --- SHA-256 manifest (paths relative to forensics/) --------------------
    manifest_entries = [
        "PLAN.md",
        "README.md",
        "AUDIT_REPORT.md",
        "reproduce.py",
        "fixed_clock.py",
        "archive_job.py",
        "out/evidence-bundle.json",
        "out/event-ledger.jsonl",
        "evidence/forensic-record-57437.json",
    ]
    manifest_lines = []
    for relative in manifest_entries:
        path = FORENSICS_DIR / relative
        manifest_lines.append(f"{sha256_file(path)}  {relative}")
    manifest_path = EVIDENCE_DIR / "MANIFEST.sha256"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    print("\n=== artifacts ===", flush=True)
    for path in [report_path, bundle_path, ledger_path, record_path, manifest_path]:
        print(f"  wrote {path.relative_to(WORKSPACE_ROOT)} ({path.stat().st_size} bytes)", flush=True)

    failed = [check for check in checks if not check["ok"]]
    scenario_errors = [r["name"] for r in results if r.get("error") or not r.get("terminal_condition_met")]
    if failed or scenario_errors:
        print(f"\nRESULT: FAIL ({len(failed)} failed checks; scenario issues: {scenario_errors})", flush=True)
        return 1
    print(f"\nRESULT: PASS — all {len(checks)} invariant checks succeeded across {len(results)} runs", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(anyio.run(main))
