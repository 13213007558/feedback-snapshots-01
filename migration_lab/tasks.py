"""Real Celery tasks: 256 shard members plus the once-only summary."""
from __future__ import annotations

import json
import logging
import os
import time
import uuid

from migration_lab import store as S
from migration_lab.celery_app import app
from migration_lab.endpoints import load_run_env

logger = logging.getLogger("migration_lab.tasks")


@app.task(name="miglab.member", bind=True, max_retries=0,
          default_retry_delay=0)
def member_task(self, value, group_id, index, work_ms=20, fail=False,
                marker=None):
    """One shard subtask. Returns its shard value; the bad member raises."""
    env = load_run_env()
    coord = env.coord.client()
    tid = self.request.id
    try:
        attempt = coord.hincrby(S.execs_hash_key(env.run_id), tid, 1)
        S.emit_event(coord, env.run_id, "member-exec",
                     tid=tid, group=group_id, index=index, attempt=int(attempt))
    except Exception:
        logger.exception("execution accounting failed for %s", tid)

    if work_ms:
        time.sleep(max(0, int(work_ms)) / 1000.0)

    if fail:
        raise ValueError(marker or f"injected failure at {tid}")
    return value


@app.task(name="miglab.aggregate_summary", bind=False, max_retries=0)
def aggregate_summary(decision):
    """Produce the group summary.

    For an ``ok`` decision this returns the complete aggregation (stored as a
    normal Celery SUCCESS result and appended to the shared output ledger).
    For an ``error`` decision it records the error receipt and raises the
    member's corresponding error so Celery stores a FAILURE result; no
    success output is ever written for the failed group.
    """
    env = load_run_env()
    coord = env.coord.client()
    rid = decision["run_id"]
    gid = decision["gid"]
    runs = int(coord.incr(S.summary_runs_key(rid, gid)))
    guard_token = uuid.uuid4().hex
    won_guard = coord.set(S.summary_exec_guard_key(rid, gid), guard_token, nx=True)

    line = json.dumps(decision, ensure_ascii=False, sort_keys=True)
    try:
        env.run_dir.mkdir(parents=True, exist_ok=True)
        with open(env.run_dir / "summaries.jsonl", "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        logger.exception("failed to append summaries.jsonl")
    try:
        coord.rpush(S.outputs_key(rid), line)
    except Exception:
        logger.exception("failed to push summary output")

    if not won_guard:
        S.emit_event(coord, rid, "summary-duplicate-execution", gid=gid, runs=runs)
        return {"duplicate": True, "gid": gid, "runs": runs}

    if decision.get("status") == "error":
        error = decision.get("error") or {}
        coord.hset(S.outcome_key(rid, gid), mapping={
            "status": "error",
            "error": json.dumps(error, ensure_ascii=False),
            "at": f"{time.time():.6f}",
            "runs": runs,
        })
        S.emit_event(coord, rid, "summary-error-output", gid=gid,
                     tid=error.get("tid"), exc_type=error.get("exc_type"))
        message = (f"{error.get('exc_type', 'ChordError')}: "
                   f"{error.get('exc_message', 'group failed')} "
                   f"(member {error.get('tid')})")
        raise ValueError(message)

    summary = {
        "run_id": rid,
        "gid": gid,
        "status": "ok",
        "count": len(decision.get("values", [])),
        "total": decision.get("total"),
        "values": decision.get("values", []),
        "produced_at": round(time.time(), 6),
        "task_runs": runs,
    }
    coord.hset(S.outcome_key(rid, gid), mapping={
        "status": "ok",
        "summary": json.dumps(summary, ensure_ascii=False, sort_keys=True),
        "at": f"{time.time():.6f}",
        "runs": runs,
    })
    S.emit_event(coord, rid, "summary-ok-output", gid=gid,
                  total=summary["total"], count=summary["count"])
    return summary
