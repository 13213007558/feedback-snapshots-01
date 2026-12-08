"""Redis key layout, event log and Celery result-meta decoding."""
from __future__ import annotations

import json
import time
from typing import Any

TASK_META_PREFIX = "celery-task-meta-"
TERMINAL_STATES = {"SUCCESS", "FAILURE", "REVOKED"}


# ---- key builders -------------------------------------------------------

def meta_key(task_id: str) -> str:
    return f"{TASK_META_PREFIX}{task_id}"


def manifest_key(run_id: str) -> str:
    return f"mig:manifest:{run_id}"


def gate_key(run_id: str) -> str:
    return f"mig:gate:{run_id}"


def route_pin_key(run_id: str, task_id: str) -> str:
    return f"mig:routepin:{run_id}:{task_id}"


def drop_trigger_key(run_id: str, task_id: str) -> str:
    return f"mig:droptrigger:{run_id}:{task_id}"


def route_counts_key(run_id: str) -> str:
    return f"mig:routecounts:{run_id}"


def member_hash_key(run_id: str, task_id: str) -> str:
    return f"mig:member:{run_id}:{task_id}"


def execs_hash_key(run_id: str) -> str:
    return f"mig:execs:{run_id}"


def events_key(run_id: str) -> str:
    return f"mig:events:{run_id}"


def decision_key(run_id: str, gid: str) -> str:
    return f"mig:decision:{run_id}:{gid}"


def dispatched_key(run_id: str, gid: str) -> str:
    return f"mig:dispatched:{run_id}:{gid}"


def summary_runs_key(run_id: str, gid: str) -> str:
    return f"mig:summary-runs:{run_id}:{gid}"


def summary_exec_guard_key(run_id: str, gid: str) -> str:
    return f"mig:summary-exec:{run_id}:{gid}"


def outcome_key(run_id: str, gid: str) -> str:
    return f"mig:outcome:{run_id}:{gid}"


def outputs_key(run_id: str) -> str:
    return f"mig:outputs:{run_id}"


def timeline_done_key(run_id: str) -> str:
    return f"mig:timeline-done:{run_id}"


def stop_key(run_id: str) -> str:
    return f"mig:stop:{run_id}"


def heartbeat_key(run_id: str, who: str) -> str:
    return f"mig:hb:{run_id}:{who}"


def metrics_key(run_id: str) -> str:
    return f"mig:metrics:{run_id}"


# ---- event log ----------------------------------------------------------

def emit_event(client, run_id: str, event: str, **fields: Any) -> dict:
    record = {"ts": round(time.time(), 6), "event": event, **fields}
    payload = json.dumps(record, ensure_ascii=False, sort_keys=True)
    try:
        client.rpush(events_key(run_id), payload)
        client.ltrim(events_key(run_id), -4000, -1)
    except Exception:
        pass
    return record


def read_events(client, run_id: str) -> list[dict]:
    raw = client.lrange(events_key(run_id), 0, -1) or []
    events = []
    for item in raw:
        if isinstance(item, bytes):
            item = item.decode("utf-8", "replace")
        try:
            events.append(json.loads(item))
        except json.JSONDecodeError:
            continue
    return events


# ---- Celery result meta -------------------------------------------------

def parse_meta(raw: bytes | str | None) -> dict | None:
    """Decode the JSON meta document Celery's Redis backend stores."""
    if raw is None:
        return None
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    try:
        meta = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    return meta if isinstance(meta, dict) else None


def is_terminal(meta: dict | None) -> bool:
    return bool(meta and meta.get("status") in TERMINAL_STATES)


def extract_error(meta: dict | None, fallback_tid: str | None = None) -> dict:
    """Pull the corresponding error (type/message) out of a FAILURE meta."""
    result = (meta or {}).get("result")
    if isinstance(result, dict):
        exc_type = result.get("exc_type") or result.get("type") or "ChordError"
        message = result.get("exc_message")
        if isinstance(message, (list, tuple)):
            message = " ".join(str(part) for part in message)
        if message is None:
            args = result.get("args")
            if isinstance(args, (list, tuple)):
                message = " ".join(str(part) for part in args)
            else:
                message = result.get("message") or str(result)
        module = result.get("exc_module") or result.get("exc_module_name")
        return {"tid": fallback_tid, "exc_type": str(exc_type),
                "exc_message": str(message), "exc_module": module}
    if isinstance(result, str):
        return {"tid": fallback_tid, "exc_type": "TaskFailure",
                "exc_message": result, "exc_module": None}
    return {"tid": fallback_tid, "exc_type": "TaskFailure",
            "exc_message": f"task failed: {result!r}", "exc_module": None}


def decode_stored_value(meta: dict | None) -> Any:
    """Return the member's real return value from its result receipt."""
    if not meta:
        return None
    result = meta.get("result")
    if isinstance(result, dict) and ("exc_type" in result or "exc_message" in result):
        return None
    return result
