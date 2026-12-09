"""Durable business job table and Redis inventory for the T27 drill.

The job table is the scenario's "作业表": an atomic Lua commit makes a
business number take effect exactly once even when the same message is
redelivered from the old Redis after its lease expired, or when both Redis
sides processed the same dual-written job.
"""
from __future__ import annotations

import json
import time
from typing import Any

import redis

# Atomic idempotent commit: the first successful committer records the job as
# done and appends exactly one effect row. A later commit for the same biz id
# sees state=done and reports ``already`` without appending another row.
COMMIT_EFFECT = """
local existing = redis.call('HGET', KEYS[1], ARGV[1])
if existing then
  local ok, decoded = pcall(cjson.decode, existing)
  if ok and type(decoded) == 'table' and decoded['state'] == 'done' then
    return 'already'
  end
end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
redis.call('RPUSH', KEYS[2], ARGV[3])
return 'committed'
"""

# Mark a business number as exhausted/failed after its retry budget. Never
# overwrites a done record.
RECORD_FAILURE = """
local existing = redis.call('HGET', KEYS[1], ARGV[1])
if existing then
  local ok, decoded = pcall(cjson.decode, existing)
  if ok and type(decoded) == 'table' and decoded['state'] == 'done' then
    return 'done'
  end
end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
return 'failed'
"""

# Bump the per-(business, side) delivery attempt counter.
INCR_ATTEMPT = """
return redis.call('HINCRBY', KEYS[1], ARGV[1], 1)
"""


def make_redis(url: str) -> redis.Redis:
    return redis.Redis.from_url(
        url, socket_timeout=6, socket_connect_timeout=4,
        health_check_interval=5, decode_responses=False,
    )


def _b(value: bytes | str | None) -> str | None:
    if value is None:
        return None
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


class JobLedger:
    def __init__(self, client: redis.Redis, cfg) -> None:
        self.client = client
        self.cfg = cfg
        self._commit = client.register_script(COMMIT_EFFECT)
        self._fail = client.register_script(RECORD_FAILURE)
        self._attempt = client.register_script(INCR_ATTEMPT)

    def next_attempt(self, biz_id: str, side: str) -> int:
        field = f"{biz_id}:{side}"
        return int(self._attempt(keys=[self.cfg.attempts_hash], args=[field]))

    def commit_effect(self, biz_id: str, side: str, owner: str,
                      kind: str) -> str:
        effect = {
            "biz_id": biz_id,
            "side": side,
            "owner": owner,
            "kind": kind,
            "committed_at": time.time(),
        }
        job = {
            "state": "done",
            "biz_id": biz_id,
            "committed_side": side,
            "committed_owner": owner,
            "kind": kind,
            "committed_at": effect["committed_at"],
        }
        result = self._commit(
            keys=[self.cfg.jobs_hash, self.cfg.effects_list],
            args=[biz_id, json.dumps(job, ensure_ascii=False),
                  json.dumps(effect, ensure_ascii=False)],
        )
        return _b(result) or "committed"

    def record_failure(self, biz_id: str, side: str, owner: str,
                       kind: str, attempts: int, reason: str) -> str:
        job = {
            "state": "failed",
            "biz_id": biz_id,
            "failed_side": side,
            "failed_owner": owner,
            "kind": kind,
            "attempts": attempts,
            "reason": reason,
            "recorded_at": time.time(),
        }
        result = self._fail(
            keys=[self.cfg.jobs_hash],
            args=[biz_id, json.dumps(job, ensure_ascii=False)],
        )
        return _b(result) or "failed"

    def jobs(self) -> dict[str, dict[str, Any]]:
        raw = self.client.hgetall(self.cfg.jobs_hash)
        out: dict[str, dict[str, Any]] = {}
        for field, value in raw.items():
            try:
                out[_b(field)] = json.loads(_b(value))
            except (ValueError, TypeError):
                out[_b(field)] = {"state": "unreadable"}
        return out

    def effects(self) -> list[dict[str, Any]]:
        rows = self.client.lrange(self.cfg.effects_list, 0, -1)
        out = []
        for row in rows:
            try:
                out.append(json.loads(_b(row)))
            except (ValueError, TypeError):
                continue
        return out

    def counts(self) -> dict[str, int]:
        return {
            "jobs": self.client.hlen(self.cfg.jobs_hash),
            "effects": self.client.llen(self.cfg.effects_list),
            "attempt_fields": self.client.hlen(self.cfg.attempts_hash),
        }


PRIORITY_SUFFIXES = ("", "\x06\x163", "\x06\x166", "\x06\x169")
WAKE_SUFFIX = "\x06\x16wake"


def queue_depth(client: redis.Redis, queue: str) -> int:
    """Ready messages across the base and priority-encoded queue keys."""
    total = 0
    for suffix in PRIORITY_SUFFIXES:
        total += int(client.llen(queue + suffix))
    return total


def unacked_inventory(client: redis.Redis, unacked_key: str,
                      index_key: str) -> dict[str, Any]:
    """Snapshot the retention (unacked) table: tags, lease scores and the
    business id/kind carried by each retained record."""
    index = client.zrange(index_key, 0, -1, withscores=True)
    tags: list[dict[str, Any]] = []
    for member, score in index:
        tag = _b(member)
        record = client.hget(unacked_key, tag)
        biz_id = kind = None
        if record:
            try:
                envelope, _ex, _rk = json.loads(_b(record))
                headers = envelope.get("headers") or {}
                biz_id = headers.get("biz_id")
                kind = headers.get("kind")
            except (ValueError, TypeError):
                pass
        tags.append({"tag": tag, "score": float(score),
                     "biz_id": biz_id, "kind": kind,
                     "record_present": bool(record)})
    return {"unacked_count": len(tags), "tags": tags}


def broker_snapshot(client: redis.Redis, cfg, side: str,
                    queue: str) -> dict[str, Any]:
    info = client.info("server")
    return {
        "ts": time.time(),
        "side": side,
        "host": info.get("tcp_host") or info.get("run_id"),
        "redis_version": info.get("redis_version"),
        "queue": queue,
        "ready_depth": queue_depth(client, queue),
        "wake_tokens": int(client.llen(queue + WAKE_SUFFIX)),
        "unacked": unacked_inventory(
            client, cfg.unacked_key, cfg.unacked_index_key),
    }
