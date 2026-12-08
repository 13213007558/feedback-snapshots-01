"""Cross-generation chord completion via real member receipts.

Why this exists
---------------
Celery's Redis chord state (the ``.j`` result zset/list, ``.d`` member
dedup set, ``.s`` size and ``.c`` dispatch claim under
``celery-taskset-meta-<gid>``) is *per result-backend instance*.  When a
batch straddles a cutover, each Redis generation only sees its own subset
of parts:

* waiting on either side's counter never reaches the full group -> summary
  stalls ("汇总一直不出");
* adding the two counters counts part-return *events*, and a retried member
  that lands on the other generation is a new member there -> the summed
  count reaches the size early with missing/duplicate results;
* duplicate triggers (lost reply -> retry, unlock redelivery) can dispatch
  the body more than once ("先发一次，重试又发一次").

This reconciler instead holds the authoritative manifest of the group's
real member ids, reads each member's terminal ``celery-task-meta-<tid>``
receipt on **both** Redis generations, completes only when every real
member is terminal, and wins a permanent ``SET NX`` decision ledger per
group before dispatching the summary exactly once.  A continuous aligner
copies missing/divergent result keys so both ends converge to the same
keys and terminal states.
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Callable

from migration_lab import store as S
from migration_lab.plan import Plan, summary_task_id
from migration_lab.endpoints import RunEnv

logger = logging.getLogger("migration_lab.coordinator")

DispatchFn = Callable[[dict], None]


class Reconciler:
    def __init__(self, env: RunEnv, dispatcher: DispatchFn | None = None,
                 logger_obj=None):
        self.env = env
        self.run_id = env.run_id
        self.old = env.old.client()
        self.new = env.new.client()
        self.coord = env.coord.client()
        self._dispatcher = dispatcher
        self.log = logger_obj or (lambda message: logger.info(message))
        self._scan_ms_max = 0.0
        self.cycles = 0

    # ------------------------------------------------------------------ plan
    def load_plan(self) -> Plan:
        raw = self.coord.get(S.manifest_key(self.run_id))
        plan = Plan.from_json(raw)
        if plan is None:
            raise RuntimeError(f"manifest missing at {S.manifest_key(self.run_id)}")
        return plan

    # ------------------------------------------------------------- receipts
    def _read_receipts(self, group) -> list[dict]:
        """Pipeline GET every member key on both generations."""
        old_pipe = self.old.pipeline()
        new_pipe = self.new.pipeline()
        for member in group.members:
            key = S.meta_key(member.tid)
            old_pipe.get(key)
            new_pipe.get(key)
        old_raws = old_pipe.execute()
        new_raws = new_pipe.execute()

        receipts = []
        for member, old_raw, new_raw in zip(group.members, old_raws, new_raws):
            old_meta = S.parse_meta(old_raw)
            new_meta = S.parse_meta(new_raw)
            meta = new_meta or old_meta
            member_hash = self.coord.hgetall(S.member_hash_key(self.run_id, member.tid))
            stored_at = 0.0
            if member_hash:
                value = member_hash.get(b"stored_at") or member_hash.get("stored_at")
                if value is not None:
                    try:
                        stored_at = float(value)
                    except (TypeError, ValueError):
                        stored_at = 0.0
            receipts.append({
                "tid": member.tid,
                "index": member.index,
                "planned_value": member.value,
                "state_old": (old_meta or {}).get("status"),
                "state_new": (new_meta or {}).get("status"),
                "state": (meta or {}).get("status"),
                "value": S.decode_stored_value(meta),
                "error": S.extract_error(meta, member.tid)
                if (meta or {}).get("status") == "FAILURE" else None,
                "stored_at": stored_at,
                "present_old": old_raw is not None,
                "present_new": new_raw is not None,
            })
        return receipts

    # ------------------------------------------------------------ reconcile
    def reconcile_group(self, gid: str, trigger: str = "poll") -> dict:
        plan = self.load_plan()
        group = plan.group(gid)
        started = time.perf_counter()
        receipts = self._read_receipts(group)
        scan_ms = (time.perf_counter() - started) * 1000.0
        self._scan_ms_max = max(self._scan_ms_max, scan_ms)

        pending = [r for r in receipts if not S.is_terminal(
            {"status": r["state"]})]
        if pending:
            return {"gid": gid, "ready": False, "pending": len(pending),
                    "scan_ms": round(scan_ms, 3), "trigger": trigger}

        last_terminal_at = max((r["stored_at"] for r in receipts), default=0.0)
        failed = next((r for r in receipts if r["state"] == "FAILURE"), None)
        decided_at = time.time()

        if failed is not None:
            error = failed["error"] or {"tid": failed["tid"],
                                         "exc_type": "TaskFailure",
                                         "exc_message": f"member {failed['tid']} failed"}
            decision = {
                "run_id": self.run_id,
                "gid": gid,
                "kind": "error",
                "status": "error",
                "error": error,
                "receipts": [self._compact_receipt(r) for r in receipts],
                "last_terminal_at": round(last_terminal_at, 6),
                "decided_at": round(decided_at, 6),
                "scan_ms": round(scan_ms, 3),
                "trigger": trigger,
            }
        else:
            values = [r["value"] if r["value"] is not None else r["planned_value"]
                      for r in receipts]
            total = sum(values)
            decision = {
                "run_id": self.run_id,
                "gid": gid,
                "kind": "ok",
                "status": "ok",
                "values": values,
                "total": total,
                "expected_total": group.expected_total,
                "complete": len(receipts) == len(group.members)
                           and all(r["state"] == "SUCCESS" for r in receipts),
                "receipts": [self._compact_receipt(r) for r in receipts],
                "last_terminal_at": round(last_terminal_at, 6),
                "decided_at": round(decided_at, 6),
                "extra_wait_ms": round((decided_at - last_terminal_at) * 1000, 3)
                if last_terminal_at else None,
                "scan_ms": round(scan_ms, 3),
                "trigger": trigger,
            }

        payload = json.dumps(decision, ensure_ascii=False, sort_keys=True)
        decision_key = S.decision_key(self.run_id, gid)
        won = self.coord.set(decision_key, payload, nx=True)

        if won:
            S.emit_event(self.coord, self.run_id, "decision-claimed",
                         gid=gid, status=decision["status"], trigger=trigger,
                         members=len(receipts), scan_ms=round(scan_ms, 3),
                         extra_wait_ms=decision.get("extra_wait_ms"))
            self._ensure_dispatched(decision)
            return {"gid": gid, "ready": True, "claimed": True,
                    "status": decision["status"], "decision": decision}

        existing = self.coord.get(decision_key)
        try:
            existing_decision = json.loads(existing) if existing else decision
        except (json.JSONDecodeError, TypeError):
            existing_decision = decision
        # Recovery path: the claim survived but a previous publish did not.
        self._ensure_dispatched(existing_decision)
        return {"gid": gid, "ready": True, "claimed": False,
                "status": existing_decision.get("status"),
                "decision": existing_decision}

    @staticmethod
    def _compact_receipt(receipt: dict) -> dict:
        return {
            "tid": receipt["tid"],
            "index": receipt["index"],
            "state": receipt["state"],
            "state_old": receipt["state_old"],
            "state_new": receipt["state_new"],
            "present_old": receipt["present_old"],
            "present_new": receipt["present_new"],
        }

    def _ensure_dispatched(self, decision: dict) -> None:
        gid = decision["gid"]
        dispatch_guard = S.dispatched_key(self.run_id, gid)
        token = uuid.uuid4().hex
        if not self.coord.set(dispatch_guard, token, nx=True):
            return  # another reconciler/process already published
        try:
            self._publish_summary(decision)
            S.emit_event(self.coord, self.run_id, "summary-dispatched",
                         gid=gid, status=decision["status"],
                         task_id=summary_task_id(gid))
        except Exception:
            # Allow a later scan to retry the publish.
            self.coord.delete(dispatch_guard)
            logger.exception("summary dispatch failed for %s", gid)
            raise

    def _publish_summary(self, decision: dict) -> None:
        if self._dispatcher is not None:
            self._dispatcher(decision)
            return
        # Lazy import so pure-logic tests never need a Celery app.
        from migration_lab.celery_app import app

        app.send_task(
            "miglab.aggregate_summary",
            args=[decision],
            task_id=summary_task_id(decision["gid"]),
        )

    def reconcile_all(self, trigger: str = "poll") -> list[dict]:
        # The standalone reconciler can start a fraction of a second before
        # the producer publishes the manifest; treat that as "nothing to do
        # yet" instead of logging a traceback every poll cycle.
        if not self.coord.exists(S.manifest_key(self.run_id)):
            return []
        plan = self.load_plan()
        results = []
        for group in plan.groups:
            try:
                if self.coord.exists(S.decision_key(self.run_id, group.gid)):
                    # Still drive dispatch recovery if the publish guard is
                    # missing; cheap existence check keeps steady state quiet.
                    if not self.coord.exists(S.dispatched_key(self.run_id, group.gid)):
                        raw = self.coord.get(S.decision_key(self.run_id, group.gid))
                        if raw:
                            self._ensure_dispatched(json.loads(raw))
                    continue
                results.append(self.reconcile_group(group.gid, trigger=trigger))
            except Exception:
                logger.exception("reconcile failed for group %s", group.gid)
        return results

    # ------------------------------------------------------------- alignment
    def align_all(self) -> dict:
        """Make both generations hold byte-identical result keys/states."""
        plan = self.load_plan()
        tids = [m.tid for g in plan.groups for m in g.members]
        tids.extend(summary_task_id(g.gid) for g in plan.groups)

        stats = {"checked": 0, "identical": 0, "copied_to_old": 0,
                 "copied_to_new": 0, "diverged_repaired": 0, "missing": []}
        for tid in tids:
            key = S.meta_key(tid)
            old_raw = self.old.get(key)
            new_raw = self.new.get(key)
            stats["checked"] += 1
            if old_raw is None and new_raw is not None:
                ttl = self.new.ttl(key)
                self._copy(self.old, key, new_raw, ttl)
                stats["copied_to_old"] += 1
            elif new_raw is None and old_raw is not None:
                ttl = self.old.ttl(key)
                self._copy(self.new, key, old_raw, ttl)
                stats["copied_to_new"] += 1
            elif old_raw is None and new_raw is None:
                stats["missing"].append(tid)
            elif old_raw == new_raw:
                stats["identical"] += 1
            else:
                old_meta = S.parse_meta(old_raw)
                new_meta = S.parse_meta(new_raw)
                old_date = str((old_meta or {}).get("date_done") or "")
                new_date = str((new_meta or {}).get("date_done") or "")
                if new_date >= old_date:
                    self._copy(self.old, key, new_raw, self.new.ttl(key))
                else:
                    self._copy(self.new, key, old_raw, self.old.ttl(key))
                stats["diverged_repaired"] += 1
        return stats

    @staticmethod
    def _copy(target_client, key: str, raw: bytes, ttl: int | None) -> None:
        if ttl and ttl > 0:
            target_client.set(key, raw, ex=ttl)
        else:
            target_client.set(key, raw)

    # ----------------------------------------------------------------- loop
    def run_loop(self, interval: float = 0.02, align_interval: float = 0.20,
                 max_seconds: float | None = 200.0) -> None:
        start = time.monotonic()
        last_align = 0.0
        self.log(f"reconciler loop start run={self.run_id} interval={interval}s")
        while True:
            if self.coord.exists(S.stop_key(self.run_id)):
                self.log("reconciler received stop key")
                break
            if max_seconds is not None and time.monotonic() - start > max_seconds:
                self.log("reconciler max runtime reached")
                break
            try:
                self.reconcile_all(trigger="poll")
                self.cycles += 1
                now = time.monotonic()
                if now - last_align >= align_interval:
                    stats = self.align_all()
                    last_align = now
                    if stats["copied_to_old"] or stats["copied_to_new"] or stats["diverged_repaired"]:
                        self.log(f"alignment repair: {stats}")
                self.coord.hset(S.metrics_key(self.run_id), mapping={
                    "cycles": self.cycles,
                    "scan_ms_max": round(self._scan_ms_max, 3),
                    "ts": round(time.time(), 3),
                })
                self.coord.set(S.heartbeat_key(self.run_id, "reconciler"),
                               f"{time.time():.3f}", ex=30)
            except Exception:
                logger.exception("reconciler cycle error")
            time.sleep(interval)
