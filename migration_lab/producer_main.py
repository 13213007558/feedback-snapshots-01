"""Independent producer process.

Builds the 256-member plan, publishes two real Celery chords (one success
group, one failure group) through the migration-aware app, drives the live
cutover gate at a routed-write threshold, arms the old-side reply-loss
fault on the success group's last member, republishes that same task id as
the retry after the first summary has been emitted, and stays alive with a
heartbeat until the orchestrator stops the run.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from migration_lab import store as S
from migration_lab.endpoints import load_run_env
from migration_lab.plan import (CUTOVER_AFTER_OLD_ROUTES, RETRY_DELAY_SECONDS,
                               build_plan)


def _wait_for(client, key: str, timeout: float, label: str) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if client.exists(key):
            return True
        time.sleep(0.05)
    print(f"[producer] TIMEOUT waiting for {label} ({key})", flush=True)
    return False


def _wait_field(client, key: str, field: bytes | str, expected: int,
                timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = client.hget(key, field)
        try:
            if value is not None and int(value) >= expected:
                return True
        except (TypeError, ValueError):
            pass
        time.sleep(0.05)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Migration lab producer")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--cutover-after", type=int,
                        default=CUTOVER_AFTER_OLD_ROUTES)
    parser.add_argument("--retry-delay", type=float,
                        default=RETRY_DELAY_SECONDS)
    parser.add_argument("--idle-seconds", type=float, default=180.0)
    args = parser.parse_args(argv)

    env = load_run_env(run_id=args.run_id)
    rid = env.run_id
    env.run_dir.mkdir(parents=True, exist_ok=True)
    plan = build_plan(rid)
    (env.run_dir / "plan.json").write_text(plan.to_json(), encoding="utf-8")

    coord = env.coord.client()
    coord.set(S.manifest_key(rid), plan.to_json())
    coord.set(S.gate_key(rid), "old")

    victim = plan.ok.members[-1]
    bad = next(m for m in plan.fail.members if m.fail)
    coord.set(S.route_pin_key(rid, victim.tid), "old")
    coord.set(S.drop_trigger_key(rid, victim.tid), "1")
    coord.set(S.route_pin_key(rid, bad.tid), "new")

    S.emit_event(coord, rid, "producer-start",
                 run_dir=str(env.run_dir), external=env.external,
                 old=env.old.describe(), new=env.new.describe(),
                 members=len(plan.all_members))
    print(f"[producer] run={rid} members={len(plan.all_members)} "
          f"ok_gid={plan.ok.gid} fail_gid={plan.fail.gid}", flush=True)

    # Import after env is fixed so the Celery app picks up the run endpoints.
    from celery import chord, group
    from migration_lab.celery_app import app  # noqa: F401
    from migration_lab.tasks import member_task, aggregate_summary

    def member_signatures(group_plan):
        signatures = []
        for member in group_plan.members:
            signature = member_task.s(
                member.value,
                group_id=group_plan.gid,
                index=member.index,
                work_ms=member.work_ms,
                fail=member.fail,
                marker=member.marker,
            )
            # Explicit, stable member id: the manifest reconciles these exact
            # real result keys.
            signature.options["task_id"] = member.tid
            signatures.append(signature)
        return signatures

    ok_chord = chord(group(member_signatures(plan.ok)), aggregate_summary.s())
    ok_result = ok_chord.apply_async()
    S.emit_event(coord, rid, "submit-ok", celery_body_id=getattr(ok_result, "id", None),
                 members=len(plan.ok.members))
    print(f"[producer] submitted OK chord {plan.ok.gid} "
          f"body_id={getattr(ok_result, 'id', None)}", flush=True)

    fail_chord = chord(group(member_signatures(plan.fail)), aggregate_summary.s())
    fail_result = fail_chord.apply_async()
    S.emit_event(coord, rid, "submit-fail",
                 celery_body_id=getattr(fail_result, "id", None),
                 members=len(plan.fail.members), bad_tid=plan.fail.bad_tid)
    print(f"[producer] submitted FAIL chord {plan.fail.gid} "
          f"body_id={getattr(fail_result, 'id', None)}", flush=True)

    # ---- live cutover: flip the gate once enough receipts landed old ----
    deadline = time.time() + 45
    old_routed = 0
    while time.time() < deadline:
        raw = coord.hget(S.route_counts_key(rid), "old")
        old_routed = int(raw) if raw is not None else 0
        if old_routed >= args.cutover_after:
            break
        time.sleep(0.05)
    coord.set(S.gate_key(rid), "new")
    S.emit_event(coord, rid, "cutover", gate="new", old_routes_at_cutover=old_routed)
    print(f"[producer] CUTOVER gate -> new after {old_routed} old routes",
          flush=True)

    # ---- last success member completes on the old side (trigger lost) ----
    if not _wait_for(coord, S.member_hash_key(rid, victim.tid), 30,
                     "victim receipt"):
        S.emit_event(coord, rid, "producer-error", stage="victim-wait",
                     tid=victim.tid)
    victim_hash = coord.hgetall(S.member_hash_key(rid, victim.tid))
    victim_stored = victim_hash.get(b"stored_at") or victim_hash.get("stored_at")
    S.emit_event(coord, rid, "victim-first-terminal", tid=victim.tid,
                 stored_at=float(victim_stored) if victim_stored else None,
                 state=(victim_hash.get(b"state") or victim_hash.get("state"))
                 .decode() if (victim_hash.get(b"state") or victim_hash.get("state")) else None)

    if not _wait_for(coord, S.decision_key(rid, plan.ok.gid), 30,
                     "ok decision ledger"):
        S.emit_event(coord, rid, "producer-error", stage="ok-decision-wait")
    ok_decision = coord.get(S.decision_key(rid, plan.ok.gid))
    print(f"[producer] OK decision ledger present: "
          f"{bool(ok_decision)} ({len(ok_decision or b'')} bytes)", flush=True)

    # ---- "过一会儿重试回来": same task id republished after the summary --
    time.sleep(args.retry_delay)
    member_task.apply_async(
        args=[victim.value],
        kwargs={"group_id": plan.ok.gid, "index": victim.index,
                "work_ms": victim.work_ms, "fail": False, "marker": None},
        task_id=victim.tid,
    )
    S.emit_event(coord, rid, "retry-republish", tid=victim.tid,
                 delay_after_decision=args.retry_delay)
    print(f"[producer] RETRY republished victim {victim.tid} (same task id)",
          flush=True)

    _wait_field(coord, S.execs_hash_key(rid), victim.tid.encode(), 2, 25)
    S.emit_event(coord, rid, "victim-retry-executed", tid=victim.tid)

    if not _wait_for(coord, S.decision_key(rid, plan.fail.gid), 30,
                     "fail decision ledger"):
        S.emit_event(coord, rid, "producer-error", stage="fail-decision-wait")

    time.sleep(1.5)  # let alignment + outcome writes settle
    coord.set(S.timeline_done_key(rid), f"{time.time():.6f}")
    S.emit_event(coord, rid, "timeline-done")
    print("[producer] timeline complete; staying alive as independent producer",
          flush=True)

    # Keep the production endpoint process alive and heartbeating until the
    # orchestrator sets the stop key or the idle budget expires.
    idle_deadline = time.time() + args.idle_seconds
    while time.time() < idle_deadline:
        if coord.exists(S.stop_key(rid)):
            break
        coord.set(S.heartbeat_key(rid, "producer"), f"{time.time():.3f}", ex=30)
        time.sleep(1.0)
    print("[producer] exiting", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
