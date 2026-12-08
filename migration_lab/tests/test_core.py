"""Logic tests for the migration reconciler using the in-memory FakeRedis."""
from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest

from migration_lab import store as S
from migration_lab.coordinator import Reconciler
from migration_lab.plan import build_plan
from migration_lab.tests.fake_redis import FakeRedis, meta_document


class FakeEndpoint:
    def __init__(self, client):
        self._client = client

    def client(self, **kwargs):
        return self._client


class FakeEnv:
    def __init__(self, run_id):
        self.run_id = run_id
        self.old = FakeEndpoint(FakeRedis())
        self.new = FakeEndpoint(FakeRedis())
        self.coord = FakeEndpoint(FakeRedis())


def make_reconciler(run_id, dispatcher=None):
    env = FakeEnv(run_id)
    rec = Reconciler(env, dispatcher=dispatcher)
    return env, rec


def seed_manifest(env, plan):
    env.coord._client.set(S.manifest_key(plan.run_id), plan.to_json().encode())


def write_member(env, generation, tid, status, result, stored_at=None):
    client = env.old._client if generation == "old" else env.new._client
    client.set(S.meta_key(tid), meta_document(status, result))
    if stored_at is not None:
        env.coord._client.hset(S.member_hash_key(env.run_id, tid),
                               mapping={"stored_at": str(stored_at),
                                       "state": status, "primary": generation})


def test_plan_has_exactly_256_unique_members():
    plan = build_plan("unit-plan")
    members = plan.all_members
    assert len(members) == 256
    assert len({m.tid for m in members}) == 256
    assert len(plan.ok.members) == 160
    assert len(plan.fail.members) == 96
    assert plan.ok.expected_total == sum(range(160)) == 12720
    victim = plan.ok.members[-1]
    assert victim.index == 159 and victim.route_pin == "old"
    bad = plan.fail.members[42]
    assert bad.fail and bad.route_pin == "new"
    assert "MIGLAB_INJECTED_FAILURE" in bad.marker and bad.tid in bad.marker


def test_success_group_split_across_generations_completes_once():
    env, rec = make_reconciler("unit-ok")
    plan = build_plan("unit-ok")
    seed_manifest(env, plan)
    dispatched = []
    rec._dispatcher = lambda decision: dispatched.append(decision)

    now = time.time()
    for member in plan.ok.members:
        generation = "old" if member.index < 96 else "new"
        write_member(env, generation, member.tid, "SUCCESS", member.value,
                     stored_at=now - 0.2 + member.index * 0.0001)

    first = rec.reconcile_group(plan.ok.gid, trigger="test")
    assert first["ready"] is True and first["claimed"] is True
    decision = first["decision"]
    assert decision["status"] == "ok"
    assert decision["total"] == 12720
    assert decision["values"] == list(range(160))
    assert decision["extra_wait_ms"] is not None and decision["extra_wait_ms"] < 500

    # Repeated triggers (retry redelivery, poller cycles, hook kicks) must
    # never claim again or dispatch a second summary.
    for _ in range(30):
        again = rec.reconcile_group(plan.ok.gid, trigger="duplicate")
        assert again["claimed"] is False
    rec.reconcile_all(trigger="poll")
    assert len(dispatched) == 1
    assert dispatched[0]["gid"] == plan.ok.gid

    # A retry of the victim rewrites/covers its receipt; reconciliation stays
    # idempotent.
    write_member(env, "new", plan.ok.members[-1].tid, "SUCCESS", 159,
                 stored_at=time.time())
    rec.reconcile_group(plan.ok.gid, trigger="retry-return")
    assert len(dispatched) == 1
    assert env.coord._client.get(S.decision_key("unit-ok", plan.ok.gid)) is not None


def test_failure_group_reports_corresponding_error_and_dispatches_once():
    env, rec = make_reconciler("unit-fail")
    plan = build_plan("unit-fail")
    seed_manifest(env, plan)
    dispatched = []
    rec._dispatcher = lambda decision: dispatched.append(decision)

    for member in plan.fail.members:
        if member.fail:
            error_doc = {"exc_type": "ValueError",
                         "exc_message": [member.marker],
                         "exc_module": "builtins"}
            write_member(env, "new", member.tid, "FAILURE", error_doc,
                         stored_at=500.0)
        else:
            write_member(env, "old" if member.index < 42 else "new",
                         member.tid, "SUCCESS", member.value,
                         stored_at=500.0 + member.index * 0.001)

    result = rec.reconcile_group(plan.fail.gid)
    assert result["claimed"] is True
    decision = result["decision"]
    assert decision["status"] == "error"
    assert decision["error"]["tid"] == plan.fail.bad_tid
    assert decision["error"]["exc_type"] == "ValueError"
    assert "MIGLAB_INJECTED_FAILURE" in decision["error"]["exc_message"]
    assert plan.fail.bad_tid in decision["error"]["exc_message"]

    rec.reconcile_group(plan.fail.gid)
    assert len(dispatched) == 1
    assert dispatched[0]["status"] == "error"


def test_group_waits_until_every_real_member_is_terminal():
    env, rec = make_reconciler("unit-pending")
    plan = build_plan("unit-pending")
    seed_manifest(env, plan)
    for member in plan.ok.members[:80]:
        write_member(env, "old", member.tid, "SUCCESS", member.value)
    result = rec.reconcile_group(plan.ok.gid)
    assert result["ready"] is False and result["pending"] == 80
    assert env.coord._client.get(S.decision_key("unit-pending", plan.ok.gid)) is None


def test_align_all_copies_missing_keys_both_ways_and_converges():
    env, rec = make_reconciler("unit-align")
    plan = build_plan("unit-align")
    seed_manifest(env, plan)
    for member in plan.all_members:
        write_member(env, "old", member.tid,
                     "FAILURE" if member.fail else "SUCCESS",
                     {"exc_type": "ValueError", "exc_message": [member.marker]}
                     if member.fail else member.value)
    # Summary task result keys also exist on the old generation only.
    from migration_lab.plan import summary_task_id
    for gid in (plan.ok.gid, plan.fail.gid):
        env.old._client.set(S.meta_key(summary_task_id(gid)),
                            meta_document("SUCCESS", {"gid": gid}))
    stats = rec.align_all()
    assert stats["checked"] == 258  # 256 members + 2 summary task keys
    assert stats["copied_to_new"] == 258
    for member in plan.all_members:
        key = S.meta_key(member.tid)
        assert env.old._client.get(key) == env.new._client.get(key)
    stats_again = rec.align_all()
    assert stats_again["identical"] == 258
    assert stats_again["copied_to_new"] == 0


def test_naive_counter_sum_can_complete_early_with_retry():
    """Reproduce the cited pathology: summing per-instance counters counts
    return events, so a retried member on the other generation inflates the
    sum and can hit the size while a real member is still missing."""
    size = 8
    # Old generation saw m0..m3. New generation saw the retried m1 plus
    # m4,m5,m6 (the retry is a fresh event there because chord dedup sets
    # are per instance). m7 has not finished.
    old_counter = 4
    new_counter = 4
    naive_complete = (old_counter + new_counter) >= size
    assert naive_complete is True  # naive migration coordinator fires early

    # Manifest reconciliation against real keys sees only 7 terminal members.
    env, rec = make_reconciler("unit-naive", dispatcher=lambda decision: None)
    from migration_lab.plan import GroupPlan, Member, Plan
    members = tuple(Member(tid=f"m{i}", index=i, value=i) for i in range(8))
    tiny = Plan(run_id="unit-naive",
                ok=GroupPlan(gid="g", suffix="ok", kind="ok", members=members,
                             expected_total=28),
                fail=GroupPlan(gid="f", suffix="fail", kind="error", members=()))
    seed_manifest(env, tiny)
    terminal = {"m0", "m1", "m2", "m3", "m4", "m5", "m6"}
    for tid in terminal:
        write_member(env, "old" if tid in {"m0", "m1", "m2", "m3"} else "new",
                     tid, "SUCCESS", int(tid[1]))
    result = rec.reconcile_group("g")
    assert result["ready"] is False and result["pending"] == 1
    # When m7 finally writes its real terminal receipt, the manifest path
    # completes exactly once.
    write_member(env, "new", "m7", "SUCCESS", 7)
    first = rec.reconcile_group("g")
    assert first["claimed"] is True and first["decision"]["total"] == 28
    second = rec.reconcile_group("g")
    assert second["claimed"] is False


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
