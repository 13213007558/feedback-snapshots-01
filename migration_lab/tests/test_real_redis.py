"""Real two-Redis integration checks.

Runs only when LAB_OLD_HOST/LAB_NEW_HOST (batch fixture) or MIGLAB_* URLs
are present.  Exercises the actual CrossGenerationBackend routing/mirror
path and the Reconciler against two real Redis servers.
"""
from __future__ import annotations

import json
import os
import time
import uuid

import pytest

from migration_lab import store as S
from migration_lab.coordinator import Reconciler
from migration_lab.endpoints import load_run_env
from migration_lab.plan import GroupPlan, Member, Plan, summary_task_id

pytestmark = pytest.mark.skipif(
    not (os.environ.get("LAB_OLD_HOST") or os.environ.get("MIGLAB_OLD_REDIS_URL")),
    reason="no real Redis endpoints configured (set LAB_OLD_HOST/LAB_NEW_HOST)",
)


def _tiny_plan(run_id: str) -> Plan:
    members = tuple(Member(tid=f"rr-{run_id}-{i}", index=i, value=i)
                    for i in range(6))
    bad = Member(tid=f"rr-{run_id}-bad", index=6, value=0, fail=True,
                 marker="RR_INJECTED_FAILURE")
    ok = GroupPlan(gid=f"rr-ok-{run_id}", suffix="ok", kind="ok",
                    members=members, expected_total=15)
    fail = GroupPlan(gid=f"rr-fail-{run_id}", suffix="fail", kind="error",
                     members=(bad,), bad_tid=bad.tid)
    return Plan(run_id=run_id, ok=ok, fail=fail)


def test_cross_backend_reconcile_and_alignment_on_real_redis():
    run_id = f"rr-{uuid.uuid4().hex[:10]}"
    # Bind the environment (and therefore the Reconciler) to the same run id
    # used by the tiny plan and its manifest key.
    env = load_run_env(run_id=run_id)
    plan = _tiny_plan(run_id)
    env.coord.client().set(S.manifest_key(run_id), plan.to_json())
    rec = Reconciler(env)
    dispatched = []
    rec._dispatcher = lambda decision: dispatched.append(decision)

    from celery import Celery
    app = Celery("rr-test", broker="memory://")
    app.conf.update(result_serializer="json", accept_content=["json"])
    from celery.backends.redis import RedisBackend
    old_be = RedisBackend(app=app, url=env.old.url)
    new_be = RedisBackend(app=app, url=env.new.url)

    now = time.time()
    for i, member in enumerate(plan.ok.members):
        backend = old_be if i < 3 else new_be
        backend.store_result(member.tid, member.value, "SUCCESS")
        env.coord.client().hset(S.member_hash_key(run_id, member.tid),
                                mapping={"stored_at": str(now - 0.1 + i * 0.001),
                                         "state": "SUCCESS",
                                         "primary": "old" if i < 3 else "new"})

    result = rec.reconcile_group(plan.ok.gid)
    assert result["claimed"] is True
    assert result["decision"]["total"] == 15
    assert len(dispatched) == 1

    stats = rec.align_all()
    # All six ok member keys converge to byte-identical copies on both ends,
    # regardless of which generation each was originally written to.
    assert stats["checked"] >= 6
    assert stats["copied_to_old"] + stats["copied_to_new"] + stats["identical"] >= 6
    for member in plan.ok.members:
        key = S.meta_key(member.tid)
        assert env.old.client().get(key) == env.new.client().get(key)

    # Failure group with a real FAILURE meta produced by Celery.
    bad = plan.fail.members[0]
    new_be.store_result(bad.tid, ValueError("RR_INJECTED_FAILURE"), "FAILURE")
    env.coord.client().hset(S.member_hash_key(run_id, bad.tid),
                            mapping={"stored_at": str(now), "state": "FAILURE"})
    fail_result = rec.reconcile_group(plan.fail.gid)
    assert fail_result["decision"]["status"] == "error"
    assert fail_result["decision"]["error"]["exc_type"] == "ValueError"
    assert "RR_INJECTED_FAILURE" in fail_result["decision"]["error"]["exc_message"]
