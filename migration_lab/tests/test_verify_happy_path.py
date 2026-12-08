"""Rehearse verify.py against a fully converged FakeRedis green run."""
from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from migration_lab import store as S
from migration_lab.plan import build_plan, summary_task_id
from migration_lab.tests.fake_redis import FakeRedis, meta_document
from migration_lab.verify import verify


class FakeEndpoint:
    def __init__(self, name, client, desc, host=None, port=None, unix_socket=None):
        self.name = name
        self._client = client
        self._desc = desc
        self.host = host
        self.port = port
        self.unix_socket = unix_socket

    def client(self, **kwargs):
        return self._client

    def describe(self):
        return self._desc


class FakeProc:
    def __init__(self, pid, alive=True):
        self.pid = pid
        self._alive = alive
        self.returncode = None

    def poll(self):
        return None if self._alive else 0


@pytest.fixture
def seeded_green_run(tmp_path):
    rid = "verify-green"
    plan = build_plan(rid)
    old, new, coord = FakeRedis(), FakeRedis(), FakeRedis()
    env = SimpleNamespace(
        run_id=rid,
        run_dir=tmp_path,
        old=FakeEndpoint("old", old, {"name": "old", "transport": "tcp",
                                      "host": "10.4.1.2", "port": 6379, "db": 11},
                         host="10.4.1.2", port=6379),
        new=FakeEndpoint("new", new, {"name": "new", "transport": "tcp",
                                      "host": "10.4.1.3", "port": 6379, "db": 11},
                         host="10.4.1.3", port=6379),
        coord=FakeEndpoint("coord", coord, {"name": "coord", "transport": "tcp",
                                            "host": "10.4.1.3", "port": 12, "db": 12},
                           host="10.4.1.3", port=12),
    )
    coord.set(S.manifest_key(rid), plan.to_json().encode())
    now = time.time()

    # Route counts + per-member receipts + identical meta on both ends.
    coord.hincrby(S.route_counts_key(rid), "old", 128)
    coord.hincrby(S.route_counts_key(rid), "new", 130)
    execs = coord  # noqa
    for member in plan.all_members:
        status = "FAILURE" if member.fail else "SUCCESS"
        if member.fail:
            doc_result = {"exc_type": "ValueError",
                         "exc_message": [member.marker], "exc_module": "builtins"}
        else:
            doc_result = member.value
        raw = meta_document(status, doc_result)
        old.set(S.meta_key(member.tid), raw)
        new.set(S.meta_key(member.tid), raw)
        coord.hset(S.member_hash_key(rid, member.tid), mapping={
            "stored_at": f"{now - 0.5 + member.index * 0.001:.6f}",
            "state": status,
            "primary": member.route_pin or ("old" if member.index < 96 else "new"),
        })
        coord.hincrby(S.execs_hash_key(rid), member.tid,
                      2 if member.tid == plan.ok.members[-1].tid else 1)

    victim = plan.ok.members[-1]
    bad = next(m for m in plan.fail.members if m.fail)
    # Timeline events in the required window.
    S.emit_event(coord, rid, "producer-start")
    S.emit_event(coord, rid, "submit-ok", members=160)
    S.emit_event(coord, rid, "submit-fail", members=96, bad_tid=bad.tid)
    S.emit_event(coord, rid, "cutover", gate="new", old_routes_at_cutover=32)
    S.emit_event(coord, rid, "result-stored", tid=victim.tid, state="SUCCESS", primary="old")
    S.emit_event(coord, rid, "chord-part-return", tid=victim.tid, state="SUCCESS")
    S.emit_event(coord, rid, "fault-lost-reply", tid=victim.tid, state="SUCCESS")
    S.emit_event(coord, rid, "decision-claimed", gid=plan.ok.gid, status="ok")
    S.emit_event(coord, rid, "summary-dispatched", gid=plan.ok.gid)
    S.emit_event(coord, rid, "summary-ok-output", gid=plan.ok.gid, total=12720)
    S.emit_event(coord, rid, "retry-republish", tid=victim.tid)
    S.emit_event(coord, rid, "member-exec", tid=victim.tid, attempt=2)
    S.emit_event(coord, rid, "victim-retry-executed", tid=victim.tid)
    S.emit_event(coord, rid, "result-stored", tid=bad.tid, state="FAILURE", primary="new")
    S.emit_event(coord, rid, "decision-claimed", gid=plan.fail.gid, status="error")
    S.emit_event(coord, rid, "summary-dispatched", gid=plan.fail.gid)
    S.emit_event(coord, rid, "summary-error-output", gid=plan.fail.gid, tid=bad.tid)
    S.emit_event(coord, rid, "timeline-done")

    # Decisions (as the reconciler would write them).
    ok_decision = {
        "run_id": rid, "gid": plan.ok.gid, "kind": "ok", "status": "ok",
        "values": list(range(160)), "total": 12720, "expected_total": 12720,
        "complete": True, "receipts": [],
        "last_terminal_at": now - 0.05, "decided_at": now - 0.02,
        "extra_wait_ms": 30.0, "scan_ms": 3.1, "trigger": "poll",
    }
    fail_decision = {
        "run_id": rid, "gid": plan.fail.gid, "kind": "error", "status": "error",
        "error": {"tid": bad.tid, "exc_type": "ValueError",
                  "exc_message": bad.marker, "exc_module": "builtins"},
        "receipts": [], "last_terminal_at": now - 0.04,
        "decided_at": now - 0.01, "scan_ms": 2.8, "trigger": "chord-hook",
    }
    coord.set(S.decision_key(rid, plan.ok.gid), json.dumps(ok_decision))
    coord.set(S.decision_key(rid, plan.fail.gid), json.dumps(fail_decision))
    for gid in (plan.ok.gid, plan.fail.gid):
        coord.set(S.dispatched_key(rid, gid), "token")
        coord.set(S.summary_runs_key(rid, gid), "1")
        coord.set(S.summary_exec_guard_key(rid, gid), "guard")
        coord.rpush(S.outputs_key(rid), json.dumps(
            ok_decision if gid == plan.ok.gid else fail_decision))
    coord.set(S.heartbeat_key(rid, "producer"), str(now), ex=30)
    coord.set(S.heartbeat_key(rid, "reconciler"), str(now), ex=30)
    coord.hset(S.metrics_key(rid), mapping={"cycles": "50", "scan_ms_max": "4.2"})

    # Summary task result keys on both ends.
    ok_summary = {"run_id": rid, "gid": plan.ok.gid, "status": "ok",
                  "count": 160, "total": 12720, "values": list(range(160))}
    fail_summary_error = {"exc_type": "ValueError",
                          "exc_message": [f"{bad.marker} (member {bad.tid})"],
                          "exc_module": "builtins"}
    for gid, doc in ((plan.ok.gid, meta_document("SUCCESS", ok_summary)),
                     (plan.fail.gid, meta_document("FAILURE", fail_summary_error))):
        tid = summary_task_id(gid)
        old.set(S.meta_key(tid), doc)
        new.set(S.meta_key(tid), doc)

    # summaries.jsonl (the aggregate task appends the decision payload).
    (tmp_path / "summaries.jsonl").write_text(
        json.dumps(ok_decision) + "\n" + json.dumps(fail_decision) + "\n",
        encoding="utf-8")

    # Worker log with ready marker.
    logs = tmp_path / "logs"
    logs.mkdir()
    worker_log = logs / "worker.log"
    worker_log.write_text(
        "[INFO] celery.worker: celery@miglab-worker ready.\n", encoding="utf-8")

    processes = {"worker": FakeProc(1001), "producer": FakeProc(1002),
                 "reconciler": FakeProc(1003)}
    log_paths = {"worker": str(worker_log),
                 "reconciler": str(logs / "reconciler.log"),
                 "producer": str(logs / "producer.log")}
    return env, plan, processes, log_paths


def test_verifier_passes_on_converged_green_run(seeded_green_run):
    env, plan, processes, log_paths = seeded_green_run
    report = verify(env, plan, {"checked": 258, "identical": 258},
                    processes, log_paths)
    failed = [c for c in report.checks if not c["ok"]]
    for check in report.checks:
        print(f"[{'PASS' if check['ok'] else 'FAIL'}] {check['id']} :: {check['detail']}")
    assert not failed, f"verifier failures: {[c['id'] for c in failed]}"
    assert report.passed is True
    assert report.metrics["alignment"]["members_aligned"] == 256
    assert report.metrics["ok_extra_wait_ms"] < 500
    assert report.metrics["window_span_s"] <= 30
