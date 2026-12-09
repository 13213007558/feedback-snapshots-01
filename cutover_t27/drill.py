"""T27 cutover drill orchestrator.

Runs the full acceptance scenario against the two Redis instances provisioned
by the lab (or two local URLs via T27_OLD_URL / T27_NEW_URL):

* continuous dual writes to both independent Redis, with a deterministic
  portfolio of normal / lease-crossing / retryable / poison jobs;
* parallel consumers on both sides plus dedicated lease sweepers;
* an OLD-side broker stall (``DEBUG SLEEP``) during the run and a connection
  recovery window;
* a subprocess shutdown-restore probe on a dedicated OLD queue;
* a post-recovery burst used to measure queue-depth stabilization (SLA 2s);
* phase retention/redelivery snapshots and a reconciled report.

Exit code is the verifier result (0 = every acceptance clause passes).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

# Bootstrap /work (the parent of this package) before importing the package.
WORKSPACE = Path(__file__).resolve().parent.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from kombu import Connection, Producer  # noqa: E402

from cutover_t27.config import Config  # noqa: E402
from cutover_t27.evidence import Evidence  # noqa: E402
from cutover_t27.ledger import (JobLedger, broker_snapshot, make_redis,  # noqa: E402
                                queue_depth)
from cutover_t27.worker import SweeperThread, WorkerThread  # noqa: E402


class Drill:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        cfg.run_dir.mkdir(parents=True, exist_ok=True)
        self.ev = Evidence(cfg.run_dir)
        self.old_raw = make_redis(cfg.old_url)
        self.new_raw = make_redis(cfg.new_url)
        self.ledger_client = make_redis(cfg.ledger_url)
        self.ledger = JobLedger(self.ledger_client, cfg)
        self.stop = threading.Event()
        self.t0 = time.monotonic()
        self.timeline: list[dict] = []
        self.publish_rows: list[dict] = []
        self.fault = {"injected": False}
        self.recovery = {}
        self.marker = {}
        self.threads: list[threading.Thread] = []
        self.workers: list[WorkerThread] = []
        self.sweepers: list[SweeperThread] = []
        self.old_producer_conn: Connection | None = None
        self.new_producer_conn: Connection | None = None
        self.old_producer: Producer | None = None
        self.new_producer: Producer | None = None

    def now(self) -> float:
        return round(time.monotonic() - self.t0, 3)

    def phase(self, name: str, **extra) -> None:
        row = {"phase": name, "t": self.now(), **extra}
        self.timeline.append(row)
        self.ev.record("timeline", row)
        print(f"[t={row['t']:7.3f}s] {name} {json.dumps(extra, ensure_ascii=False)}",
              flush=True)

    # -- setup / cleanup -------------------------------------------------
    def reset_namespace(self) -> None:
        c = self.cfg
        keys = [c.unacked_key, c.unacked_index_key, c.unacked_mutex_key,
                c.jobs_hash, c.effects_list, c.attempts_hash,
                c.old_queue, c.new_queue, c.marker_queue,
                c.old_load_queue, c.new_load_queue]
        for suffix in ("", "\x06\x163", "\x06\x166", "\x06\x169",
                       "\x06\x16wake"):
            keys.append(c.old_queue + suffix)
            keys.append(c.new_queue + suffix)
            keys.append(c.marker_queue + suffix)
        for client in (self.old_raw, self.new_raw, self.ledger_client):
            for key in keys:
                try:
                    client.delete(key)
                except Exception:
                    pass
        self.phase("namespace-reset", run_id=c.run_id,
                   old=c.old_url.split("@")[-1], new=c.new_url.split("@")[-1])

    def start_roles(self) -> None:
        c = self.cfg
        for side, queue in (("old", c.old_queue), ("new", c.new_queue)):
            for wid in range(c.workers_per_side):
                worker = WorkerThread(c, side, wid, queue, self.ledger,
                                      self.ev, self.stop)
                worker.start()
                self.workers.append(worker)
                self.threads.append(worker)
            sweeper = SweeperThread(c, side, self.ev, self.stop)
            sweeper.start()
            self.sweepers.append(sweeper)
            self.threads.append(sweeper)
        sampler = threading.Thread(target=self.sample_loop,
                                   name="t27-sampler", daemon=True)
        sampler.start()
        self.threads.append(sampler)
        self.phase("roles-started", workers=c.workers_per_side * 2,
                   sweepers=2)

    def sample_loop(self) -> None:
        while not self.stop.is_set():
            try:
                snap_old = broker_snapshot(self.old_raw, self.cfg, "old",
                                           self.cfg.old_queue)
                snap_new = broker_snapshot(self.new_raw, self.cfg, "new",
                                           self.cfg.new_queue)
                counts = self.ledger.counts()
                self.ev.record("snapshots", {
                    "t": self.now(), "old": snap_old, "new": snap_new,
                    "ledger": counts})
            except Exception as exc:  # noqa: BLE001
                self.ev.record("worker-errors", {"phase": "sample",
                                                 "error": repr(exc)})
            self.stop.wait(self.cfg.sample_interval)

    # -- publishing -------------------------------------------------------
    def start_producers(self) -> None:
        self.old_producer_conn = Connection(
            self.cfg.old_url, transport_options=self.cfg.transport_options())
        self.new_producer_conn = Connection(
            self.cfg.new_url, transport_options=self.cfg.transport_options())
        self.old_producer = Producer(self.old_producer_conn)
        self.new_producer = Producer(self.new_producer_conn)

    def publish_one_side(self, producer: Producer, queue: str, biz: str,
                         kind: str) -> dict:
        started = time.time()
        attempts = 0
        last_error = None
        deadline = time.time() + 20
        while time.time() < deadline:
            attempts += 1
            try:
                producer.publish(
                    {"biz_id": biz, "kind": kind, "at": time.time()},
                    serializer="json", exchange="", routing_key=queue,
                    message_id=biz,
                    headers={"biz_id": biz, "kind": kind},
                    delivery_mode=2)
                return {"ok": True, "attempts": attempts,
                        "ms": round((time.time() - started) * 1000, 3),
                        "error": None}
            except Exception as exc:  # noqa: BLE001
                last_error = repr(exc)
                time.sleep(0.2)
        return {"ok": False, "attempts": attempts,
                "ms": round((time.time() - started) * 1000, 3),
                "error": last_error}

    def publish_dual(self, biz: str, kind: str) -> dict:
        row = {"t": self.now(), "biz_id": biz, "kind": kind}
        row["old"] = self.publish_one_side(
            self.old_producer, self.cfg.old_queue, biz, kind)
        row["new"] = self.publish_one_side(
            self.new_producer, self.cfg.new_queue, biz, kind)
        self.publish_rows.append(row)
        self.ev.record("publish", row)
        return row

    def publish_plan(self) -> None:
        c = self.cfg
        self.start_producers()
        self.phase("publish-plan-start",
                   special=len(c.special_jobs), normal=c.normal_count,
                   stream_seconds=c.stream_seconds)
        # Deterministic special portfolio first (the lease-crossing batch).
        for biz, kind in c.special_jobs:
            self.publish_dual(biz, kind)
        # Continuous parallel write stream to both independent instances.
        interval = c.stream_seconds / max(c.normal_count, 1)
        for i in range(c.normal_count):
            self.publish_dual(f"{c.run_id}-N-{i:04d}", "normal")
            if i < c.normal_count - 1:
                time.sleep(interval)
        self.phase("publish-plan-done", rows=len(self.publish_rows))

    # -- fault injection --------------------------------------------------
    def inject_old_stall(self) -> None:
        c = self.cfg
        wait = c.fault_at - self.now()
        if wait > 0:
            time.sleep(wait)
        self.fault["injected"] = True
        self.phase("fault-inject-start", side="old",
                   method="DEBUG SLEEP", seconds=c.fault_seconds)
        start_wall = time.time()
        try:
            self.old_raw.execute_command("DEBUG", "SLEEP",
                                         str(int(c.fault_seconds)))
            method = "debug-sleep"
            error = None
        except Exception as exc:  # noqa: BLE001
            method = "debug-unavailable"
            error = repr(exc)
            self.ev.record("worker-errors", {"phase": "fault",
                                             "error": error})
        # Confirm recovery with a PING (the server event loop is alive again).
        cleared_wall = time.time()
        ping_ok = False
        for _ in range(25):
            try:
                ping_ok = bool(self.old_raw.ping())
                break
            except Exception:
                time.sleep(0.1)
        self.fault.update({
            "method": method, "error": error,
            "fault_start_t": self.now(),
            "stall_wall_seconds": round(time.time() - start_wall, 3),
            "cleared_t": self.now(), "ping_ok": ping_ok,
        })
        self.phase("fault-cleared", **{k: v for k, v in self.fault.items()
                                       if k != "injected"})

    # -- marker shutdown-restore probe -----------------------------------
    def run_marker_probe(self) -> None:
        c = self.cfg
        env = dict(os.environ)
        env["PYTHONPATH"] = str(WORKSPACE) + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [sys.executable, "-m", "cutover_t27.roles", "shutdown-marker",
             "--run-id", c.run_id, "--count", "3"],
            cwd=str(WORKSPACE), env=env, capture_output=True, text=True,
            timeout=90)
        self.ev.write_json("marker-subprocess.json", {
            "code": proc.returncode, "stdout": proc.stdout[-4000:],
            "stderr": proc.stderr[-4000:]})
        self.phase("marker-subprocess-done", code=proc.returncode)
        # Inspect the dedicated marker queue for the restored copies.
        time.sleep(1.0)  # let the Finalize restore and replication settle
        items = self.old_raw.lrange(c.marker_queue, 0, -1) or []
        parsed = []
        for item in items:
            try:
                envelope = json.loads(item.decode("utf-8"))
                headers = envelope.get("headers") or {}
                parsed.append({
                    "biz_id": headers.get("biz_id"),
                    "redelivered": headers.get("redelivered"),
                    "lease": headers.get("kombu_lease"),
                })
            except Exception as exc:  # noqa: BLE001
                parsed.append({"parse_error": repr(exc)})
        reasons = {(p.get("lease") or {}).get("reason") for p in parsed}
        self.marker = {"queue_length": len(items), "items": parsed,
                       "restore_reasons": sorted(r for r in reasons if r)}
        self.ev.write_json("marker-verify.json", self.marker)
        self.phase("marker-verify", queue_length=len(items),
                   reasons=self.marker["restore_reasons"])

    # -- recovery burst + SLA --------------------------------------------
    def recovery_burst(self) -> None:
        c = self.cfg
        self.phase("recovery-burst-start", count=c.recovery_burst)
        burst_start = time.monotonic()
        for i in range(c.recovery_burst):
            self.publish_dual(f"{c.run_id}-B-{i:04d}", "normal")
        published_at = time.monotonic()
        # Measure time until both sides' ready queues and unacked tables are
        # back to a stable empty depth after the fault has cleared.
        deadline = time.monotonic() + c.drain_deadline
        settle_at = None
        last = None
        stable_since = None
        while time.monotonic() < deadline:
            depths = {
                "old_ready": queue_depth(self.old_raw, c.old_queue),
                "new_ready": queue_depth(self.new_raw, c.new_queue),
                "old_unacked": self.old_raw.zcard(c.unacked_index_key),
                "new_unacked": self.new_raw.zcard(c.unacked_index_key),
            }
            last = depths
            if all(v == 0 for v in depths.values()):
                if stable_since is None:
                    stable_since = time.monotonic()
                elif time.monotonic() - stable_since >= 0.4:
                    settle_at = time.monotonic()
                    break
            else:
                stable_since = None
            time.sleep(0.05)
        cleared_t_mono = None
        if self.fault.get("cleared_t") is not None:
            # Convert drill-relative cleared time back to a monotonic anchor.
            cleared_t_mono = self.t0 + self.fault["cleared_t"]
        recovery_seconds = None
        if settle_at is not None and cleared_t_mono is not None:
            recovery_seconds = round(settle_at - cleared_t_mono, 3)
        drain_seconds = round(settle_at - published_at, 3) if settle_at else None
        self.recovery = {
            "settled": settle_at is not None,
            "recovery_after_fault_seconds": recovery_seconds,
            "burst_drain_seconds": drain_seconds,
            "final_depths": last,
            "sla_seconds": c.sla_seconds,
            "sla_pass": (recovery_seconds is not None
                         and recovery_seconds <= c.sla_seconds),
        }
        self.ev.write_json("recovery.json", self.recovery)
        self.phase("recovery-burst-done", **self.recovery)

    # -- terminal wait / report ------------------------------------------
    def wait_terminal(self, submitted_biz: set[str]) -> None:
        deadline = time.monotonic() + self.cfg.drain_deadline
        while time.monotonic() < deadline:
            jobs = self.ledger.jobs()
            terminal = {b for b, j in jobs.items()
                        if j.get("state") in ("done", "failed")}
            if submitted_biz <= terminal:
                break
            time.sleep(0.5)
        jobs = self.ledger.jobs()
        pending = sorted(submitted_biz - {
            b for b, j in jobs.items() if j.get("state") in ("done", "failed")})
        self.phase("terminal-wait-done", jobs=len(jobs), pending=pending[:10],
                   pending_count=len(pending))

    def snapshot_phases(self) -> None:
        c = self.cfg
        for side, client, queue in (("old", self.old_raw, c.old_queue),
                                    ("new", self.new_raw, c.new_queue)):
            snap = broker_snapshot(client, c, side, queue)
            self.ev.write_json(f"retention-{side}-final.json", snap)
            redeliveries = [r for r in self.ev.read_jsonl("deliveries")
                            if r.get("side") == side and (
                                r.get("redelivered") or
                                (r.get("lease") is not None))]
            out = c.run_dir / f"redelivery-{side}.jsonl"
            with open(out, "w", encoding="utf-8") as fh:
                for row in redeliveries:
                    fh.write(json.dumps(row, ensure_ascii=False,
                                         sort_keys=True) + "\n")

    def build_report(self, submitted_biz: set[str]) -> dict:
        deliveries = self.ev.read_jsonl("deliveries")
        publish = self.ev.read_jsonl("publish")
        jobs = self.ledger.jobs()
        effects = self.ledger.effects()
        from collections import Counter
        outcome_counter = Counter(r.get("outcome") for r in deliveries)
        side_counter = Counter(r.get("side") for r in deliveries)
        reason_counter = Counter(
            (r.get("lease") or {}).get("reason")
            for r in deliveries if r.get("lease"))
        publish_failures = sum(
            1 for row in publish
            for side in ("old", "new") if not row.get(side, {}).get("ok"))
        publish_attempts = sum(
            row.get(side, {}).get("attempts", 0)
            for row in publish for side in ("old", "new"))
        effect_biz = Counter(e["biz_id"] for e in effects)
        report = {
            "run_id": self.cfg.run_id,
            "generated_at": time.time(),
            "kombu_version": _kombu_version(),
            "kombu_file": _kombu_file(),
            "endpoints": {"old": self.cfg.old_url.split("@")[-1],
                          "new": self.cfg.new_url.split("@")[-1],
                          "distinct": self.cfg.old_url != self.cfg.new_url},
            "timeline": self.timeline,
            "counts": {
                "submitted_business": len(submitted_biz),
                "publish_events": len(publish),
                "publish_side_calls": len(publish) * 2,
                "publish_failures": publish_failures,
                "publish_attempts": publish_attempts,
                "deliveries": len(deliveries),
                "delivery_by_side": dict(side_counter),
                "outcomes": dict(outcome_counter),
                "lease_reasons": {k: v for k, v in reason_counter.items()
                                  if k},
                "ledger_jobs": len(jobs),
                "job_effect_rows": len(effects),
                "effect_biz_multi": {b: n for b, n in effect_biz.items()
                                     if n > 1},
            },
            "expected_success_biz": sorted(self.cfg.expected_success_biz),
            "poison_biz": sorted(self.cfg.poison_biz),
            "ledger_jobs": jobs,
            "effects": effects,
            "fault": self.fault,
            "recovery": self.recovery,
            "final_stability": self.final_stability(),
            "marker": self.marker,
            "worker_totals": {
                w.name: {"processed": w.processed, "suppressed": w.suppressed,
                         "retried": w.retried, "errors": w.errors}
                for w in self.workers},
            "sweeper_totals": {
                s.name: {"scans": s.scans, "restores": s.restores,
                         "errors": s.errors} for s in self.sweepers},
        }
        self.ev.write_json("report.json", report)
        return report

    def final_stability(self) -> dict:
        out = {}
        for side, client, queue in (("old", self.old_raw, self.cfg.old_queue),
                                    ("new", self.new_raw, self.cfg.new_queue)):
            snap = broker_snapshot(client, self.cfg, side, queue)
            out[side] = {"ready_depth": snap["ready_depth"],
                         "unacked_count": snap["unacked"]["unacked_count"]}
        return out

    def shutdown(self) -> None:
        self.stop.set()
        for worker in self.workers:
            worker.join(timeout=6)
            worker.close()
        for sweeper in self.sweepers:
            sweeper.join(timeout=3)
            sweeper.close()
        for conn in (self.old_producer_conn, self.new_producer_conn):
            with contextlib.suppress(Exception):
                if conn is not None:
                    conn.close()
        for client in (self.old_raw, self.new_raw, self.ledger_client):
            with contextlib.suppress(Exception):
                client.close()
        self.ev.close()

    def run(self) -> dict:
        try:
            self.reset_namespace()
            self.start_roles()
            fault_thread = threading.Thread(
                target=self.inject_old_stall, name="t27-fault", daemon=True)
            fault_thread.start()
            # Publishing runs in the main thread so the timeline order is
            # deterministic; the fault thread fires on the clock.
            self.publish_plan()
            fault_thread.join(timeout=30)
            # Let the pre-burst portfolio (normal stream + special jobs)
            # reach its terminal business state.
            self.wait_terminal(self.cfg.pre_burst_biz)
            # The fault has just cleared: prove the queue depth returns to a
            # stable baseline within the SLA using a fresh post-fault burst.
            self.recovery_burst()
            # Dedicated subprocess probe for the shutdown/restore path.
            self.run_marker_probe()
            time.sleep(1.0)
            submitted = set(self.cfg.expected_success_biz) | self.cfg.poison_biz
            self.wait_terminal(submitted)
            self.snapshot_phases()
            report = self.build_report(submitted)
            return report
        finally:
            self.shutdown()


def _kombu_version() -> str:
    try:
        import kombu
        return kombu.__version__
    except Exception:  # noqa: BLE001
        return "unknown"


def _kombu_file() -> str:
    try:
        import kombu
        return kombu.__file__ or ""
    except Exception:  # noqa: BLE001
        return ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--verify-only", default=None,
                        help="Re-evaluate an existing run directory")
    args = parser.parse_args(argv)

    if args.verify_only:
        from cutover_t27.verify import verify_run_dir
        return verify_run_dir(Path(args.verify_only))

    cfg = Config(run_id=args.run_id)
    drill = Drill(cfg)
    try:
        report = drill.run()
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        try:
            drill.ev.write_json("fatal.json",
                                {"error": repr(exc),
                                 "trace": traceback.format_exc()})
        except Exception:
            pass
        return 2

    from cutover_t27.verify import evaluate_report
    deliveries = drill.ev.read_jsonl("deliveries")
    checks = evaluate_report(report, deliveries)
    failed = [c for c in checks if not c["pass"]]
    print("\n===== T27 ACCEPTANCE =====", flush=True)
    for check in checks:
        mark = "PASS" if check["pass"] else "FAIL"
        print(f"[{mark}] {check['id']}: {check['title']} -- {check['detail']}",
              flush=True)
    print(f"run_dir={cfg.run_dir}", flush=True)
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
