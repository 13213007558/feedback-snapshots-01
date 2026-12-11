"""Dispatcher-level adversarial hunt for the resize starvation.

Runs the real ThreadedTaskDispatcher (pristine source or the fixed payload)
through two overlapping shrink/expand cycles while gated "slow upload" tasks
pin worker threads and batches of numbered short tasks queue up.  Emits one
JSON record describing claim latencies, queue/thread samples and whether any
accepted ticket was left unclaimed.

This needs no listening socket, so it also runs on the development host.
"""
import argparse
import json
import os
import random
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


class GatedTask:
    def __init__(self, ticket, kind="short", work=0.002, gate=None,
                 entered=None, record=None):
        self.ticket = ticket
        self.kind = kind
        self.work = work
        self.gate = gate
        self.entered = entered
        self.record = record
        self.enqueued_at = None
        self.started_at = None
        self.finished_at = None
        self.done = threading.Event()
        self.cancelled = False

    def service(self):
        self.started_at = time.monotonic()
        if self.entered is not None:
            self.entered.set()
        if self.gate is not None:
            self.gate.wait(timeout=15)
        if self.work:
            time.sleep(self.work)
        self.finished_at = time.monotonic()
        self.done.set()
        if self.record is not None:
            self.record.append(("complete", self.ticket, self.kind,
                                 round((self.started_at - self.enqueued_at) * 1000, 2)
                                 if self.enqueued_at else None))

    def cancel(self):
        self.cancelled = True
        self.done.set()


def snapshot(d):
    with d.lock:
        return {
            "queue": len(d.queue),
            "queue_ids": [getattr(t, "ticket", None) for t in list(d.queue)[:20]],
            "threads": sorted(d.threads),
            "thread_count": len(d.threads),
            "stop_count": d.stop_count,
            "active_count": d.active_count,
            "target_threads": getattr(d, "target_threads", None),
        }


def make_dispatcher(impl):
    if impl == "fixed":
        from hotfix_dispatcher import FixedThreadedTaskDispatcher
        return FixedThreadedTaskDispatcher()
    from waitress.task import ThreadedTaskDispatcher
    return ThreadedTaskDispatcher()


def run(impl, seed, profile):
    rnd = random.Random(seed)
    d = make_dispatcher(impl)
    t0 = time.monotonic()
    trace = []
    completions = []

    def sample(tag):
        with d.lock:
            snap = dict(tag=tag, t=round(time.monotonic() - t0, 4),
                        q=len(d.queue), stop=d.stop_count, ac=d.active_count,
                        nthreads=len(d.threads),
                        target=getattr(d, "target_threads", None),
                        qids=[getattr(x, "ticket", None) for x in list(d.queue)[:12]])
        trace.append(snap)

    # Profile knobs (timings in seconds / counts).
    p = {
        "T0": 8, "B": 5, "LOW1": 2, "K1": 6, "LOW2": 3, "K2": 5,
        "idle_wave": 0.06, "short_work": 0.002,
        "expand_order": "expand_first",   # expand while stop tokens pending
        "junction": 0.02, "cycle_gap": 0.05, "watchdog": 6.0,
    }
    if profile == "tight":
        p.update(idle_wave=0.005, junction=0.0, cycle_gap=0.0, short_work=0.001)
    elif profile == "gentle":
        p.update(idle_wave=0.2, junction=0.15, cycle_gap=0.2, short_work=0.004,
                 expand_order="release_first")
    elif profile == "big_ratio":
        p.update(B=7, LOW1=1, K1=8, LOW2=2, K2=6, idle_wave=0.01)
    elif profile == "random":
        p.update(B=rnd.randint(4, 7), LOW1=rnd.randint(1, 3), K1=rnd.randint(5, 9),
                 LOW2=rnd.randint(2, 4), K2=rnd.randint(4, 7),
                 idle_wave=rnd.uniform(0.001, 0.08),
                 junction=rnd.uniform(0.0, 0.12), cycle_gap=rnd.uniform(0.0, 0.15),
                 expand_order=rnd.choice(["expand_first", "release_first"]))

    d.set_thread_count(p["T0"])
    time.sleep(0.25)
    sample("baseline-parked")

    # Slow uploads already processing before the night shrink.
    slows = []
    gates = []
    entered = []
    for i in range(p["B"]):
        gate = threading.Event()
        ev = threading.Event()
        g = GatedTask(f"upload-{i:02d}", "upload", work=0.0, gate=gate,
                      entered=ev, record=completions)
        gates.append(gate); entered.append(ev); slows.append(g)
        d.add_task(g)
    for ev in entered:
        ev.wait(2.0)
    sample("uploads-pinned")

    batch = []

    def add_batch(prefix, k):
        tasks = []
        for i in range(k):
            tk = f"{prefix}-{i:02d}-s{seed}"
            t = GatedTask(tk, "short", work=p["short_work"], record=completions)
            t.enqueued_at = time.monotonic()
            tasks.append(t); batch.append(t)
            d.add_task(t)
        return tasks

    def resize(n, tag):
        d.set_thread_count(n)
        sample(tag)

    # ---- Cycle 1: shrink, queue short batch A ----
    resize(p["LOW1"], "c1-shrink")
    time.sleep(p["idle_wave"])
    a = add_batch("A", p["K1"])
    sample("c1-shorts-queued")

    # Junction: either expand immediately over pending stop tokens, or release
    # one slow upload first (its worker consumes a token / returns to pool).
    if p["expand_order"] == "release_first":
        gates[0].set()
        entered[0].wait(0.0)
        time.sleep(p["junction"])
    resize(p["T0"], "c1-expand-restore")
    time.sleep(p["junction"])
    if p["expand_order"] == "expand_first":
        gates[0].set()
    sample("c1-after-junction")

    # ---- Cycle 2: second shrink/expand overlap with batch B ----
    time.sleep(p["cycle_gap"])
    resize(p["LOW2"], "c2-shrink")
    time.sleep(max(p["idle_wave"] * 0.5, 0.002))
    b = add_batch("B", p["K2"])
    sample("c2-shorts-queued")
    for g in gates[1:3]:
        g.set()
    resize(p["T0"], "c2-expand-restore")
    sample("c2-expand")
    time.sleep(p["junction"])
    for g in gates[3:]:
        g.set()

    # Health probe arriving AFTER restore (the probe that goes green).
    probe = GatedTask("health-probe", "health", work=0.001, record=completions)
    probe.enqueued_at = time.monotonic()
    d.add_task(probe)

    # Watchdog for the accepted short tickets.
    deadline = time.monotonic() + p["watchdog"]
    while time.monotonic() < deadline and any(not t.done.is_set() for t in batch):
        time.sleep(0.02)
    probe_done = probe.done.wait(1.0)
    time.sleep(0.15)
    sample("settled")

    claims = []
    stuck = []
    for t in batch:
        if t.finished_at is None:
            stuck.append(t.ticket)
        else:
            claims.append(round((t.finished_at - t.enqueued_at) * 1000, 2))
    upload_ok = all(t.done.is_set() for t in slows)
    probe_lat = None
    if probe.finished_at and probe.enqueued_at:
        probe_lat = round((probe.finished_at - probe.enqueued_at) * 1000, 2)

    result = dict(impl=impl, seed=seed, profile=profile, params=p,
                  stuck=stuck, n_batch=len(batch),
                  max_claim_ms=max(claims) if claims else None,
                  p99_claim_ms=sorted(claims)[int(0.99 * (len(claims) - 1))] if claims else None,
                  probe_lat_ms=probe_lat, uploads_complete=upload_ok,
                  final=snapshot(d), trace=trace[-12:],
                  complete_events=completions)
    try:
        d.shutdown(cancel_pending=True, timeout=0.3)
    except Exception:
        pass
    print(json.dumps(result, ensure_ascii=False))
    return 2 if stuck else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", choices=["pristine", "fixed"], default="pristine")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--profile", default="tight")
    args = ap.parse_args()
    sys.exit(run(args.impl, args.seed, args.profile))
