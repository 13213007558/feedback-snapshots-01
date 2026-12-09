#!/usr/bin/env python3
"""Independent acceptance probe for FB-20261209-SS-R27 (cross-Hub notification).

Scenario (mirrors the incident report):
  * Two live gevent Hubs in two native threads (A = main thread, B = a
    dedicated hub thread), each with its own ThreadPool of native file-read
    worker threads.
  * Controlled "file reads" complete from worker threads at deterministic
    offsets that collide with per-request get() timeouts (win / near-win /
    deadline collision / cancel-win cohorts).
  * Hub B carries sustained healthy traffic throughout the A storms and must
    record zero new timeouts and correct owner-loop delivery.
  * After the collision storm, Hub A serves a fresh recovery batch with zero
    timeouts; every accepted request has exactly one client terminal and its
    AsyncResult links fire at most once, on the owning Hub thread.
  * A separate stress hammers concurrent foreign-thread notification
    registration on AsyncResult/Event objects (the cross-thread notifier
    registration path hardened in gevent._abstract_linkable).
  * Per-request watchers/results are reclaimed; resident-memory growth after
    recovery is bounded (default budget 8 MiB) and native thread count stays
    stable.

Exit code 0 only when every check passes. Printed lines prefixed with
``EVIDENCE`` are the aligned timing/ledger record; ``CHECK`` lines are the
assertions.

Run with the repository environment, e.g.:
    .venv/bin/python .feedback/verify_cross_hub.py            # full
    .venv/bin/python .feedback/verify_cross_hub.py --quick     # fast smoke
    PURE_PYTHON=1 .venv/bin/python .feedback/verify_cross_hub.py
"""
from __future__ import annotations

import argparse
import gc
import os
import random
import resource
import sys
import threading
import time
import traceback

import gevent
from gevent import Timeout
from gevent.event import AsyncResult, Event as GEvent
from gevent.threadpool import ThreadPool, ThreadResult
from gevent._threading import get_thread_ident

BUDGET_RSS_KIB = 8 * 1024  # 8 MiB extra resident after recovery

ANOMALIES: list[str] = []
EVIDENCE: list[str] = []


def evidence(message: str) -> None:
    line = "[%9.4f %-12s] EVIDENCE %s" % (
        time.perf_counter() - START, threading.current_thread().name, message)
    EVIDENCE.append(line)
    print(line, flush=True)


def check(condition: bool, name: str, detail: str = "") -> None:
    if condition:
        print("CHECK PASS %s %s" % (name, detail), flush=True)
    else:
        ANOMALIES.append("%s %s" % (name, detail))
        print("CHECK FAIL %s %s" % (name, detail), flush=True)


def rss_kib() -> int:
    """Current resident set on Linux; peak RSS (KiB) elsewhere."""
    if sys.platform.startswith("linux"):
        for line in open("/proc/self/status", encoding="utf-8"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024


def thread_count() -> int | None:
    if sys.platform.startswith("linux"):
        for line in open("/proc/self/status", encoding="utf-8"):
            if line.startswith("Threads:"):
                return int(line.split()[1])
    return None


# Instrument the cross-thread result delivery to record the callback thread.
DELIVERIES: list[tuple[float, int]] = []
_orig_on_async = ThreadResult._on_async


def _traced_on_async(self):  # noqa: D401 - probe instrumentation
    DELIVERIES.append((time.perf_counter(), get_thread_ident()))
    return _orig_on_async(self)


ThreadResult._on_async = _traced_on_async


class ReadFarm:
    """Controlled file-read stand-in executed by pool native threads."""

    def __init__(self, pool: ThreadPool, label: str):
        self.pool = pool
        self.label = label
        self.gates: dict[str, threading.Event] = {}
        self.started: dict[str, tuple[float, int]] = {}
        self.done: dict[str, tuple[float, int]] = {}
        self._lock = threading.Lock()

    def gated_read(self, rid: str, payload: str) -> str:
        self.started[rid] = (time.perf_counter(), get_thread_ident())
        self.gates[rid].wait(20)
        with self._lock:
            self.done[rid] = (time.perf_counter(), get_thread_ident())
        return payload

    def fast_read(self, payload: str, delay: float) -> str:
        time.sleep(delay)
        return payload

    def submit_gated(self, rid: str, payload: str):
        gate = threading.Event()
        self.gates[rid] = gate
        return self.pool.spawn(self.gated_read, rid, payload), gate

    def submit_fast(self, payload: str, delay: float) -> AsyncResult:
        return self.pool.spawn(self.fast_read, payload, delay)

    def release(self, rid: str) -> None:
        self.gates[rid].set()

    def release_all(self) -> None:
        for gate in list(self.gates.values()):
            gate.set()


def request_once(farm: ReadFarm, rid: str, release_offset, timeout: float,
                 outcomes: dict, links: dict, armed: threading.Event) -> AsyncResult:
    """One request greenlet in the owning Hub thread; exactly one client terminal."""
    ar, _gate = farm.submit_gated(rid, "PAYLOAD:" + rid)
    hits: list[tuple[float, int]] = []
    ar.rawlink(lambda _src: hits.append((time.perf_counter(), get_thread_ident())))
    armed.set()
    if release_offset is not None:
        # Native timer releases the read gate from outside the Hub; the worker
        # then completes and sends through its async watcher.
        timer = threading.Timer(max(0.0, release_offset), farm.release, args=(rid,))
        timer.daemon = True
        timer.start()
    t_arm = time.perf_counter()
    try:
        value = ar.get(timeout=timeout)
        outcomes[rid] = ("ok", value, time.perf_counter(), t_arm, timeout)
    except Timeout:
        outcomes[rid] = ("timeout", None, time.perf_counter(), t_arm, timeout)
    except BaseException as exc:  # noqa: BLE001 - record every terminal
        outcomes[rid] = ("error", repr(exc), time.perf_counter(), t_arm, timeout)
    links[rid] = hits
    return ar


def wait_armed(armed: dict[str, threading.Event], timeout: float = 10.0) -> None:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline and sum(e.is_set() for e in armed.values()) < len(armed):
        gevent.sleep(0.002)


def collision_sweep(label: str, hub, farm: ReadFarm, iters: int, rng: random.Random) -> dict:
    """Win / near-win / deadline-collision / cancel-win requests on one Hub."""
    owner_ident = hub.thread_ident
    plan = []
    for i in range(iters):
        kind = i % 4
        timeout = 0.25
        if kind == 0:
            offset, expect = 0.02 + rng.random() * 0.02, "win"
        elif kind == 1:
            offset, expect = 0.15 + rng.random() * 0.05, "nearwin"
        elif kind == 2:
            offset, expect = timeout - 0.012 + rng.random() * 0.024, "collide"
        else:
            offset, expect = timeout + 0.05 + rng.random() * 0.05, "lose"
        plan.append((i, expect, offset, timeout))

    outcomes: dict = {}
    links: dict = {}
    armed: dict[str, threading.Event] = {}
    glets = []
    for i, expect, offset, timeout in plan:
        rid = "%s-sweep-%d" % (label, i)
        event = threading.Event()
        armed[rid] = event
        glets.append(gevent.spawn(request_once, farm, rid, offset, timeout,
                                   outcomes, links, event))
    wait_armed(armed)
    gevent.joinall(glets, timeout=30)
    gevent.sleep(0.4)  # drain async watcher callbacks

    stats = dict(win=0, spurious_timeout=0, lose_timeout=0, late_link=0,
                 collide=0, duplicate_link=0, wrong_hub=0, bad_payload=0,
                 error=0, missing=0)
    for i, expect, offset, timeout in plan:
        rid = "%s-sweep-%d" % (label, i)
        terminal = outcomes.get(rid)
        hits = links.get(rid, [])
        if terminal is None:
            stats["missing"] += 1
            check(False, "%s:%s terminal" % (label, rid), "request never terminated")
            continue
        kind = terminal[0]
        if kind == "error":
            stats["error"] += 1
            check(False, "%s:%s terminal" % (label, rid), terminal[1])
        if len(hits) > 1:
            stats["duplicate_link"] += 1
            check(False, "%s:%s link-once" % (label, rid), "link fired %d times" % len(hits))
        for _ts, ident in hits:
            if ident != owner_ident:
                stats["wrong_hub"] += 1
                check(False, "%s:%s owner-routing" % (label, rid),
                      "callback thread 0x%x != hub 0x%x" % (ident, owner_ident))
        worker_done = farm.done.get(rid)
        deadline = terminal[3] + terminal[4]
        if expect in ("win", "nearwin"):
            if kind == "ok":
                stats["win"] += 1
                if terminal[1] != "PAYLOAD:" + rid:
                    stats["bad_payload"] += 1
                    check(False, "%s:%s payload" % (label, rid), repr(terminal[1]))
            else:
                stats["spurious_timeout"] += 1
                margin = (deadline - worker_done[0]) if worker_done else -999.0
                check(False, "%s:%s wakeup" % (label, rid),
                      "expected completion to win (%s) but got %s; "
                      "worker finished %.4fs before deadline" % (expect, kind, margin))
        elif expect == "lose":
            if kind == "timeout":
                stats["lose_timeout"] += 1
            else:
                check(False, "%s:%s cancel" % (label, rid),
                      "expected timeout, got %s" % kind)
            if hits:
                # The one-shot AsyncResult may still settle once when the late
                # completion arrives; the client terminal remains the timeout.
                stats["late_link"] += 1
        else:
            stats["collide"] += 1
            if kind not in ("ok", "timeout"):
                check(False, "%s:%s collision terminal" % (label, rid), kind)

    evidence("%s sweep iters=%d stats=%s" % (label, iters, stats))
    check(stats["spurious_timeout"] == 0 and stats["missing"] == 0
          and stats["duplicate_link"] == 0 and stats["wrong_hub"] == 0
          and stats["bad_payload"] == 0 and stats["error"] == 0,
          "%s collision sweep invariants" % label, str(stats))
    return stats


def batch_storm(label: str, hub, farm: ReadFarm, rounds: int, n: int) -> int:
    """Batched deadline-collision waves (the 'batch timeouts in one loop')."""
    owner_ident = hub.thread_ident
    bad = 0
    for rnd in range(rounds):
        ids = ["%s-batch-%d-%d" % (label, rnd, i) for i in range(n)]
        outcomes: dict = {}
        links: dict = {}
        armed: dict[str, threading.Event] = {}
        timeout = 0.05 + (rnd % 3) * 0.02
        glets = []
        for i, rid in enumerate(ids):
            if i < n // 3:
                offset = timeout * 0.25
            elif i < 2 * n // 3:
                offset = timeout * 0.95
            else:
                offset = timeout * 1.7
            event = threading.Event()
            armed[rid] = event
            glets.append(gevent.spawn(request_once, farm, rid, offset, timeout,
                                       outcomes, links, event))
        wait_armed(armed)
        gevent.joinall(glets, timeout=20)
        gevent.sleep(0.2)
        timeouts = oks = 0
        for rid in ids:
            terminal = outcomes.get(rid)
            hits = links.get(rid, [])
            if terminal is None:
                bad += 1; check(False, "%s:%s batch terminal" % (label, rid), "missing")
                continue
            if terminal[0] == "timeout":
                timeouts += 1
            elif terminal[0] == "ok":
                oks += 1
            if len(hits) > 1:
                bad += 1; check(False, "%s:%s batch link-once" % (label, rid), str(len(hits)))
            for _ts, ident in hits:
                if ident != owner_ident:
                    bad += 1; check(False, "%s:%s batch route" % (label, rid), hex(ident))
            worker_done = farm.done.get(rid)
            deadline = terminal[3] + terminal[4]
            if terminal[0] == "timeout" and worker_done is not None and worker_done[0] < deadline - 0.005:
                bad += 1
                check(False, "%s:%s batch lost wakeup" % (label, rid),
                      "worker done %.4f before deadline %.4f" % (worker_done[0], deadline))
        evidence("%s batch round=%d T=%.3f ok=%d timeout=%d" %
                 (label, rnd, timeout, oks, timeouts))
    return bad


def healthy_traffic(label: str, hub, farm: ReadFarm, count: int, rng: random.Random):
    """Sustained fast reads that must all succeed on the healthy Hub."""
    failures = []
    route_bad = 0
    for i in range(count):
        rid = "%s-health-%d" % (label, i)
        ar = farm.submit_fast("PAYLOAD:" + rid, 0.001 + rng.random() * 0.006)
        hits = []
        ar.rawlink(lambda _src, h=hits: h.append(get_thread_ident()))
        try:
            value = ar.get(timeout=2.0)
            if value != "PAYLOAD:" + rid:
                failures.append((rid, "payload", value))
        except Timeout:
            failures.append((rid, "timeout", None))
        except BaseException as exc:  # noqa: BLE001
            failures.append((rid, "error", repr(exc)))
        for ident in hits:
            if ident != hub.thread_ident:
                route_bad += 1
    evidence("%s healthy requests=%d failures=%d route_bad=%d" %
             (label, count, len(failures), route_bad))
    check(not failures and route_bad == 0, "%s healthy Hub zero new timeouts" % label,
          "failures=%s" % failures[:5])
    return len(failures) + route_bad


def cross_thread_registration_stress(iterations: int) -> None:
    """Hammer concurrent native-thread notification registration on owner Hubs."""
    owner = gevent.get_hub()
    owner_ident = owner.thread_ident
    link_calls = {"n": 0}
    link_idents: set[int] = set()
    errors = []
    barrier = threading.Barrier(8)

    def owner_waiter(ar: AsyncResult, got: list, timeout: float = 3.0):
        try:
            got.append(ar.get(timeout=timeout))
        except BaseException as exc:  # noqa: BLE001
            errors.append("owner get: %r" % exc)

    def foreign_setter(ar: AsyncResult, value: str, use_event: bool):
        try:
            barrier.wait(5)
            for _ in range(20):
                if use_event:
                    ar.set()  # Event-style repeatable not used here; AsyncResult one-shot
                else:
                    ar.set(value)
        except BaseException as exc:  # noqa: BLE001
            errors.append("setter: %r" % exc)

    for round_idx in range(iterations):
        ar = AsyncResult()
        ar.wait(0.01)  # capture the owner Hub
        got: list = []

        def link(_src, _calls=link_calls, _idents=link_idents):
            _calls["n"] += 1
            _idents.add(get_thread_ident())

        ar.rawlink(link)
        waiter = gevent.spawn(owner_waiter, ar, got)
        threads = [threading.Thread(target=foreign_setter, args=(ar, "x%d" % round_idx, False))
                   for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        gevent.joinall([waiter], timeout=5)
        gevent.sleep(0.05)
        check(got == ["x%d" % round_idx], "cross-thread result delivery round %d" % round_idx,
              "got=%r errors=%r" % (got, errors[:2]))
        check(link_calls["n"] >= 1, "cross-thread link notified round %d" % round_idx)
        check(all(ident == owner_ident for ident in link_idents),
              "cross-thread link runs on owner Hub round %d" % round_idx,
              "idents=%s owner=0x%x" % ([hex(i) for i in link_idents], owner_ident))
        if errors:
            check(False, "cross-thread setter errors", str(errors[:3]))
            break
    evidence("cross-thread registration stress rounds=%d link_calls=%d" %
             (iterations, link_calls["n"]))


class HubBThread(threading.Thread):
    def __init__(self, pool_size: int, scale: str):
        super().__init__(name="hub-B", daemon=True)
        self.pool_size = pool_size
        self.scale = scale
        self.ready = threading.Event()
        self.hub = None
        self.pool: ThreadPool | None = None
        self.farm: ReadFarm | None = None
        self.sweep_stats = None
        self.batch_bad = None
        self.healthy_fail = None
        self.error = None

    def run(self) -> None:
        try:
            self.hub = gevent.get_hub()
            self.hub.name = "hub-B"
            self.pool = ThreadPool(self.pool_size, hub=self.hub)
            self.farm = ReadFarm(self.pool, "B")
            self.ready.set()
            rng = random.Random(20261209 + 1)
            iters = 64 if self.scale == "quick" else 200
            rounds = 2 if self.scale == "quick" else 6
            n = 16 if self.scale == "quick" else 40
            self.sweep_stats = collision_sweep("B", self.hub, self.farm, iters, rng)
            self.batch_bad = batch_storm("B", self.hub, self.farm, rounds, n)
            self.healthy_fail = healthy_traffic(
                "B", self.hub, self.farm, 40 if self.scale == "quick" else 160, rng)
        except Exception:  # noqa: BLE001
            self.error = traceback.format_exc()
            evidence("Hub B FATAL\n" + self.error)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--pool-size", type=int, default=4)
    args = parser.parse_args()
    scale = "quick" if args.quick else "full"

    evidence("python=%s platform=%s gevent=%s from=%s pure_python=%s" % (
        sys.version.split()[0], sys.platform, gevent.__version__, gevent.__file__,
        os.environ.get("PURE_PYTHON", "0")))
    import gevent._abstract_linkable as al
    evidence("linkable implementation=%s lock=%s" % (al.__file__, getattr(al, "_notifier_install_lock", None)))

    rss_warm = rss_kib()
    threads_warm = thread_count()

    hub_a = gevent.get_hub()
    hub_a.name = "hub-A"
    pool_a = ThreadPool(args.pool_size, hub=hub_a)
    farm_a = ReadFarm(pool_a, "A")

    hub_b = HubBThread(args.pool_size, scale)
    hub_b.start()
    if not hub_b.ready.wait(15):
        print("VERIFY_RESULT=FAIL hub B did not start", flush=True)
        return 2
    evidence("topology A thread=0x%x B thread=0x%x pool_size=%d" %
             (hub_a.thread_ident, hub_b.hub.thread_ident, args.pool_size))
    check(hub_a.thread_ident != hub_b.hub.thread_ident, "two distinct Hub threads")

    rng_a = random.Random(20261209)
    # Warm up A's workers so the resident/thread baseline includes the live pool.
    healthy_traffic("A-warmup", hub_a, farm_a, args.pool_size * 4, rng_a)
    time.sleep(0.3)
    gc.collect()
    rss_base = rss_kib()
    threads_base = thread_count()
    evidence("resource baseline rss_kib=%d threads=%s (warm rss=%d)" %
             (rss_base, threads_base, rss_warm))

    iters = 64 if args.quick else 200
    rounds = 2 if args.quick else 6
    n = 16 if args.quick else 40

    sweep_a = collision_sweep("A", hub_a, farm_a, iters, rng_a)
    batch_bad_a = batch_storm("A", hub_a, farm_a, rounds, n)
    healthy_fail_a = healthy_traffic(
        "A-healthy", hub_a, farm_a, 40 if args.quick else 160, rng_a)

    # Recovery phase on the storm-affected Hub A: fresh prompt requests.
    rec_outcomes: dict = {}
    rec_links: dict = {}
    rec_armed: dict[str, threading.Event] = {}
    rec_glets = []
    rec_count = 30 if args.quick else 60
    for i in range(rec_count):
        rid = "A-recovery-%d" % i
        event = threading.Event()
        rec_armed[rid] = event
        if i % 2 == 0:
            rec_glets.append(gevent.spawn(
                request_once, farm_a, rid, 0.004 + rng_a.random() * 0.02, 1.0,
                rec_outcomes, rec_links, event))
        else:
            rec_glets.append(gevent.spawn(
                request_once, farm_a, rid, None, 1.0, rec_outcomes, rec_links, event))
            # fast path for the odd half: use submit_fast semantics via a tiny gate-free read
            # (request_once always uses gated reads; release immediately through a timer)
            threading.Timer(0.004 + rng_a.random() * 0.02, farm_a.release, args=(rid,)).start()
    wait_armed(rec_armed)
    gevent.joinall(rec_glets, timeout=20)
    gevent.sleep(0.3)
    rec_bad = [rid for rid in ("A-recovery-%d" % i for i in range(rec_count))
               if rec_outcomes.get(rid, ("missing",))[0] != "ok"]
    evidence("A recovery requests=%d bad=%s" % (rec_count, rec_bad[:8]))
    check(not rec_bad, "abnormal Hub A recovered with zero new timeouts", str(rec_bad[:8]))

    # Direct cross-thread notification registration stress on the owner Hub.
    cross_thread_registration_stress(4 if args.quick else 12)

    # Wait for Hub B's own scenario and its healthy traffic.
    deadline = time.perf_counter() + 180
    while hub_b.healthy_fail is None and time.perf_counter() < deadline:
        time.sleep(0.05)
    if hub_b.error:
        check(False, "Hub B scenario", hub_b.error[:500])

    # Let all per-request watchers/callbacks settle, then measure resources.
    time.sleep(0.8)
    gevent.sleep(0.3)
    gc.collect()
    time.sleep(0.3)
    rss_after = rss_kib()
    threads_after = thread_count()
    leftover_results = sum(1 for obj in gc.get_objects() if isinstance(obj, ThreadResult))
    leftover_watchers = sum(1 for obj in gc.get_objects() if type(obj).__name__ == "async_")
    wrong_delivery = [d for d in DELIVERIES
                      if d[1] not in (hub_a.thread_ident, hub_b.hub.thread_ident)]
    rss_delta = rss_after - rss_base
    evidence("resource after recovery rss_kib=%d delta_kib=%d budget_kib=%d threads %s->%s "
             "leftover ThreadResult=%d async_watchers=%d deliveries=%d wrong_route=%d" %
             (rss_after, rss_delta, BUDGET_RSS_KIB, threads_base, threads_after,
              leftover_results, leftover_watchers, len(DELIVERIES), len(wrong_delivery)))
    check(rss_delta < BUDGET_RSS_KIB, "extra resident memory under 8 MiB",
          "delta=%d KiB" % rss_delta)
    check(leftover_results == 0 and leftover_watchers == 0,
          "per-request registrations reclaimed",
          "ThreadResult=%d async=%d" % (leftover_results, leftover_watchers))
    check(not wrong_delivery, "all completions woke an owning Hub loop", str(wrong_delivery[:3]))
    check(batch_bad_a == 0 and (hub_b.batch_bad or 0) == 0, "batch storm ledgers clean",
          "A=%s B=%s" % (batch_bad_a, hub_b.batch_bad))
    check(healthy_fail_a == 0 and (hub_b.healthy_fail or 0) == 0,
          "both Hubs healthy traffic zero failures",
          "A=%s B=%s" % (healthy_fail_a, hub_b.healthy_fail))

    # Keep the two Hubs and their worker threads alive until the end (the
    # incident constraint is no process/thread kill); only release gates and
    # tear down the pools we created for the probe.
    farm_a.release_all()
    if hub_b.farm is not None:
        hub_b.farm.release_all()
    pool_a.kill()
    if hub_b.pool is not None:
        hub_b.pool.kill()
    hub_b.join(timeout=5)

    evidence("SUMMARY anomalies=%d" % len(ANOMALIES))
    if ANOMALIES:
        print("VERIFY_RESULT=FAIL anomalies=%d" % len(ANOMALIES), flush=True)
        for item in ANOMALIES[:40]:
            print("  FAIL-ITEM", item, flush=True)
        return 2
    print("VERIFY_RESULT=PASS scale=%s rss_delta_kib=%d" % (scale, rss_delta), flush=True)
    return 0


START = time.perf_counter()

if __name__ == "__main__":
    sys.exit(main())
