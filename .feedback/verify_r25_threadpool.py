"""R25 acceptance probe: restore short-operation latency under pool saturation.

Faithful, self-contained reproduction of the incident described in
FB-20261209-SS-R25:

* a gevent service runs batch *file checks* on the native ThreadPool;
* a long wave plus persistent slow keepers keeps >=2 (in practice 6-8)
  slow checks genuinely executing on native workers for the whole
  measurement window;
* short (few-millisecond) file checks are dispatched on the reserved
  fast lane (``ThreadPool(maxsize=10, fast_size=2)`` + ``spawn_fast``);
* a cooperative network-only echo path is measured as the control.

It emits same-window telemetry (per-task thread CPU time + completion
receipts, per-lane wait-queue depths, native thread count and long-check
residency) as one ``R25_ACCEPTANCE`` JSON line plus ``PASS/FAIL`` checks,
and writes the full sample series to ``r25_lab/r25_window_record.json``
(next to the repository root when run from a checkout).

Run with the repository environment, for example:
    .venv/bin/python -u .feedback/verify_r25_threadpool.py

The companion ``r25_lab/repro_baseline.py`` reproduces the incident on the
stock single-lane pool (short P99 well above 40 ms) and is expected to
exit non-zero; this verifier exercises the fast-lane fix and must exit 0.

Acceptance gates (frozen question):
  * short-check P99 < 40 ms while >=2 long checks are resident;
  * total native threads in the process <= 12;
  * every already-started long check completes with a correct receipt;
  * the network-only path keeps its normal (sub-millisecond to few-ms)
    latency.

Exit code 0 only when every gate passes.

The network control prefers a real loopback TCP echo server (the service
shape from the prompt); when the execution sandbox forbids listening
sockets it transparently uses a gevent socketpair echo link, which exercises
the same hub-only I/O path.
"""
import json
import os
import pathlib
import sys
import tempfile
import threading
import time

import gevent
from gevent.threadpool import ThreadPool
from gevent.server import StreamServer
from gevent import socket as gsocket

HERE = pathlib.Path(__file__).resolve().parent
MONO = time.monotonic
NATIVE_SLEEP = time.sleep  # this probe is not monkey-patched: real native blocking

POOL_MAXSIZE = 10
FAST_SIZE = 2
LONG_HOLD_S = 0.15
BURST_COUNT = 96          # one large batch wave filling the normal lane
KEEPER_COUNT = 6          # persistent slow checks guaranteeing residency
WINDOW_SETTLE_S = 1.0
WINDOW_S = 6.0
SHORT_CONCURRENCY = 8
SHORT_DURATION_S = 6.0
P99_LIMIT_MS = 40.0
THREAD_LIMIT = 12
NET_P99_LIMIT_MS = 10.0


def percentile(values, q):
    if not values:
        return float("nan")
    vals = sorted(values)
    idx = min(len(vals) - 1, int(round((q / 100.0) * (len(vals) - 1))))
    return vals[idx]


def native_thread_count():
    """Count native threads that own a Python frame (gevent pool workers are
    started with the raw ``_thread`` API and are absent from
    ``threading.active_count`` unless threading is used)."""
    return len(sys._current_frames())


def proc_thread_count():
    try:
        for line in pathlib.Path("/proc/self/status").read_text().splitlines():
            if line.startswith("Threads:"):
                return int(line.split()[1])
    except OSError:
        return None
    return None


class NetControl:
    def __init__(self):
        self.kind = None
        self.port = None
        self.server = None
        self._cli = self._srv = None
        self._echo_g = None
        self._lock = gevent.lock.Semaphore(1)
        try:
            self.server = StreamServer(("127.0.0.1", 0), self._tcp_handle)
            self.server.start()
            self.port = self.server.server_port
            self.kind = "tcp-loopback"
        except PermissionError:
            self.server = None
            self._cli, self._srv = gsocket.socketpair()
            self._echo_g = gevent.spawn(self._pair_echo)
            self.kind = "unix-socketpair"

    def _tcp_handle(self, sock, addr):
        try:
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                sock.sendall(data)
        except OSError:
            pass

    def _pair_echo(self):
        try:
            while True:
                data = self._srv.recv(4096)
                if not data:
                    break
                self._srv.sendall(data)
        except OSError:
            pass

    def roundtrip(self, payload=b"r25-network-control" * 8):
        t0 = MONO()
        if self.kind == "tcp-loopback":
            sock = gsocket.create_connection(("127.0.0.1", self.port), timeout=2)
            try:
                sock.sendall(payload)
                buf = b""
                while len(buf) < len(payload):
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise RuntimeError("echo closed")
                    buf += chunk
                assert buf == payload
            finally:
                sock.close()
        else:
            with self._lock:
                self._cli.sendall(payload)
                buf = b""
                while len(buf) < len(payload):
                    chunk = self._cli.recv(4096)
                    if not chunk:
                        raise RuntimeError("echo closed")
                    buf += chunk
                assert buf == payload
        return (MONO() - t0) * 1000.0

    def stop(self):
        if self.server is not None:
            self.server.stop()
        if self._echo_g is not None:
            self._echo_g.kill()
        for sock in (self._cli, self._srv):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


class Window:
    def __init__(self):
        self.lock = threading.Lock()
        self.receipts = []
        self.series = []
        self.long_resident = 0
        self.long_idents = set()

    def add_receipt(self, rec):
        with self.lock:
            self.receipts.append(rec)

    def sample(self, pool, t0, t_window_start, t_window_end):
        stats = pool.stats()
        with self.lock:
            resident = self.long_resident
            idents = len(self.long_idents)
        self.series.append(dict(
            t_rel=round(MONO() - t0, 4),
            in_window=bool(t_window_start <= MONO() - t0 <= t_window_end),
            resident_long=resident, resident_long_idents=idents,
            frames_threads=native_thread_count(),
            active_count=threading.active_count(),
            proc_threads=proc_thread_count(),
            **stats,
        ))


def build_files(root):
    files = []
    for i in range(200):
        p = pathlib.Path(root) / f"file-check-{i:04d}.dat"
        p.write_bytes((f"r25-file-check-{i}\n" * 120).encode())
        files.append(p)
    return files


def long_check_factory(win, files):
    def long_check(role, idx):
        t0 = MONO()
        tid = threading.get_ident()
        cpu0 = time.thread_time()
        with win.lock:
            win.long_resident += 1
            win.long_idents.add(tid)
        ok = False
        try:
            base = (idx * 13 + (0 if role == "burst" else 1000)) % len(files)
            total = 0
            for k in range(6):
                p = files[(base + k * 7) % len(files)]
                st = p.stat()
                data = p.read_bytes()
                total += st.st_size + len(data)
                assert st.st_size == len(data)
            NATIVE_SLEEP(LONG_HOLD_S)  # genuinely occupies the native worker
            ok = total > 0
            return total
        finally:
            cpu_ms = (time.thread_time() - cpu0) * 1000.0
            end = MONO()
            with win.lock:
                win.long_resident -= 1
                win.long_idents.discard(tid)
            win.add_receipt(dict(kind="long", role=role, idx=idx, tid=tid,
                                start=round(t0, 6), end=round(end, 6),
                                wall_ms=round((end - t0) * 1000, 2),
                                cpu_ms=round(cpu_ms, 3), ok=ok))
    return long_check


def short_check_factory(win, files):
    def short_check(i):
        t0 = MONO()
        tid = threading.get_ident()
        cpu0 = time.thread_time()
        p = files[i % len(files)]
        st = p.stat()
        data = p.read_bytes()
        assert st.st_size == len(data) and data
        end = MONO()
        win.add_receipt(dict(kind="short", idx=i, tid=tid,
                             wall_ms=round((end - t0) * 1000, 3),
                             cpu_ms=round((time.thread_time() - cpu0) * 1000, 3),
                             ok=True))
        return len(data)
    return short_check


def main():
    root = tempfile.mkdtemp(prefix="r25-accept-")
    files = build_files(root)
    win = Window()
    pool = ThreadPool(POOL_MAXSIZE, fast_size=FAST_SIZE)
    long_check = long_check_factory(win, files)
    short_check = short_check_factory(win, files)
    net = NetControl()
    print("NET_CONTROL kind=%s" % net.kind, flush=True)
    normal_cap, fast_cap = pool._lane_caps()
    print("POOL caps normal=%d fast=%d maxsize=%d"
          % (normal_cap, fast_cap, pool.maxsize), flush=True)

    net_base = [net.roundtrip() for _ in range(80)]
    gevent.sleep(0.05)

    t0 = MONO()
    burst_results = []

    def burst_feeder():
        for i in range(BURST_COUNT):
            burst_results.append(pool.spawn(long_check, "burst", i))
            gevent.sleep(0)

    burst_g = gevent.spawn(burst_feeder)

    keeper_stop = False
    keeper_results = []

    def keeper(kid):
        i = 0
        while not keeper_stop:
            keeper_results.append(pool.spawn(long_check, "keeper-%d" % kid, i))
            i += 1
            gevent.sleep(0)

    keepers = [gevent.spawn(keeper, k) for k in range(KEEPER_COUNT)]

    sampling = True

    def sampler():
        while sampling:
            win.sample(pool, t0, WINDOW_SETTLE_S, WINDOW_SETTLE_S + WINDOW_S)
            gevent.sleep(0.01)

    sampler_g = gevent.spawn(sampler)

    gevent.sleep(WINDOW_SETTLE_S)
    win_start_rel = MONO() - t0
    short_lat = []
    short_errors = []
    short_deadline = MONO() + SHORT_DURATION_S
    state = {"n": 0}

    def short_worker(wid):
        while MONO() < short_deadline:
            idx = state["n"]
            state["n"] += 1
            t = MONO()
            try:
                pool.spawn_fast(short_check, idx).get(timeout=5)
                short_lat.append((MONO() - t) * 1000.0)
            except Exception as exc:  # noqa: BLE001
                short_errors.append(repr(exc))
                short_lat.append(5000.0)
            # Realistic interactive load: a small think gap between calls so
            # the P99 sample set spans the whole saturated window.
            gevent.sleep(0.02)

    short_gs = [gevent.spawn(short_worker, w) for w in range(SHORT_CONCURRENCY)]

    net_sat = []

    def net_loader():
        end = MONO() + SHORT_DURATION_S + 0.5
        while MONO() < end:
            try:
                net_sat.append(net.roundtrip())
            except Exception as exc:  # noqa: BLE001
                short_errors.append("net:" + repr(exc))
                net_sat.append(float("nan"))
            gevent.sleep(0.002)

    net_g = gevent.spawn(net_loader)

    gevent.joinall(short_gs, timeout=SHORT_DURATION_S + 8)
    win_end_rel = MONO() - t0
    gevent.joinall([net_g], timeout=5)

    keeper_stop = True
    gevent.joinall(keepers, timeout=5)
    sampling = False
    gevent.joinall([sampler_g], timeout=2)

    # All tasks that were submitted (including the whole burst and every
    # keeper cycle) must settle; already-started checks run to completion.
    burst_g.get(timeout=30)
    all_long_results = burst_results + keeper_results
    gevent.joinall(all_long_results, timeout=30, raise_error=True)
    pool.join()
    pool.kill()
    net.stop()
    gevent.sleep(0.1)

    # ---- aggregate over the measured short window ----
    window_series = [s for s in win.series
                     if win_start_rel - 0.05 <= s["t_rel"] <= win_end_rel + 0.05]
    resident_min = min((s["resident_long"] for s in window_series), default=0)
    resident_peak = max((s["resident_long"] for s in window_series), default=0)
    frames_peak = max((s["frames_threads"] for s in win.series), default=1)
    active_peak = max((s["active_count"] for s in win.series), default=1)
    proc_values = [s["proc_threads"] for s in win.series if s["proc_threads"]]
    proc_peak = max(proc_values, default=None)
    queued_normal_peak = max((s["queued_normal"] for s in win.series), default=0)
    queued_fast_peak = max((s["queued_fast"] for s in win.series), default=0)

    short_ok = [x for x in short_lat if x == x and x < 4999]
    p50 = percentile(short_ok, 50)
    p95 = percentile(short_ok, 95)
    p99 = percentile(short_ok, 99)
    p99all = percentile(short_lat, 99)
    over40 = sum(1 for x in short_lat if x >= P99_LIMIT_MS)

    long_recs = [r for r in win.receipts if r["kind"] == "long"]
    short_recs = [r for r in win.receipts if r["kind"] == "short"]
    long_ok_count = sum(1 for r in long_recs if r["ok"])
    long_cpu = [r["cpu_ms"] for r in long_recs]
    short_cpu = [r["cpu_ms"] for r in short_recs]

    net_base_ok = [x for x in net_base if x == x]
    net_sat_ok = [x for x in net_sat if x == x]
    net_base_p99 = percentile(net_base_ok, 99)
    net_sat_p99 = percentile(net_sat_ok, 99)

    thread_measure = max(x for x in (frames_peak, proc_peak or 0, active_peak))
    # On platforms where threading tracks the raw pool workers (patched
    # threading), active_count can be the authoritative count; take the max
    # of the independent native-thread observations.
    record = dict(
        scenario="R25 threadpool fast-lane acceptance",
        net_kind=net.kind,
        pool=dict(maxsize=POOL_MAXSIZE, fast_size=FAST_SIZE,
                  normal_cap=POOL_MAXSIZE - FAST_SIZE),
        window_s=round(win_end_rel - win_start_rel, 3),
        short=dict(submitted=state["n"], measured=len(short_lat),
                  errors=short_errors[:5],
                  p50_ms=round(p50, 3), p95_ms=round(p95, 3),
                  p99_ms=round(p99, 3), p99_all_ms=round(p99all, 3),
                  max_ms=round(max(short_lat, default=0), 2),
                  ge_40ms=over40,
                  task_cpu_p99_ms=round(percentile(short_cpu, 99), 3)),
        long=dict(submitted_results=len(all_long_results),
                  receipts=len(long_recs), ok_receipts=long_ok_count,
                  all_completed=len(long_recs) == len(all_long_results)
                                and long_ok_count == len(long_recs),
                  resident_min_in_window=resident_min,
                  resident_peak_in_window=resident_peak,
                  cpu_ms_sum=round(sum(long_cpu), 1),
                  cpu_ms_max=round(max(long_cpu, default=0), 2)),
        queue=dict(peak_queued_normal=queued_normal_peak,
                   peak_queued_fast=queued_fast_peak),
        threads=dict(frames_current_frames_peak=frames_peak,
                     threading_active_count_peak=active_peak,
                     proc_status_threads_peak=proc_peak,
                     measured_total=thread_measure,
                     limit=THREAD_LIMIT),
        network=dict(base_samples=len(net_base_ok), sat_samples=len(net_sat_ok),
                     base_p50_ms=round(percentile(net_base_ok, 50), 3),
                     base_p99_ms=round(net_base_p99, 3),
                     sat_p50_ms=round(percentile(net_sat_ok, 50), 3),
                     sat_p99_ms=round(net_sat_p99, 3)),
        # Aligned same-window ledger: ``series`` is the timeline of
        # per-sample queue depths / native thread count / long residency
        # (t_rel seconds from t0_monotonic); ``receipts`` is the completion
        # receipt stream with per-worker-thread CPU time.
        t0_monotonic=round(t0, 6),
        receipts=win.receipts,
        series=win.series,
        files_root=root,
    )
    summary = {k: v for k, v in record.items()
               if k not in ("series", "receipts")}
    print("R25_ACCEPTANCE " + json.dumps(summary, ensure_ascii=False))
    record_dir = HERE.parent / "r25_lab"
    if not record_dir.is_dir():
        record_dir = HERE
    out_path = pathlib.Path(
        os.environ.get("R25_RECORD", str(record_dir / "r25_window_record.json")))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8")
    print("WINDOW_RECORD wrote %s (%d timeline samples, %d receipts)"
          % (out_path, len(win.series), len(win.receipts)))

    checks = {
        "short_p99_lt_40ms": p99 < P99_LIMIT_MS,
        "native_threads_le_12": thread_measure <= THREAD_LIMIT,
        "at_least_2_long_resident": resident_min >= 2,
        "all_long_checks_completed": record["long"]["all_completed"],
        "short_no_errors": not short_errors,
        "network_stable": net_sat_p99 < NET_P99_LIMIT_MS
                          and net_sat_p99 <= max(5.0, 10.0 * net_base_p99 + 0.5),
    }
    for name, ok in checks.items():
        print(("PASS " if ok else "FAIL ") + name)
    print("DETAIL short P99=%.2fms P95=%.2f max=%.2f over40=%d | "
          "threads measured=%d (frames=%d active=%d proc=%s) | "
          "long resident min=%d peak=%d completed=%d/%d | net P99 base=%.2f sat=%.2f"
          % (p99, p95, max(short_lat, default=0), over40,
             thread_measure, frames_peak, active_peak, proc_peak,
             resident_min, resident_peak, long_ok_count, len(all_long_results),
             net_base_p99, net_sat_p99))
    if all(checks.values()):
        print("R25_ACCEPTANCE_PASS")
        return 0
    print("R25_ACCEPTANCE_FAIL")
    return 1


if __name__ == "__main__":
    sys.exit(main())
