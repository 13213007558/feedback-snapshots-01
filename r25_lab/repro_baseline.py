"""R25 faithful reproduction (stock gevent ThreadPool, single FIFO lane).

Models the incident: a gevent service dispatches a wave of slow *file
checks* to its native ThreadPool, saturating every worker. While at least
two long checks are genuinely resident, short (few-ms) checks are submitted
to the SAME pool, and a cooperative network-only path is probed as control.

Prints a same-window telemetry record (thread CPU time, wait queue depth,
completion receipts) and the acceptance verdict.
"""
import json
import os
import pathlib
import statistics
import sys
import tempfile
import threading
import time

import gevent
from gevent.threadpool import ThreadPool
from gevent.server import StreamServer
from gevent import socket as gsocket

MONO = time.monotonic
NATIVE_SLEEP = time.sleep  # probe process is not monkey-patched; this blocks a native worker

LONG_HOLD_S = 0.22          # real native-thread occupancy per slow file check
LONG_COUNT = 260            # ~260*0.22 / 10 workers ~= 5.7s of full saturation
SHORT_CONCURRENCY = 10
SHORT_TARGET = 240
WINDOW_SETTLE_S = 0.8       # let the long wave saturate before measuring shorts
SHORT_DURATION_S = 6.0
THREAD_LIMIT = 12
P99_LIMIT_MS = 40.0


def percentile(values, q):
    if not values:
        return float("nan")
    vals = sorted(values)
    idx = min(len(vals) - 1, int(round((q / 100.0) * (len(vals) - 1))))
    return vals[idx]


class Telemetry:
    def __init__(self):
        self.lock = threading.Lock()
        self.receipts = []          # completion receipts (all tasks)
        self.queue_samples = []    # (t, unfinished, queued)
        self.thread_samples = []   # (t, active_count)
        self.long_resident_samples = []  # (t, resident_long_workers)
        self.long_idents = set()
        self.long_resident = 0

    def receipt(self, rec):
        with self.lock:
            self.receipts.append(rec)

    def sample_queues(self, pool, t0):
        with self.lock:
            self.queue_samples.append((round(MONO() - t0, 4),
                                      pool.__len__(),
                                      pool.task_queue.qsize()))
            self.thread_samples.append((round(MONO() - t0, 4), threading.active_count()))
            self.long_resident_samples.append((round(MONO() - t0, 4), self.long_resident))


def build_file_tree(root):
    files = []
    for i in range(160):
        p = pathlib.Path(root) / f"check-{i:04d}.dat"
        p.write_bytes((f"file-check-{i}\n" * 120).encode())  # ~1.5 KB real bytes
        files.append(p)
    return files


def make_long_check(tel, files):
    def long_check(batch_idx, item_idx):
        t0 = MONO()
        tid = threading.get_ident()
        cpu0 = time.thread_time()
        with tel.lock:
            tel.long_idents.add(tid)
            tel.long_resident += 1
        ok = False
        err = None
        try:
            # Real file-check work: stat + read a spread of fixture files.
            base = (item_idx * 13) % len(files)
            total = 0
            for k in range(6):
                p = files[(base + k * 7) % len(files)]
                st = p.stat()
                data = p.read_bytes()
                total += st.st_size + len(data)
                assert st.st_size == len(data)
            # The slow part: genuinely block the native worker (kernel sleep).
            NATIVE_SLEEP(LONG_HOLD_S)
            ok = total > 0
            return {"batch": batch_idx, "item": item_idx, "bytes": total}
        except BaseException as exc:  # noqa: BLE001
            err = repr(exc)
            raise
        finally:
            cpu_s = time.thread_time() - cpu0
            end = MONO()
            with tel.lock:
                tel.long_resident -= 1
                tel.long_idents.discard(tid)
            tel.receipt(dict(kind="long", batch=batch_idx, item=item_idx, tid=tid,
                             start=round(t0, 6), end=round(end, 6),
                             wall_ms=round((end - t0) * 1000, 2),
                             cpu_ms=round(cpu_s * 1000, 3), ok=ok, error=err))
    return long_check


def make_short_check(tel, files):
    def short_check(i):
        t0 = MONO()
        tid = threading.get_ident()
        cpu0 = time.thread_time()
        p = files[i % len(files)]
        st = p.stat()
        data = p.read_bytes()
        assert st.st_size == len(data) and data
        end = MONO()
        tel.receipt(dict(kind="short", item=i, tid=tid,
                         start=round(t0, 6), end=round(end, 6),
                         wall_ms=round((end - t0) * 1000, 3),
                         cpu_ms=round((time.thread_time() - cpu0) * 1000, 3), ok=True))
        return len(data)
    return short_check


class NetControl:
    """Cooperative hub-only network path.

    Prefers a real loopback TCP echo server (the service shape from the
    prompt); falls back to a gevent socketpair echo link when the sandbox
    forbids listening sockets (my local verification commands). Either way
    the path uses only the gevent hub I/O loop, never the native pool.
    """

    def __init__(self):
        self.kind = None
        self.port = None
        self.server = None
        self._cli = None
        self._srv = None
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

    def roundtrip(self, payload=b"ping" * 16):
        t0 = MONO()
        if self.kind == "tcp-loopback":
            sock = gsocket.create_connection(("127.0.0.1", self.port), timeout=2)
            try:
                sock.sendall(payload)
                buf = b""
                while len(buf) < len(payload):
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise RuntimeError("closed")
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
                        raise RuntimeError("closed")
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


def net_load(net, duration_s, latencies, stop):
    end = MONO() + duration_s
    while MONO() < end and not stop.is_set():
        try:
            latencies.append(net.roundtrip())
        except Exception as exc:  # noqa: BLE001
            latencies.append(float("nan"))
            print("net error", exc, file=sys.stderr)
        gevent.sleep(0.002)


def main():
    root = tempfile.mkdtemp(prefix="r25-files-")
    files = build_file_tree(root)
    tel = Telemetry()
    pool = ThreadPool(10)  # service pool sized to the 12-thread process budget
    long_check = make_long_check(tel, files)
    short_check = make_short_check(tel, files)
    net = NetControl()
    print("NET_CONTROL kind=%s" % net.kind, flush=True)

    # --- network baseline BEFORE saturation ---
    net_base = [net.roundtrip() for _ in range(60)]
    gevent.sleep(0.05)

    t0 = MONO()
    state = {"short_lat": [], "short_done": 0, "short_errors": []}
    stop_net = threading.Event()  # only used as a plain flag from greenlets

    # --- long wave: keep the pool saturated for the whole measurement ---
    long_results = []

    def long_feeder():
        for i in range(LONG_COUNT):
            res = pool.spawn(long_check, 0, i)
            long_results.append(res)
            gevent.sleep(0)  # let the hub dispatch; spawn itself backpressures

    feeder = gevent.spawn(long_feeder)

    # telemetry sampler greenlet
    sampling_stop = False

    def sampler():
        while not sampling_stop:
            tel.sample_queues(pool, t0)
            gevent.sleep(0.02)

    sampler_g = gevent.spawn(sampler)

    gevent.sleep(WINDOW_SETTLE_S)

    # --- short load during saturation (closed loop, N concurrent callers) ---
    short_start = MONO()

    def short_worker(wid):
        i = wid
        end = short_start + SHORT_DURATION_S
        while MONO() < end:
            idx = state["short_done"]
            state["short_done"] += 1
            t = MONO()
            try:
                pool.spawn(short_check, idx).get(timeout=5)
                state["short_lat"].append((MONO() - t) * 1000.0)
            except Exception as exc:  # noqa: BLE001
                state["short_errors"].append(repr(exc))
                state["short_lat"].append(5000.0)
            i += SHORT_CONCURRENCY

    short_greenlets = [gevent.spawn(short_worker, w) for w in range(SHORT_CONCURRENCY)]

    # network control during the same saturated window
    net_sat = []
    net_g = gevent.spawn(net_load, net, SHORT_DURATION_S + 0.5, net_sat, stop_net)

    gevent.joinall(short_greenlets, timeout=SHORT_DURATION_S + 5)
    short_end = MONO()
    sampling_stop = True
    gevent.joinall([sampler_g, net_g], timeout=5)

    # let the long wave fully finish (already-started checks must complete)
    feeder.get(timeout=30)
    gevent.joinall(long_results, timeout=30, raise_error=True)
    pool.join()
    pool.kill()
    net.stop()

    # --- aggregate ---
    short_lat = [x for x in state["short_lat"] if x == x]
    net_base_ok = [x for x in net_base if x == x]
    net_sat_ok = [x for x in net_sat if x == x]
    long_recs = [r for r in tel.receipts if r["kind"] == "long"]
    short_recs = [r for r in tel.receipts if r["kind"] == "short"]
    resident = [n for _, n in tel.long_resident_samples]
    thread_max = max((c for _, c in tel.thread_samples), default=1)
    qpeak = max((q for _, _, q in tel.queue_samples), default=0)
    unfin_peak = max((u for _, u, _ in tel.queue_samples), default=0)
    long_cpu = [r["cpu_ms"] for r in long_recs]

    p99 = percentile(short_lat, 99)
    p50 = percentile(short_lat, 50)
    over40 = sum(1 for x in short_lat if x >= P99_LIMIT_MS)

    record = dict(
        mode="baseline-stock-single-lane",
        window_s=round(short_end - short_start, 3),
        short_count=len(short_lat), short_errors=state["short_errors"][:5],
        short_p50_ms=round(p50, 2), short_p99_ms=round(p99, 2),
        short_max_ms=round(max(short_lat, default=0), 2),
        short_ge_40ms=over40,
        long_started=len(long_results), long_receipts=len(long_recs),
        long_all_ok=all(r["ok"] for r in long_recs),
        long_resident_min=min(resident, default=0),
        long_resident_peak=max(resident, default=0),
        long_cpu_ms_sum=round(sum(long_cpu), 1),
        long_cpu_ms_max=round(max(long_cpu, default=0), 2),
        queue_peak_queued=qpeak, queue_peak_unfinished=unfin_peak,
        native_threads_max=thread_max,
        net_base_p50_ms=round(percentile(net_base_ok, 50), 3),
        net_base_p99_ms=round(percentile(net_base_ok, 99), 3),
        net_sat_p50_ms=round(percentile(net_sat_ok, 50), 3),
        net_sat_p99_ms=round(percentile(net_sat_ok, 99), 3),
        files_root=root,
    )
    print("R25_TELEMETRY " + json.dumps(record, ensure_ascii=False))
    print("VERDICT baseline: short P99=%.2fms (limit %.0f) threads_max=%d (limit %d) "
          "long_resident_min=%d long_complete=%s net_p99_base=%.2f sat=%.2f"
          % (p99, P99_LIMIT_MS, thread_max, THREAD_LIMIT,
             record["long_resident_min"], record["long_all_ok"],
             record["net_base_p99_ms"], record["net_sat_p99_ms"]))
    fail = []
    if p99 >= P99_LIMIT_MS:
        fail.append("short_p99>=40ms")
    if thread_max > THREAD_LIMIT:
        fail.append("threads>12")
    if record["long_resident_min"] < 2:
        fail.append("fewer-than-2-long-resident-sampled")
    if not record["long_all_ok"] or len(long_recs) != LONG_COUNT:
        fail.append("long checks did not all complete")
    print("BASELINE_FAILURES=" + ",".join(fail) if fail else "BASELINE_PASS(unexpected)")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
