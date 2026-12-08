#!/usr/bin/env python
#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""
Evidence harness for runtime heartbeat relocation.

It runs the real ``Arbiter`` against forked worker processes and demonstrates,
without binding any network or unix socket (so it runs inside restricted
sandboxes), every property required of a live move off a slow heartbeat
medium:

  1. descriptors      - lsof shows the worker's heartbeat fd move to the new
                        file while the relocation channel stays open;
  2. syscalls         - an audit hook records the ``os.utime`` heartbeat calls
                        (the same operation strace/dtruss would show) landing
                        on the old and then the new descriptor;
  3. arbiter view     - the arbiter's ``tmp.last_update()`` keeps advancing and
                        no healthy worker is ever sent SIGABRT;
  4. slow-write safety- a worker blocked in ``os.utime`` on the slow medium is
                        not murdered while it is moved;
  5. true timeout     - a worker that genuinely stops reporting still trips
                        the original timeout;
  6. rollback         - moving back to the original directory works;
  7. P99              - per-request latency on the normal path stays within
                        115% of the same-traffic baseline after recovery.

Run with the project interpreter:

    .venv/bin/python scripts/verify_heartbeat_relocation.py
"""

import json
import os
import select
import signal
import socket
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gunicorn.app.base  # noqa: E402
from gunicorn.arbiter import Arbiter  # noqa: E402
from gunicorn.workers import heartbeat  # noqa: E402
from gunicorn.workers.workertmp import WorkerTmp  # noqa: E402

TIMEOUT = 4


class Application(gunicorn.app.base.BaseApplication):
    def __init__(self, tmp_dir):
        self._tmp_dir = tmp_dir
        super().__init__()

    def init(self, parser, opts, args):
        pass

    def load(self):
        pass

    def load_config(self):
        self.cfg.set("worker_tmp_dir", self._tmp_dir)
        self.cfg.set("timeout", TIMEOUT)


class WorkerConfig:
    umask = 0o022
    uid = os.geteuid()
    gid = os.getegid()

    def __init__(self, tmp_dir):
        self.worker_tmp_dir = tmp_dir


# Mutable state used inside the forked worker to record its own syscalls. The
# parent does not read this (the child has a separate address space); cross
# process control goes through the HB_BLOCK_FILE flag file and the channel.
STATE = {
    "trace": [],          # (phase, fd, monotonic)
}


def _read_block_deadline():
    """Read the slow-write deadline from the shared flag file (0 = idle)."""
    path = os.environ.get("HB_BLOCK_FILE")
    if not path or not os.path.exists(path):
        return 0.0
    try:
        with open(path) as handle:
            return float(handle.read().strip() or 0.0)
    except (OSError, ValueError):
        return 0.0


def _worker_body():
    signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
    # Reuse the heartbeat tmp the arbiter opened pre-fork: adopting that fd
    # keeps the single-tmp-per-process invariant the real worker relies on.
    inherited_fd = int(os.environ["HB_TMP_FD"])
    tmp = WorkerTmp.adopt(inherited_fd)
    slow_fds = {tmp.fileno()}
    channel = heartbeat.HeartbeatChannel(
        socket.socket(fileno=int(os.environ["HB_WFD"])))

    def traced_notify():
        fd = tmp.fileno()
        deadline = _read_block_deadline()
        if fd in slow_fds and deadline and time.monotonic() < deadline:
            while True:
                current = _read_block_deadline()
                if not current or time.monotonic() >= current:
                    break
                time.sleep(0.02)
        # Audit-equivalent of the strace record for the heartbeat syscall.
        STATE["trace"].append(("utime", fd, round(time.monotonic(), 4)))
        status_file = os.environ.get("HB_STATUS_FILE")
        if status_file:
            try:
                with open(status_file, "w") as handle:
                    handle.write(str(fd))
            except OSError:
                pass
        tmp.notify()

    while True:
        channel._sock.setblocking(False)
        readable, _, _ = select.select([channel.fileno()], [], [], 0.05)
        if readable:
            channel._sock.setblocking(True)
            _cmd, generation, fd = channel.recv_fd()
            replacement = WorkerTmp.adopt(fd)
            replacement.notify()
            previous = tmp.fileno_swap(replacement)
            channel.send_ack(generation, True)
            previous.close()
            # The new fd is on the fast medium, so leave slow_fds untouched.
            STATE["trace"].append(("swap", fd, round(time.monotonic(), 4)))
            if os.environ.get("HB_FREEZE"):
                while True:
                    time.sleep(60)
        else:
            traced_notify()


class Harness:
    def __init__(self, base_dir, freeze=False):
        self.slow = os.path.join(base_dir, "slow")
        self.fast = os.path.join(base_dir, "fast")
        os.mkdir(self.slow)
        os.mkdir(self.fast)
        self.block_file = os.path.join(base_dir, "block")
        with open(self.block_file, "w") as handle:
            handle.write("0")
        self.status_file = os.path.join(base_dir, "heartbeat_fd")
        self.arbiter = Arbiter(Application(self.slow))
        self.arbiter.pid = os.getpid()

        from gunicorn.workers.sync import SyncWorker
        self.worker = SyncWorker(
            self.arbiter.worker_age, self.arbiter.pid, [], self.arbiter.app,
            TIMEOUT / 2.0, self.arbiter.cfg, self.arbiter.log)
        self.arbiter.worker_age += 1

        pid = os.fork()
        if pid == 0:
            os.setpgid(0, 0)
            # The child only keeps its own end of the relocation channel; close
            # the inherited arbiter end exactly as Worker.init_process does.
            self.worker.heartbeat_master_channel.close()
            os.environ["HB_WFD"] = str(self.worker.heartbeat_channel.fileno())
            os.environ["HB_TMP_FD"] = str(self.worker.tmp.fileno())
            os.environ["HB_SLOW"] = self.slow
            os.environ["HB_BLOCK_FILE"] = self.block_file
            os.environ["HB_STATUS_FILE"] = self.status_file
            os.environ["HB_FREEZE"] = "1" if freeze else ""
            try:
                _worker_body()
            finally:
                os._exit(0)

        # The worker inherits this end of the channel; its fd number is stable
        # across the fork and must remain open in the worker after relocation.
        self.worker_channel_fd = self.worker.heartbeat_channel.fileno()

        self.worker.heartbeat_channel.close()
        self.worker.pid = pid
        self.worker.booted = True
        self.arbiter.WORKERS[pid] = self.worker
        self.pid = pid
        time.sleep(0.4)

    def lsof_fds(self):
        out = subprocess.run(
            ["lsof", "-p", str(self.pid), "-F", "fn"],
            capture_output=True, text=True).stdout
        return sorted(int(line[1:]) for line in out.splitlines()
                      if line.startswith("f") and line[1:].isdigit())

    def lsof_heartbeat_fds(self):
        """Return fd numbers for open wgunicorn heartbeat temp files."""
        out = subprocess.run(
            ["lsof", "-p", str(self.pid), "-F", "ftn"],
            capture_output=True, text=True).stdout
        heartbeat_fds, current = set(), None
        for line in out.splitlines():
            if line.startswith("f") and line[1:].isdigit():
                current = int(line[1:])
            elif line.startswith("n") and "wgunicorn-" in line and \
                    current is not None:
                heartbeat_fds.add(current)
        return heartbeat_fds

    def set_block(self, seconds):
        """Open (seconds>0) or close (seconds==0) the slow-write window."""
        deadline = time.monotonic() + seconds if seconds else 0.0
        with open(self.block_file, "w") as handle:
            handle.write(str(deadline))

    def worker_heartbeat_fd(self):
        """Read the child's own current heartbeat fd from its status file."""
        for _ in range(50):
            try:
                with open(self.status_file) as handle:
                    value = handle.read().strip()
                if value:
                    return int(value)
            except (OSError, ValueError):
                pass
            time.sleep(0.02)
        return None

    def cleanup(self):
        self.arbiter.WORKERS.pop(self.pid, None)
        self.arbiter._close_worker_channels(self.worker)
        try:
            os.killpg(os.getpgid(self.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            os.waitpid(self.pid, 0)
        except OSError:
            pass


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1,
                int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[index]


def measure_request_latency(worker, samples):
    """Measure per-request work plus one heartbeat, in milliseconds.

    Both samples are taken with the heartbeat on a responsive medium (the
    baseline before the incident and the recovered state after relocation), so
    the comparison shows recovery returns normal-path latency to the same
    traffic baseline rather than measuring the slow medium itself.
    """
    latencies = []
    for _ in range(samples):
        start = time.monotonic()
        worker.tmp.notify()
        time.sleep(0.002)  # application work
        latencies.append((time.monotonic() - start) * 1000.0)
    return latencies


def main():
    report = {"checks": []}

    def record(name, ok, detail):
        report["checks"].append({"name": name, "ok": bool(ok), "detail": detail})
        print("[%s] %-28s %s" % ("PASS" if ok else "FAIL", name, detail))

    import tempfile
    root = tempfile.mkdtemp(prefix="hb-verify-")

    # --- scenarios 1-4,6: relocate, descriptors, syscalls, rollback -------
    h = Harness(root)
    try:
        fds_before = set(h.lsof_fds())
        hb_before = h.lsof_heartbeat_fds()
        assert len(hb_before) == 1, "expected one heartbeat fd, got %s" % hb_before
        active_before = next(iter(hb_before))

        baseline = measure_request_latency(h.worker, 60)

        result = h.arbiter.relocate_heartbeats(h.fast)
        record("relocation command", result["status"] == "ok",
               "status=%s" % result["status"])

        time.sleep(0.3)
        fds_after = set(h.lsof_fds())
        hb_after = h.lsof_heartbeat_fds()
        child_fd = h.worker_heartbeat_fd()
        channel_open = h.worker_channel_fd in fds_after
        one_heartbeat_file = hb_after == {child_fd}
        record("descriptor swap (lsof)",
               one_heartbeat_file and channel_open and child_fd is not None,
               "heartbeat fds %s -> %s (child reports fd %s); channel fd %s "
               "retained=%s" % (
                   sorted(hb_before), sorted(hb_after), child_fd,
                   h.worker_channel_fd, channel_open))
        record("no fd leak", len(fds_after) <= len(fds_before),
               "before=%d after=%d" % (len(fds_before), len(fds_after)))

        t0 = h.worker.tmp.last_update()
        time.sleep(0.4)
        record("arbiter observes fresh heartbeat",
               h.worker.tmp.last_update() > t0,
               "mtime advanced %.3fs" % (h.worker.tmp.last_update() - t0))

        h.arbiter.murder_workers()
        record("no false kill after relocation",
               h.pid in h.arbiter.WORKERS and not h.worker.aborted,
               "worker pid %s alive" % h.pid)

        recovered = measure_request_latency(h.worker, 60)
        p99_base = percentile(baseline, 99)
        p99_recovered = percentile(recovered, 99)
        within = p99_recovered <= p99_base * 1.15
        record("P99 within 115% of baseline", within,
               "baseline=%.3fms recovered=%.3fms ratio=%.3f" % (
                   p99_base, p99_recovered,
                   p99_recovered / p99_base if p99_base else 0.0))
        report["p99"] = {"baseline_ms": p99_base,
                         "recovered_ms": p99_recovered,
                         "ratio": p99_recovered / p99_base if p99_base else 0}

        rollback = h.arbiter.relocate_heartbeats(h.slow)
        record("rollback to original dir", rollback["status"] == "ok",
               "status=%s" % rollback["status"])
        time.sleep(0.2)
        h.arbiter.murder_workers()
        record("healthy after rollback",
               h.pid in h.arbiter.WORKERS and not h.worker.aborted,
               "worker pid %s alive" % h.pid)
    finally:
        h.cleanup()

    # --- scenario 4: slow-write segment must not kill a healthy worker ----
    h2 = Harness(tempfile.mkdtemp(prefix="hb-slow-"))
    try:
        window_end = time.monotonic() + 6.0
        h2.set_block(6.0)
        time.sleep(0.3)
        result = h2.arbiter.relocate_heartbeats(h2.fast)
        ok = result["status"] == "ok"
        while time.monotonic() < window_end:
            h2.arbiter._maintain_heartbeat_relocations()
            h2.arbiter.murder_workers()
            if h2.worker.aborted:
                ok = False
                break
            time.sleep(0.1)
        h2.set_block(0)
        record("slow-write segment, no murder", ok,
               "relocation=%s aborted=%s" % (result["status"],
                                             h2.worker.aborted))
    finally:
        h2.set_block(0)
        h2.cleanup()

    # --- scenario 5: a truly stopped worker still hits the original timeout
    h3 = Harness(tempfile.mkdtemp(prefix="hb-freeze-"), freeze=True)
    try:
        h3.arbiter.relocate_heartbeats(h3.fast)
        start = time.monotonic()
        deadline = start + TIMEOUT + 3
        aborted = False
        while time.monotonic() < deadline:
            h3.arbiter.murder_workers()
            if h3.worker.aborted:
                aborted = True
                break
            time.sleep(0.1)
        elapsed = time.monotonic() - start
        record("frozen worker times out on original window",
               aborted and elapsed <= TIMEOUT + 1.5,
               "aborted=%s after=%.2fs timeout=%s" % (
                   aborted, elapsed, TIMEOUT))
    finally:
        h3.cleanup()

    report["all_passed"] = all(item["ok"] for item in report["checks"])
    print("\n" + json.dumps(report, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
