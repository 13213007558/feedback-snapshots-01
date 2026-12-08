#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""
Integration tests for runtime heartbeat relocation.

These exercise the real ``Arbiter`` against forked worker processes that speak
the heartbeat channel protocol directly, so they need no listening socket and
run under sandboxes that deny bind(). They cover the safety guarantees:

* a healthy worker keeps its PID and is never murdered during relocation;
* relocation can be rolled back to the original directory;
* a worker that genuinely stops reporting still trips the original timeout;
* a worker stalled on the slow medium is not killed while it is moved.
"""

import os
import signal
import socket
import time

import pytest

import gunicorn.app.base
from gunicorn.arbiter import Arbiter
from gunicorn.workers import heartbeat
from gunicorn.workers.workertmp import WorkerTmp


class Application(gunicorn.app.base.BaseApplication):
    def __init__(self, tmp_dir, timeout):
        self._tmp_dir = tmp_dir
        self._timeout = timeout
        super().__init__()

    def init(self, parser, opts, args):
        pass

    def load(self):
        pass

    def load_config(self):
        self.cfg.set("worker_tmp_dir", self._tmp_dir)
        self.cfg.set("timeout", self._timeout)


class WorkerConfig:
    umask = 0o022
    uid = os.geteuid()
    gid = os.getegid()

    def __init__(self, tmp_dir):
        self.worker_tmp_dir = tmp_dir


def _worker_body(slow_fds, block_until, freeze_after_swap):
    """Forked worker: heartbeat on a loop and service the relocation channel."""
    signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
    cfg = WorkerConfig(os.environ["HB_SLOW"])
    tmp = WorkerTmp(cfg)
    slow_fds.add(tmp.fileno())

    channel = heartbeat.HeartbeatChannel(
        socket.socket(fileno=int(os.environ["HB_WFD"])))

    while True:
        channel._sock.setblocking(False)
        import select
        readable, _, _ = select.select([channel.fileno()], [], [], 0.05)
        if readable:
            channel._sock.setblocking(True)
            _command, generation, fd = channel.recv_fd()
            replacement = WorkerTmp.adopt(fd)
            replacement.notify()
            previous = tmp.fileno_swap(replacement)
            channel.send_ack(generation, True)
            previous.close()
            if freeze_after_swap:
                while True:
                    time.sleep(60)
        else:
            if tmp.fileno() in slow_fds and block_until[0] and \
                    time.monotonic() < block_until[0]:
                while block_until[0] and time.monotonic() < block_until[0]:
                    time.sleep(0.02)
            tmp.notify()


class Harness:
    def __init__(self, tmp_path, timeout=4, freeze=False):
        self.slow = str(tmp_path / "slow")
        self.fast = str(tmp_path / "fast")
        os.mkdir(self.slow)
        os.mkdir(self.fast)
        self.timeout = timeout
        self.freeze = freeze
        self.block_until = [0.0]
        self.slow_fds = set()

        self.arbiter = Arbiter(Application(self.slow, timeout))
        self.arbiter.pid = os.getpid()

        from gunicorn.workers.sync import SyncWorker
        self.worker = SyncWorker(
            self.arbiter.worker_age, self.arbiter.pid, [], self.arbiter.app,
            timeout / 2.0, self.arbiter.cfg, self.arbiter.log)
        self.arbiter.worker_age += 1

        pid = os.fork()
        if pid == 0:
            self._child()
        self.worker.heartbeat_channel.close()
        self.worker.pid = pid
        self.worker.booted = True
        self.arbiter.WORKERS[pid] = self.worker
        self.pid = pid
        time.sleep(0.4)

    def _child(self):
        # Detach into a private process group so cleanup can never signal a
        # later test's worker through a recycled PID.
        os.setpgid(0, 0)
        self.worker.heartbeat_master_channel.close()
        os.environ["HB_WFD"] = str(self.worker.heartbeat_channel.fileno())
        os.environ["HB_SLOW"] = self.slow
        try:
            _worker_body(self.slow_fds, self.block_until, self.freeze)
        finally:
            os._exit(0)

    def cleanup(self):
        # Mirror the arbiter's reap path: drop the worker from the registry and
        # close its channels. These tests call murder_workers() directly rather
        # than running the SIGCHLD reap loop, so the entry would otherwise leak
        # into the next test with a recycled, already-closed channel fd.
        self.arbiter.WORKERS.pop(self.pid, None)
        self.arbiter._close_worker_channels(self.worker)
        try:
            os.killpg(os.getpgid(self.pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except OSError:
                pass
        # Reap synchronously so the child's descriptors are released before
        # the next test forks and can reuse a stale fd number.
        for _ in range(50):
            try:
                os.waitpid(self.pid, 0)
                break
            except ChildProcessError:
                break
            except OSError:
                time.sleep(0.02)


@pytest.fixture
def harness(tmp_path):
    h = Harness(tmp_path)
    yield h
    h.cleanup()


def test_healthy_worker_survives_relocation_and_rollback(harness):
    arb = harness.arbiter
    worker = harness.worker

    arb.murder_workers()
    assert harness.pid in arb.WORKERS

    result = arb.relocate_heartbeats(harness.fast)
    assert result["status"] == "ok"
    assert result["workers"][0]["status"] == "migrated"

    before = worker.tmp.last_update()
    time.sleep(0.4)
    assert worker.tmp.last_update() > before

    arb.murder_workers()
    assert harness.pid in arb.WORKERS

    rollback = arb.relocate_heartbeats(harness.slow)
    assert rollback["status"] == "ok"
    time.sleep(0.2)
    arb.murder_workers()
    assert harness.pid in arb.WORKERS


def test_relocation_keeps_master_and_worker_pid(harness):
    master_pid = harness.arbiter.pid
    worker_pid = harness.pid
    harness.arbiter.relocate_heartbeats(harness.fast)
    assert harness.arbiter.pid == master_pid
    assert harness.pid == worker_pid
    assert worker_pid in harness.arbiter.WORKERS


def test_relocate_to_missing_directory_raises(harness, tmp_path):
    with pytest.raises(RuntimeError):
        harness.arbiter.relocate_heartbeats(str(tmp_path / "absent"))
    # Worker remains healthy after the refused relocation.
    harness.arbiter.murder_workers()
    assert harness.pid in harness.arbiter.WORKERS


def test_frozen_worker_still_times_out_within_original_window(tmp_path):
    h = Harness(tmp_path, timeout=3, freeze=True)
    try:
        result = h.arbiter.relocate_heartbeats(h.fast)
        assert result["status"] == "ok"

        start = time.monotonic()
        deadline = start + h.timeout + 3
        aborted = False
        while time.monotonic() < deadline:
            h.arbiter.murder_workers()
            if h.worker.aborted:
                aborted = True
                break
            time.sleep(0.1)
        elapsed = time.monotonic() - start

        assert aborted
        assert elapsed <= h.timeout + 1.5
    finally:
        h.cleanup()


def test_slow_medium_does_not_get_worker_killed(tmp_path):
    h = Harness(tmp_path, timeout=3)
    try:
        # The master's view of the slow heartbeat fd must also stall, matching
        # a worker blocked in os.utime on the same backing file.
        h.slow_fds.add(h.worker.tmp.fileno())
        h.block_until[0] = time.monotonic() + 6.0
        time.sleep(0.3)

        result = h.arbiter.relocate_heartbeats(h.fast)
        assert result["status"] == "ok"

        while time.monotonic() < h.block_until[0]:
            h.arbiter._maintain_heartbeat_relocations()
            h.arbiter.murder_workers()
            assert not h.worker.aborted
            assert h.pid in h.arbiter.WORKERS
            time.sleep(0.1)
        h.block_until[0] = 0.0

        before = h.worker.tmp.last_update()
        time.sleep(0.3)
        assert h.worker.tmp.last_update() > before
    finally:
        h.block_until[0] = 0.0
        h.cleanup()
