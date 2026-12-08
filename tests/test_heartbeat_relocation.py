#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

import os
import socket
import struct
import time
from unittest import mock

import pytest

from gunicorn.workers import heartbeat
from gunicorn.workers.workertmp import WorkerTmp


class FakeConfig:
    worker_tmp_dir = None
    umask = 0o022
    uid = os.geteuid()
    gid = os.getegid()


@pytest.fixture
def directories(tmp_path):
    slow = tmp_path / "slow"
    fast = tmp_path / "fast"
    slow.mkdir()
    fast.mkdir()
    return slow, fast


def test_channel_passes_descriptor_and_ack():
    master, worker = heartbeat.pair()
    master_ch = heartbeat.HeartbeatChannel(master)
    worker_ch = heartbeat.HeartbeatChannel(worker)

    r, w = os.pipe()
    master_ch.send_fd(heartbeat.CMD_MIGRATE, 7, r)
    command, generation, fd = worker_ch.recv_fd()

    assert command == heartbeat.CMD_MIGRATE
    assert generation == 7
    # The received descriptor is a duplicate of the sender's fd; writing
    # through the original write end must be observable on the received one.
    os.write(w, b"heartbeat")
    assert os.read(fd, 9) == b"heartbeat"
    os.close(r)
    os.close(w)
    os.close(fd)

    worker_ch.send_ack(7, True)
    assert master_ch.recv_ack() == {"gen": 7, "ok": True}


def test_channel_carries_error_ack():
    master, worker = heartbeat.pair()
    master_ch = heartbeat.HeartbeatChannel(master)
    worker_ch = heartbeat.HeartbeatChannel(worker)

    worker_ch.send_ack(3, False, "disk full")
    ack = master_ch.recv_ack()
    assert ack == {"gen": 3, "ok": False, "error": "disk full"}


def test_decode_rejects_bad_preamble():
    with pytest.raises(ValueError):
        heartbeat._decode(b"XX" + struct.pack(">H", 2) + b"{}")


def test_workertmp_open_in_requires_directory(tmp_path):
    missing = tmp_path / "nope"
    with pytest.raises(RuntimeError):
        WorkerTmp.open_in(str(missing), 0o022, os.geteuid(), os.getegid())


def test_workertmp_adopt_uses_passed_descriptor(directories):
    _slow, fast = directories
    replacement = WorkerTmp.open_in(str(fast), 0o022,
                                    os.geteuid(), os.getegid())
    adopted = WorkerTmp.adopt(replacement.fileno())
    # adopt() takes ownership of the raw fd; the wrapper must drive the same fd.
    assert adopted.fileno() == replacement.fileno()
    adopted.notify()
    assert adopted.last_update() > 0
    adopted.close()


def test_workertmp_swap_is_observable_through_last_update(directories):
    slow, fast = directories

    cfg = FakeConfig()
    cfg.worker_tmp_dir = str(slow)
    current = WorkerTmp(cfg)

    replacement = WorkerTmp.open_in(str(fast), 0o022,
                                    os.geteuid(), os.getegid())
    old_fd = current.fileno()
    new_fd = replacement.fileno()
    previous = current.fileno_swap(replacement)

    assert current.fileno() == new_fd
    assert previous.fileno() == old_fd
    # The source wrapper is drained by the swap (ownership transferred).
    assert replacement._tmp is None
    previous.close()
    current.notify()
    assert current.last_update() > 0
    current.close()


def test_notify_and_swap_do_not_crash_under_contention(directories):
    import threading

    slow, fast = directories
    cfg = FakeConfig()
    cfg.worker_tmp_dir = str(slow)
    current = WorkerTmp(cfg)

    stop = threading.Event()

    def beat():
        while not stop.is_set():
            current.notify()

    thread = threading.Thread(target=beat)
    thread.start()
    try:
        for index in range(20):
            target = fast if index % 2 == 0 else slow
            replacement = WorkerTmp.open_in(str(target), 0o022,
                                            os.geteuid(), os.getegid())
            previous = current.fileno_swap(replacement)
            previous.close()
    finally:
        stop.set()
        thread.join()
    current.close()


def test_channel_roundtrip_with_real_socketpair_fileno():
    master, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    master_ch = heartbeat.HeartbeatChannel(master)
    worker_ch = heartbeat.HeartbeatChannel(worker)

    r, _w = os.pipe()
    master_ch.send_fd(heartbeat.CMD_MIGRATE, 1, r)
    command, generation, fd = worker_ch.recv_fd()
    assert command == heartbeat.CMD_MIGRATE
    assert generation == 1
    os.close(fd)
    os.close(r)
    master_ch.close()
    worker_ch.close()
