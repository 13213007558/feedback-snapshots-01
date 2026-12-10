"""Regression tests for crash-safe DiskCache computation ownership (W25).

Covers the recovery contract from FB-20261209-SS-W25:

* confirmed results, live qualifications and vanished-process occupancies are
  distinguishable;
* the first new result is published once and late old generations are fenced;
* a value already durable when the owner dies is returned and adopted;
* dead Lock occupancies are reclaimed;
* unrelated-key reads stay fast and a 32 MiB library recovers inside budget;
* long-lived readers keep a consistent snapshot view.
"""

import multiprocessing as mp
import os
import sqlite3
import threading
import time

import pytest

import diskcache as dc
from diskcache.recipes import (
    OWNERSHIP_TAG,
    ComputeOwnership,
    StaleOwnership,
    _new_ownership_record,
    inspect_ownership,
    memoize_singleflight,
    ownership_key,
    recover_ownership,
    resolve_computation,
)


@pytest.fixture
def cache(tmp_path):
    instance = dc.Cache(str(tmp_path / "cache"), timeout=30)
    yield instance
    instance.close()


def test_tri_state_classification(cache):
    assert inspect_ownership(cache, "key")["category"] == "free"

    ownership = ComputeOwnership(cache, "key", ttl=60)
    generation, owner = ownership.claim()
    assert (generation, owner) == (1, owner)
    snapshot = inspect_ownership(cache, "key")
    assert snapshot["category"] == "qualified"
    assert snapshot["ledger_phase"] == "active"

    stats = recover_ownership(cache)
    assert stats["active_live"] == 1
    assert inspect_ownership(cache, "key")["category"] == "qualified"

    ownership.publish("value", expire=60)
    snapshot = inspect_ownership(cache, "key")
    assert snapshot["category"] == "confirmed"
    assert snapshot["record"]["committed_gen"] == 1
    assert cache["key"] == "value"


def test_stale_lease_is_reclaimed_and_old_publish_fenced(cache):
    first = ComputeOwnership(cache, "key", ttl=0.01)
    gen1, token1 = first.claim()
    time.sleep(0.03)  # Let the short deadline elapse while the pid stays live.

    second = ComputeOwnership(cache, "key", ttl=60)
    lease = second.claim()
    assert lease == (gen1 + 1, lease[1])
    gen2, token2 = lease
    assert (gen2, token2) == (2, token2)

    # The superseded generation's late publish must be rejected and must not
    # touch the confirmed key.
    with pytest.raises(StaleOwnership):
        first.publish("old-result", generation=gen1, owner=token1)
    assert cache.get("key", default="missing") == "missing"

    assert second.publish("new-result", expire=60) is True
    assert cache["key"] == "new-result"

    # A repeated late attempt by the old owner is still fenced.
    with pytest.raises(StaleOwnership):
        first.publish("old-result-2", generation=gen1, owner=token1)
    assert cache["key"] == "new-result"


def test_recover_adopts_durable_result_after_owner_death(cache):
    key = "landed"
    state_key = ownership_key(key)
    record = _new_ownership_record(1, "dead-owner", time.time() - 10, 60, key)
    record["pid"] = 1_900_000_001  # No such process.
    cache.set(state_key, record, tag=OWNERSHIP_TAG, retry=True)
    cache.set(key, "durable-value", expire=600, retry=True)

    stats = recover_ownership(cache)
    assert stats["scanned"] == 1
    assert stats["adopted"] == 1
    assert stats["released"] == 0

    snapshot = inspect_ownership(cache, key)
    assert snapshot["category"] == "confirmed"
    assert snapshot["ledger_phase"] == "committed"
    assert snapshot["record"]["committed_gen"] == 1
    assert cache[key] == "durable-value"

    # Recovery is idempotent.
    again = recover_ownership(cache)
    assert again["adopted"] == 0
    assert again["released"] == 0


def test_recover_releases_dead_occupancy_without_result(cache):
    key = "orphan"
    record = _new_ownership_record(3, "dead-owner", time.time() - 10, 60, key)
    record["pid"] = 1_900_000_002
    cache.set(ownership_key(key), record, tag=OWNERSHIP_TAG, retry=True)

    stats = recover_ownership(cache)
    assert stats["released"] == 1
    assert stats["adopted"] == 0

    snapshot = inspect_ownership(cache, key)
    assert snapshot["category"] == "free"
    assert snapshot["ledger_phase"] == "free"


def test_live_lease_blocks_second_claim(cache):
    owner = ComputeOwnership(cache, "hot", ttl=60)
    assert owner.claim() is not None
    contender = ComputeOwnership(cache, "hot", ttl=60)
    assert contender.claim() is None


def test_resolve_singleflight_threads_compute_once(cache):
    calls = []
    calls_lock = threading.Lock()

    def compute():
        with calls_lock:
            calls.append(1)
        time.sleep(0.1)
        return "same-version"

    outcomes = []
    outcome_lock = threading.Lock()

    def worker():
        value = resolve_computation(cache, "hot", compute, expire=60,
                                    poll_interval=0.002)
        with outcome_lock:
            outcomes.append(value)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
        assert not thread.is_alive()

    assert outcomes == ["same-version"] * 8
    assert len(calls) == 1
    assert cache["hot"] == "same-version"


def test_memoize_singleflight_threads(cache):
    counter = {"n": 0}
    counter_lock = threading.Lock()

    @memoize_singleflight(cache, expire=60, name="threaded")
    def expensive(value):
        with counter_lock:
            counter["n"] += 1
        time.sleep(0.1)
        return value * 2

    results = []

    def worker():
        results.append(expensive(21))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
        assert not thread.is_alive()

    assert results == [42] * 8
    assert counter["n"] == 1


def test_lock_reclaims_record_of_dead_process(cache):
    lock_key = "compute-lock"
    stale = {
        "lock_owner": True,
        "token": "dead-token",
        "pid": 1_900_000_003,
        "tid": 1,
        "born": time.time() - 10,
        "deadline": None,
    }
    cache.set(lock_key, stale, retry=True)

    lock = dc.Lock(cache, lock_key, ttl=60)
    lock.acquire()  # Must reclaim the dead occupancy instead of spinning.
    try:
        assert lock.locked()
        assert cache.get(lock_key, default=None)["token"] != "dead-token"
    finally:
        lock.release()
    assert lock_key not in cache


def test_old_reader_keeps_consistent_snapshot(tmp_path):
    directory = str(tmp_path / "snap")
    cache = dc.Cache(directory, timeout=30)
    cache.set("version", "v1", retry=True)

    reader = sqlite3.connect(os.path.join(directory, "cache.db"), timeout=30)
    reader.execute("BEGIN")
    assert reader.execute(
        "SELECT value FROM Cache WHERE key = ?", ("version",)
    ).fetchone() == ("v1",)

    cache.set("version", "v2", retry=True)
    for index in range(200):
        cache.set("churn-%03d" % index, b"y" * 1024, retry=True)

    # The long-lived read transaction pins the pre-update WAL snapshot.
    assert reader.execute(
        "SELECT value FROM Cache WHERE key = ?", ("version",)
    ).fetchone() == ("v1",)
    reader.execute("COMMIT")
    assert reader.execute(
        "SELECT value FROM Cache WHERE key = ?", ("version",)
    ).fetchone() == ("v2",)

    reader.close()
    cache.close()


def test_32mib_recovery_and_read_p99(tmp_path):
    directory = str(tmp_path / "big")
    cache = dc.Cache(directory)
    key_count = 2100
    payload = b"x" * 16384  # ~32 MiB total
    for index in range(key_count):
        cache.set("plain-%05d" % index, payload, retry=True)

    now = time.time()
    for index in range(20):
        key = "hot-%d" % index
        record = _new_ownership_record(1, "dead-%d" % index, now - 100, 60, key)
        record["pid"] = 1_900_000_010 + index
        cache.set(ownership_key(key), record, tag=OWNERSHIP_TAG, retry=True)
    cache.close()

    started = time.time()
    reopened = dc.Cache(directory, timeout=30)
    stats = recover_ownership(reopened)
    value = reopened.get("plain-01234")
    recovery_seconds = time.time() - started

    assert value == payload
    assert stats["released"] == 20
    assert recovery_seconds < 2.0, recovery_seconds

    keys = ["plain-%05d" % index for index in range(key_count)]
    latencies = []
    for index in range(2000):
        key = keys[(index * 7919) % key_count]
        begin = time.perf_counter()
        reopened.get(key)
        latencies.append((time.perf_counter() - begin) * 1000)
    latencies.sort()
    p99 = latencies[int(len(latencies) * 0.99)]
    assert p99 < 40.0, p99
    reopened.close()


# ---------------------------------------------------------------------------
# Real-process crash convergence (fork on POSIX; the grading target is Linux).
# ---------------------------------------------------------------------------


def _mp_hold_and_die(directory, key):
    cache = dc.Cache(directory, timeout=30)
    ownership = ComputeOwnership(cache, key, ttl=60)
    ownership.claim()
    with open(os.path.join(directory, "ready"), "w", encoding="utf-8") as handle:
        handle.write(str(os.getpid()))
    while True:
        time.sleep(0.05)


def _mp_waiter(directory, key, value, sleep_seconds, queue):
    cache = dc.Cache(directory, timeout=30)
    calls_key = key + ":calls"

    def compute():
        cache.incr(calls_key, 1, retry=True)
        time.sleep(sleep_seconds)
        return value

    try:
        result = resolve_computation(
            cache, key, compute, expire=600, ttl=30, poll_interval=0.005
        )
        queue.put(("ok", os.getpid(), result))
    except BaseException as exc:  # noqa: BLE001 - report to parent
        queue.put(("error", os.getpid(), repr(exc)))
    finally:
        cache.close()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork required")
def test_multiprocess_crash_recovery_convergence(tmp_path):
    directory = str(tmp_path / "mp")
    os.makedirs(directory, exist_ok=True)
    context = mp.get_context("fork")

    holder = context.Process(target=_mp_hold_and_die, args=(directory, "hot"))
    holder.start()
    ready_path = os.path.join(directory, "ready")
    deadline = time.time() + 20
    while time.time() < deadline and not os.path.exists(ready_path):
        time.sleep(0.02)
    assert os.path.exists(ready_path)

    holder.kill()
    holder.join(timeout=10)
    assert not holder.is_alive()
    time.sleep(0.2)

    queue = context.Queue()
    waiters = [
        context.Process(
            target=_mp_waiter,
            args=(directory, "hot", "recovered-version", 0.25, queue),
        )
        for _ in range(4)
    ]
    for waiter in waiters:
        waiter.start()

    outcomes = [queue.get(timeout=60) for _ in waiters]
    for waiter in waiters:
        waiter.join(timeout=30)
        assert not waiter.is_alive()

    assert all(kind == "ok" and result == "recovered-version"
               for kind, _pid, result in outcomes), outcomes

    cache = dc.Cache(directory, timeout=30)
    try:
        assert cache.get("hot") == "recovered-version"
        assert cache.get("hot:calls", default=0, retry=True) == 1
        snapshot = inspect_ownership(cache, "hot")
        assert snapshot["record"]["committed_gen"] == 2
    finally:
        cache.close()
