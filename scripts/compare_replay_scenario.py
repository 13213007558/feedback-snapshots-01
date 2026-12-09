#!/usr/bin/env python
"""End-to-end observable scenario for FB-20261209-SS-W09.

Runs the exact story from the task statement against a real Plyvel/LevelDB
database and prints the observable facts a reviewer can check:

1. Two index business lines read the same related-key group at version 1;
   line A freezes its compare view (checks + writes) in a durable local
   batch record.
2. During a real ``compact_range`` (over a 64 MiB populated range) a separate
   process commits line B's raised version for one related key; the runtime
   then "exits abnormally" (crash seams are exercised in the pytest suite).
3. A brand-new process reopens the database and retries A.  The retry uses
   A's frozen versions, so it reports a conflict on the moved key and the
   whole group has no partial effect; an independent batch on disjoint keys
   still commits.
4. In a second database, a crash after the atomic synchronous commit leaves
   the confirmed write durable; a new-process retry is a duplicate and repeated
   retries leave the namespace fingerprint unchanged (exactly one effect).
5. Healthy synchronous commit P99 is measured and gated at 45 ms.

Exit code 0 means every invariant held.  The script only writes inside a
temporary directory.
"""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

import plyvel

from plyvel import CompareBatchStore, CompareCheck, CompareConflict, CompareView

PREFIX = b"w09"
GROUP = [b"k1", b"k2", b"k3"]
BASE_VALUES = {key: b"base-" + key for key in GROUP}
A_VALUES = {key: b"A-new-" + key for key in GROUP}
P99_LIMIT_MS = 45.0


REPLAY_CHILD = r"""
import base64, json, sys
import plyvel
from plyvel import CompareBatchStore, CompareConflict

path, batch_id = sys.argv[1], sys.argv[2].encode("ascii")

def b64(raw):
    return base64.b64encode(raw).decode("ascii")

db = plyvel.DB(path)
store = CompareBatchStore(db, prefix=b"w09")
try:
    result = store.replay(batch_id)
    outcome = {
        "outcome": "committed",
        "duplicate": result.duplicate,
        "wrote": result.wrote,
        "versions": {b64(key): version for key, version in result.versions.items()},
        "checks": {b64(check.key): check.version for check in result.view.checks},
    }
except CompareConflict as exc:
    outcome = {
        "outcome": "conflict",
        "conflicts": [
            {
                "key": b64(item.key),
                "expected_version": item.expected_version,
                "actual_version": item.actual_version,
                "expected_value": b64(item.expected_value) if item.expected_value is not None else None,
                "actual_value": b64(item.actual_value) if item.actual_value is not None else None,
            }
            for item in exc.conflicts
        ],
    }
except Exception as exc:
    outcome = {"outcome": "error", "error": repr(exc)}
print("CHILD_JSON " + json.dumps(outcome))
db.close()
"""


COMPETITOR_CHILD = r"""
import threading, time, sys
import plyvel
from plyvel import CompareBatchStore, CompareCheck, CompareView

path = sys.argv[1]
db = plyvel.DB(path, compression=None, write_buffer_size=512 * 1024)
store = CompareBatchStore(db, prefix=b"w09")

interval = []
def compact():
    interval.append(time.perf_counter())
    db.compact_range(start=b"w09\x00", stop=b"w09\x01")
    interval.append(time.perf_counter())

compactor = threading.Thread(target=compact)
compactor.start()
time.sleep(0.02)
began = time.perf_counter()
view = CompareView(
    b"B",
    [CompareCheck(b"k2", 1, b"base-k2")],
    [(b"k2", b"B-higher-k2")],
)
result = store.submit(view)
ended = time.perf_counter()
compactor.join()
start, finish = interval
print("competitor B commit offsets ms: begin=%.3f end=%.3f; compact span=%.3f ms; wrote=%s"
      % ((began - start) * 1000, (ended - start) * 1000, (finish - start) * 1000,
         result.wrote))
assert result.wrote and result.versions == {b"k2": 2}, result
db.close()
"""


CRASH_AFTER_WRITE_CHILD = r"""
import os, sys
import plyvel
from plyvel import CompareBatchStore

path, batch_id, marker = sys.argv[1], sys.argv[2].encode("ascii"), sys.argv[3]
db = plyvel.DB(path)
store = CompareBatchStore(db, prefix=b"w09")

def crash_after_native_write(batch):
    batch.write()
    with open(marker, "w") as fp:
        fp.write("durable")
    os._exit(9)

store._write = crash_after_native_write
store.replay(batch_id)
"""


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def run_child(program, *args):
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.getcwd() + os.pathsep + environment.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-c", program, *args],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
    )


def child_json(process):
    for line in process.stdout.splitlines():
        if line.startswith("CHILD_JSON "):
            return json.loads(line[len("CHILD_JSON "):])
    raise RuntimeError("child produced no JSON; rc=%s stderr=%s stdout=%s"
                       % (process.returncode, process.stderr[-2000:], process.stdout[-2000:]))


def fingerprint(database, store):
    digest = hashlib.sha256()
    for prefix in (store._data_prefix, store._version_prefix,
                   store._view_prefix, store._receipt_prefix):
        for key, value in database.iterator(prefix=prefix):
            digest.update(key)
            digest.update(b"\x00")
            digest.update(value)
            digest.update(b"\x00")
    return digest.hexdigest()


def percentile(values, ratio):
    ordered = sorted(values)
    index = max(0, int(round(ratio * len(ordered))) - 1)
    return ordered[index]


def act_conflict_group(root):
    print("\n== Act 1: frozen compare view vs competing higher batch after reopen ==")
    path = os.path.join(root, "conflict-db")
    database = plyvel.DB(path, create_if_missing=True)
    store = CompareBatchStore(database, prefix=PREFIX)
    for key in GROUP:
        store.put(key, BASE_VALUES[key])
    view_a = store.capture(GROUP, writes=A_VALUES, batch_id=b"A")
    store.prepare(view_a)

    payload = os.urandom(8192)
    with database.write_batch() as batch:
        for block in range(128):
            for index in range(64):
                batch.put(b"w09\x00z%03d-%02d" % (block, index), payload)
    layout = sorted(k for k, _ in database.iterator(prefix=PREFIX))
    print("prepared batch A view checks:",
          [(c.key.decode(), c.version, c.value.decode()) for c in view_a.checks])
    print("database keys under prefix before exit: %d (incl. compaction fixture)" % len(layout))
    database.close()

    competitor = run_child(COMPETITOR_CHILD, path)
    print(competitor.stdout.strip())
    if competitor.returncode != 0:
        raise AssertionError("competitor child failed: " + competitor.stderr[-2000:])

    retry = run_child(REPLAY_CHILD, path, "A")
    outcome = child_json(retry)
    print("fresh-process retry of A:", json.dumps(outcome, ensure_ascii=False))
    if retry.returncode != 0 or outcome["outcome"] != "conflict":
        raise AssertionError("A retry should report the frozen-view conflict: %r" % outcome)
    conflict = outcome["conflicts"][0]
    assert base64.b64decode(conflict["key"]) == b"k2"
    assert (conflict["expected_version"], conflict["actual_version"]) == (1, 2)
    assert base64.b64decode(conflict["expected_value"]) == b"base-k2"
    assert base64.b64decode(conflict["actual_value"]) == b"B-higher-k2"

    database = plyvel.DB(path)
    store = CompareBatchStore(database, prefix=PREFIX)
    state = store.state()
    table = [(key.decode(), state.get(key).version, state.get(key).value.decode()) for key in GROUP]
    print("reopened related-key contents (key, version, value):", table)
    assert state.get(b"k1").version == 1
    assert state.get(b"k1").value == b"base-k1"
    assert state.get(b"k3").version == 1 and state.get(b"k3").value == b"base-k3"
    assert state.get(b"k2").version == 2 and state.get(b"k2").value == b"B-higher-k2"
    assert store.receipt(b"A") is None

    before = fingerprint(database, store)
    try:
        store.retry(b"A")
    except CompareConflict:
        pass
    else:
        raise AssertionError("in-process A retry must still conflict")
    after = fingerprint(database, store)
    assert before == after, "conflicting retry changed the namespace"
    print("fingerprint unchanged across a second conflicting retry:", before[:16])

    independent = store.submit(
        CompareView(b"C-independent", [CompareCheck(b"c1", 0)], [(b"c1", b"c-ok")]))
    assert independent.wrote and independent.versions == {b"c1": 1}
    report = store.recover()
    print("recovery:", report)
    assert report.consistent and report.pending_ids == (b"A",)
    print("independent batch C committed:", independent.versions,
          "value=", store.get(b"c1"))
    database.close()


def act_durable_retry(root):
    print("\n== Act 2: confirmed synchronous write survives exit; retry has one effect ==")
    path = os.path.join(root, "durable-db")
    marker = os.path.join(root, "durable.marker")
    database = plyvel.DB(path, create_if_missing=True)
    store = CompareBatchStore(database, prefix=PREFIX)
    store.submit(CompareView(b"old", [CompareCheck(b"seed", 0)], [(b"seed", b"previous")]))
    view_a = CompareView(
        b"crash-A",
        [CompareCheck(key, 0) for key in GROUP],
        [(key, A_VALUES[key]) for key in GROUP],
    )
    store.prepare(view_a)
    database.close()

    crashed = run_child(CRASH_AFTER_WRITE_CHILD, path, "crash-A", marker)
    if crashed.returncode != 9 or not os.path.exists(marker):
        raise AssertionError("crash child did not exit 9 after durable write: rc=%s stderr=%s"
                             % (crashed.returncode, crashed.stderr[-2000:]))
    print("crash child exited 9 after batch.write(); marker present")

    retry = run_child(REPLAY_CHILD, path, "crash-A")
    outcome = child_json(retry)
    print("fresh-process retry after durable commit:", json.dumps(outcome))
    assert outcome["outcome"] == "committed" and outcome["duplicate"] is True
    assert outcome["wrote"] is False

    database = plyvel.DB(path)
    store = CompareBatchStore(database, prefix=PREFIX)
    state = store.state()
    for key in GROUP:
        assert state.get(key).value == A_VALUES[key]
        assert state.get(key).version == 1
    before = fingerprint(database, store)
    result = store.replay(b"crash-A")
    assert result.duplicate and not result.wrote
    assert fingerprint(database, store) == before
    receipt = store.receipt(b"crash-A")
    print("reopened A values:", {k.decode(): state.get(k).value.decode() for k in GROUP})
    print("stored receipt result versions:",
          {k.decode(): v for k, v in receipt.versions.items()})
    assert store.recover().consistent
    database.close()


def act_latency(root):
    print("\n== Act 3: healthy synchronous write P99 budget ==")
    path = os.path.join(root, "latency-db")
    database = plyvel.DB(path, create_if_missing=True)
    store = CompareBatchStore(database, prefix=b"lat")
    for index in range(50):
        key = ("warm-%05d" % index).encode("ascii")
        store.submit(CompareView(
            ("warm-b-%05d" % index).encode("ascii"),
            [CompareCheck(key, 0)], [(key, b"z" * 48)]))
    latencies = []
    for index in range(400):
        key = ("lat-%05d" % index).encode("ascii")
        batch_id = ("lat-b-%05d" % index).encode("ascii")
        store.prepare(CompareView(batch_id, [CompareCheck(key, 0)], [(key, b"z" * 48)]))
        started = time.perf_counter()
        result = store.commit(batch_id)
        latencies.append((time.perf_counter() - started) * 1000.0)
        assert result.wrote
    p50 = percentile(latencies, 0.50)
    p95 = percentile(latencies, 0.95)
    p99 = percentile(latencies, 0.99)
    print("commit latency ms: n=400 p50=%.3f p95=%.3f p99=%.3f max=%.3f"
          % (p50, p95, p99, max(latencies)))
    assert p99 < P99_LIMIT_MS, "P99 %.3f >= %s" % (p99, P99_LIMIT_MS)
    database.close()
    return p99


def main():
    root = tempfile.mkdtemp(prefix="w09-scenario-", dir=os.environ.get("TMPDIR"))
    try:
        print("temporary scenario root:", root)
        act_conflict_group(root)
        act_durable_retry(root)
        p99 = act_latency(root)
        print("\nSCENARIO OK: compare-view contract, atomic conflict, one-effect retry, "
              "independent progress and P99=%.3f ms (< %.1f ms) all verified."
              % (p99, P99_LIMIT_MS))
        return 0
    except Exception as exc:
        print("\nSCENARIO FAILED: %r" % exc)
        return 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
