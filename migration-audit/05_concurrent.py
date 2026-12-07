"""Concurrent review-while-business drill, without touching the original.

The source archive stays mounted read-only the whole time. A byte copy of
it is opened read/write as the "business" working copy, where a writer
thread commits ordinary transactions. Meanwhile reviewer threads read the
SOURCE both at current state and at fixed historical tids. Afterwards the
source hashes are compared against the frozen baseline to prove the
original file image never changed.
"""
from __future__ import annotations

import json
import os
import shutil
import threading
import time

import transaction
from ZODB import DB
from ZODB.FileStorage import FileStorage

from common import (
    EVIDENCE,
    SOURCE_FS,
    WORKING_FS,
    file_meta,
    list_tids,
    open_ro,
    tid_hex,
    write_evidence,
)

N_WRITES = 5
N_READER_ROUNDS = 6


def _reset_working():
    for suffix in ("", ".index", ".tmp", ".lock", ".old"):
        path = WORKING_FS + suffix
        if os.path.exists(path):
            os.remove(path)
    shutil.copyfile(SOURCE_FS, WORKING_FS)


def writer(stop, observations):
    storage = FileStorage(WORKING_FS, create=False)
    db = DB(storage)
    try:
        for index in range(1, N_WRITES + 1):
            conn = db.open()
            ledger = conn.root()["ledger"]
            ledger.add(f"concurrent-{index}", index)
            transaction.get().note(f"concurrent-write-{index}")
            transaction.commit()
            observations.append(
                {"event": "write", "seq": index, "tid": storage.lastTransaction().hex()}
            )
            time.sleep(0.15)
    finally:
        stop.set()
        db.close()
        storage.close()


def reviewer(stop, observations, name, at_tid):
    storage = open_ro(SOURCE_FS)
    db = DB(storage)
    rounds = 0
    try:
        while rounds < N_READER_ROUNDS and not stop.is_set():
            current = db.open()
            try:
                current_value = current.root()["ledger"].counter
            finally:
                current.close()
            historical = db.open(at=at_tid)
            try:
                historical_value = historical.root()["ledger"].counter
            finally:
                historical.close()
            observations.append(
                {
                    "event": "read",
                    "reader": name,
                    "round": rounds,
                    "current_counter": current_value,
                    f"historical_counter_at_{at_tid.hex()}": historical_value,
                }
            )
            rounds += 1
            time.sleep(0.1)
    finally:
        db.close()
        storage.close()


def main() -> int:
    with open(os.path.join(EVIDENCE, "02-source-baseline.json"), encoding="utf-8") as fh:
        baseline = json.load(fh)
    before = file_meta(SOURCE_FS)

    _reset_working()
    source_storage = open_ro(SOURCE_FS)
    fixed_tids = list_tids(source_storage)
    historical_tid = fixed_tids[2]
    source_storage.close()

    observations = []
    stop = threading.Event()
    threads = [
        threading.Thread(target=writer, args=(stop, observations), name="writer"),
        threading.Thread(
            target=reviewer,
            args=(stop, observations, "reviewer-A", historical_tid),
            name="reviewer-A",
        ),
        threading.Thread(
            target=reviewer,
            args=(stop, observations, "reviewer-B", historical_tid),
            name="reviewer-B",
        ),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    after = file_meta(SOURCE_FS)
    source_unchanged = before["sha256"] == after["sha256"] == baseline["file"]["sha256"]

    working = FileStorage(WORKING_FS, read_only=True)
    try:
        working_tids = [tid_hex(tid) for tid in list_tids(working)]
        working_objects = len(working)
        working_db = DB(working)
        conn = working_db.open()
        working_counter = conn.root()["ledger"].counter
        working_db.close()
    finally:
        working.close()

    reads = [item for item in observations if item["event"] == "read"]
    historical_key = f"historical_counter_at_{historical_tid.hex()}"
    historical_stable = all(item[historical_key] == 2 for item in reads)
    payload = {
        "source_baseline_sha256": baseline["file"]["sha256"],
        "source_before": before,
        "source_after": after,
        "source_byte_identical_before_and_after": source_unchanged,
        "historical_tid_used": historical_tid.hex(),
        "expected_historical_counter": 2,
        "historical_reads_stable_across_all_rounds": historical_stable,
        "writer_commits": N_WRITES,
        "reader_observations": len(reads),
        "working_copy_final_transaction_count": len(working_tids),
        "working_copy_final_object_count": working_objects,
        "working_copy_final_counter": working_counter,
        "observations": observations,
    }
    path = write_evidence("05-concurrent-drill.json", payload)
    print(
        f"concurrent drill: {N_WRITES} writes on working copy, "
        f"{len(reads)} source reads; source unchanged={source_unchanged}, "
        f"history stable={historical_stable}"
    )
    print(f"evidence: {path}")
    return 0 if source_unchanged and historical_stable else 1


if __name__ == "__main__":
    raise SystemExit(main())
