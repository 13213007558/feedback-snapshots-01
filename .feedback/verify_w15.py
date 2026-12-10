#!/usr/bin/env python3
"""Independent end-to-end acceptance harness for FB-20261209-SS-W15.

Story under test: a ZODB archive service resumes a transaction-position
credential after FileStorage pack interleaved with new writes and one
abnormal exit.  This script verifies, with real FileStorage files and
independent read-back reconciliation:

  1. retained transactions continue from the acknowledged progress,
     exactly once and in order, across a simulated restart;
  2. a published interval recycled by pack is reported as an explicit
     gap with real TID bounds (reconciled against Data.fs.old);
  3. both reopen scenes around the pack rename (pre-handoff .old
     generation and post-handoff live file) line up with real TIDs;
  4. transactions committed after the handoff keep their own TID
     identity and are delivered as the new suffix;
  5. an old read (historical) transaction keeps consistent object
     revisions across the rewrite;
  6. streaming a 32 MiB incremental range adds < 12 MiB peak RSS,
     measured in a fresh subprocess via ru_maxrss.

Run with the project virtualenv:

    .venv/bin/python .feedback/verify_w15.py

Exit code is 0 only when every check passes.  The RSS child modes are
internal: ``--rss-build DIR`` and ``--rss-measure DIR``.
"""

from __future__ import annotations

import hashlib
import json
import os
import resource
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import persistent  # noqa: E402
import transaction  # noqa: E402
from BTrees.OOBTree import OOBTree  # noqa: E402

from ZODB import DB  # noqa: E402
from ZODB.FileStorage import FileStorage  # noqa: E402
from ZODB.FileStorage.archive import ArchiveCheckpoint  # noqa: E402
from ZODB.FileStorage.archive import CheckpointStore  # noqa: E402
from ZODB.FileStorage.archive import TransactionArchive  # noqa: E402
from ZODB.FileStorage.archive import reconcile_gap_tids  # noqa: E402
from ZODB.FileStorage.archive import scan_tids  # noqa: E402
from persistent.TimeStamp import TimeStamp  # noqa: E402


class Item(persistent.Persistent):
    """Persistent payload object (``__main__.Item`` in this script)."""

    def __init__(self, payload):
        self.payload = payload


CHECKS = []


def check(name):
    def decorator(func):
        CHECKS.append((name, func))
        return func

    return decorator


def sha(data):
    return hashlib.sha256(data or b"").hexdigest()


class Lab:
    def __init__(self, workdir: Path, name: str):
        self.dir = workdir / name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = str(self.dir / "Data.fs")
        self.storage = FileStorage(self.path)
        self.db = DB(self.storage)
        self.conn = self.db.open()
        self.tree = OOBTree()
        self.conn.root()["tree"] = self.tree
        transaction.commit()
        self.setup_tid = self.storage.lastTransaction()

    def add(self, key, size=1024, fill=0x61, conn=None):
        connection = conn or self.conn
        tree = connection.root()["tree"]
        tree[key] = Item(bytes([fill & 0xFF]) * size)
        transaction.commit()
        return self.storage.lastTransaction()

    def pack(self, pack_time=None, keep_old=True):
        self.storage.pack_keep_old = keep_old
        self.db.pack(time.time() if pack_time is None else pack_time)

    def drain(self, archive, checkpoint, max_batch=4):
        delivered, gaps = [], []
        current = checkpoint
        while True:
            with archive.read_batch(
                current, max_transactions=max_batch) as batch:
                gaps.extend(batch.gaps)
                for txn in batch:
                    delivered.append(txn.tid)
                if batch.checkpoint is not None:
                    current = batch.checkpoint
                count = batch.count
            if count == 0:
                break
        return delivered, gaps, current

    def close(self):
        for closer in (self.conn.close, self.db.close, self.storage.close):
            try:
                closer()
            except Exception:  # noqa: BLE001
                pass


@check("continuous delivery resumes from persisted TID after restart")
def check_continuous(workdir):
    lab = Lab(workdir, "continuous")
    try:
        tids = [lab.add(f"k{i}", size=256, fill=0x40 + i) for i in range(10)]
        ledger = CheckpointStore(lab.dir / "archive-checkpoint.json")
        ledger.save(ArchiveCheckpoint(tids[2]))

        # Service exits and restarts: fresh archive + ledger read.
        archive = TransactionArchive(lab.path)
        cp = ledger.load()
        resolution = archive.resolve(cp)
        assert resolution.status == "exact", resolution.status
        assert resolution.resume_tid == tids[3]
        delivered, gaps, final_cp = lab.drain(archive, cp, max_batch=3)
        assert not gaps, gaps
        assert delivered == tids[3:], (delivered, tids[3:])
        assert len(delivered) == len(set(delivered))
        ledger.save(final_cp)
        archive.close()

        archive2 = TransactionArchive(lab.path)
        again, _, _ = lab.drain(archive2, ledger.load())
        assert again == [], again
        archive2.close()
        return f"{len(tids)} txns; resumed at {tids[3].hex()[:12]}; no overlap"
    finally:
        lab.close()


def build_gap_history(lab):
    before = [lab.add(f"h{i}", size=1024, fill=0x50 + i) for i in range(3)]
    lab.conn.root()["tree"]["victim"] = Item(b"V" * 4096)
    transaction.commit()
    checkpoint = lab.storage.lastTransaction()
    del lab.conn.root()["tree"]["victim"]
    transaction.commit()
    delete_tid = lab.storage.lastTransaction()
    after = [lab.add(f"j{i}", size=1024, fill=0x60 + i) for i in range(3)]
    return before, checkpoint, delete_tid, after


@check("packed-away published interval is an explicit gap with real bounds")
def check_gap(workdir):
    lab = Lab(workdir, "gap")
    try:
        before, checkpoint, delete_tid, after = build_gap_history(lab)
        pre_pack = scan_tids(lab.path)
        assert checkpoint in pre_pack
        lab.pack()
        live = scan_tids(lab.path)
        old = scan_tids(lab.path + ".old")
        assert checkpoint not in live
        assert checkpoint in old

        archive = TransactionArchive(lab.path)
        resolution = archive.resolve(checkpoint)
        assert resolution.status == "gap", resolution.status
        gap = resolution.gap
        assert gap.checkpoint == checkpoint
        assert gap.first_available == after[0]
        assert gap.nearest_before == before[-1]
        missing = reconcile_gap_tids(gap, lab.path + ".old")
        assert missing == [checkpoint, delete_tid], missing

        delivered, gaps, final_cp = lab.drain(
            archive, ArchiveCheckpoint(checkpoint), max_batch=2
        )
        assert len(gaps) == 1 and gaps[0] == gap
        assert delivered == after == live[live.index(after[0]):]
        assert len(delivered) == len(set(delivered))
        assert final_cp.tid == after[-1]
        assert archive.resolve(final_cp).status == "exact"
        archive.close()
        return (
            f"gap {checkpoint.hex()[:12]}..{after[0].hex()[:12]}; "
            f"recycled={[t.hex()[:12] for t in missing]}; "
            f"delivered retained suffix {len(delivered)} txns"
        )
    finally:
        lab.close()


@check("both reopen scenes around pack handoff match real TIDs")
def check_two_scenes(workdir):
    lab = Lab(workdir, "scenes")
    try:
        _before, checkpoint, _delete, after = build_gap_history(lab)
        lab.pack()
        old_real = scan_tids(lab.path + ".old")
        live_real = scan_tids(lab.path)

        with TransactionArchive(lab.path + ".old") as old_archive:
            old_res = old_archive.resolve(checkpoint)
            assert old_res.status == "exact"
            old_delivered, old_gaps, _ = lab.drain(
                old_archive, ArchiveCheckpoint(checkpoint), max_batch=5
            )
            assert old_gaps == []
            assert old_delivered == old_real[old_real.index(checkpoint) + 1:]
            assert all(t in old_real for t in old_delivered)

        with TransactionArchive(lab.path) as live_archive:
            live_res = live_archive.resolve(checkpoint)
            assert live_res.status == "gap"
            assert live_res.gap.first_available == after[0]
            live_delivered, live_gaps, _ = lab.drain(
                live_archive, ArchiveCheckpoint(checkpoint), max_batch=5
            )
            assert len(live_gaps) == 1
            assert live_delivered == live_real[live_real.index(after[0]):]
            assert all(t in live_real for t in live_delivered)

        # A stale staging file from an interrupted handoff is ignored.
        staging = Path(lab.path + ".pack")
        staging.write_bytes(b"partial pack staging")
        with TransactionArchive(lab.path) as archive:
            res = archive.resolve(checkpoint)
            assert res.status == "gap" and res.gap.first_available == after[0]
        staging.unlink()
        return "pre-handoff (.old) exact continuation and post-handoff gap " \
               "both reconcile to independent TID scans"
    finally:
        lab.close()


@check("transactions after handoff keep their own TID identity")
def check_new_identity(workdir):
    lab = Lab(workdir, "newid")
    try:
        _before, checkpoint, _delete, after = build_gap_history(lab)
        lab.pack()
        old_epoch = TransactionArchive(lab.path + ".old").boundary().epoch
        new_tids = [
            lab.add(f"new{i}", size=512, fill=0x80 + i)
            for i in range(4)
        ]

        cp = ArchiveCheckpoint(checkpoint, epoch=old_epoch)
        with TransactionArchive(lab.path) as archive:
            res = archive.resolve(cp)
            assert res.status == "gap" and res.handoff
            assert res.boundary.epoch != old_epoch
            delivered, gaps, final_cp = lab.drain(archive, cp, max_batch=2)
            assert gaps[0].first_available == after[0]
            assert delivered == after + new_tids
            assert final_cp.tid == new_tids[-1]
            assert final_cp.epoch == res.boundary.epoch
        assert scan_tids(lab.path)[-4:] == new_tids
        return (
            f"old retained suffix {len(after)} + post-handoff "
            f"{len(new_tids)} new TIDs"
        )
    finally:
        lab.close()


@check("interleaved pack and concurrent writes reconcile without corruption")
def check_concurrent(workdir):
    lab = Lab(workdir, "concurrent")
    try:
        writer_tids, errors = [], []
        start = threading.Event()
        half = threading.Event()

        def writer():
            try:
                start.wait(10)
                for i in range(40):
                    conn = lab.db.open()
                    try:
                        tree = conn.root()["tree"]
                        tree[f"w{i:03d}"] = Item(bytes([i % 256]) * 2048)
                        transaction.commit()
                        writer_tids.append(lab.storage.lastTransaction())
                    finally:
                        conn.close()
                    if i == 19:
                        half.set()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=writer)
        thread.start()
        start.set()
        assert half.wait(15)
        pack_error = []

        def packer():
            try:
                lab.db.pack(time.time())
            except BaseException as exc:  # noqa: BLE001
                pack_error.append(exc)

        pack_thread = threading.Thread(target=packer)
        pack_thread.start()
        pack_thread.join(90)
        thread.join(90)
        assert not pack_thread.is_alive() and not thread.is_alive()
        assert not errors, errors
        assert not pack_error, pack_error
        assert len(writer_tids) == 40

        final_real = scan_tids(lab.path)
        old_path = lab.path + ".old"
        old_real = scan_tids(old_path) if Path(old_path).exists() else []
        with TransactionArchive(lab.path) as archive:
            delivered, gaps, final_cp = lab.drain(
                archive, ArchiveCheckpoint(lab.setup_tid), max_batch=6
            )
        assert delivered == sorted(delivered)
        assert len(delivered) == len(set(delivered))
        assert all(t in final_real or t in old_real for t in delivered)
        for tid in writer_tids:
            assert tid in final_real, tid.hex()
        assert final_cp.tid == final_real[-1]
        for gap in gaps:
            assert gap.first_available in final_real
        return f"40 concurrent writes + pack; archive delivered {len(delivered)} " \
               f"ordered unique TIDs; {len(gaps)} explicit gap(s)"
    finally:
        lab.close()


@check("old read transaction object revisions stay consistent across pack")
def check_old_reader(workdir):
    lab = Lab(workdir, "oldreader")
    try:
        time.sleep(1.1)  # widen TID window for a chain-preserving rewrite
        doc_obj = Item(b"revision-zero")
        lab.conn.root()["doc"] = doc_obj
        transaction.commit()
        r0 = lab.storage.lastTransaction()
        doc_obj.payload = b"revision-one"
        transaction.commit()
        r1 = lab.storage.lastTransaction()
        doc_obj.payload = b"revision-two"
        transaction.commit()
        r2 = lab.storage.lastTransaction()
        oid = doc_obj._p_oid

        before = {t: sha(lab.storage.loadSerial(oid, t)) for t in (r0, r1, r2)}
        historical = lab.db.open(at=r1)
        assert historical.root()["doc"].payload == b"revision-one"

        target = TimeStamp(lab.setup_tid).timeTime() + 0.5
        lab.pack(pack_time=target)

        for tid, digest in before.items():
            assert sha(lab.storage.loadSerial(oid, tid)) == digest
        assert historical.root()["doc"].payload == b"revision-one"
        historical2 = lab.db.open(at=r1)
        assert historical2.root()["doc"].payload == b"revision-one"
        historical.close()
        historical2.close()

        found = {}
        with TransactionArchive(lab.path) as archive:
            with archive.read_batch(None, max_transactions=1000) as batch:
                for txn in batch:
                    for record in txn:
                        if record.oid == oid and record.data:
                            found.setdefault(txn.tid, sha(record.data))
        for tid, digest in before.items():
            assert found.get(tid) == digest, tid.hex()
        return "three revisions identical via loadSerial, two historical reads " \
               "and archive records after the pack rewrite"
    finally:
        lab.close()


# -- RSS subprocess benchmark -------------------------------------------------

RSS_DRIVER = Path(__file__).resolve()


def rss_build(directory: Path):
    st = FileStorage(str(directory / "Data.fs"))
    db = DB(st)
    conn = db.open()
    root = conn.root()
    root["tree"] = OOBTree()
    transaction.commit()
    base = st.lastTransaction()
    count, size = 256, 128 * 1024
    for i in range(count):
        root["tree"][f"i{i}"] = Item(bytes([i & 255]) * size)
        transaction.commit()
    (directory / "tids.json").write_text(
        json.dumps({"base": base.hex(), "count": count, "size": size})
    )
    conn.close()
    db.close()
    st.close()


def rss_measure(directory: Path):
    info = json.loads((directory / "tids.json").read_text())
    base = bytes.fromhex(info["base"])
    archive = TransactionArchive(str(directory / "Data.fs"))
    base_peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_data, txn_count = 0, 0
    cp = base
    while True:
        with archive.read_batch(cp, max_transactions=16) as batch:
            for txn in batch:
                txn_count += 1
                for record in txn:
                    if record.data:
                        total_data += len(record.data)
            if batch.checkpoint is not None:
                cp = batch.checkpoint.tid
            if batch.count == 0:
                break
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    archive.close()
    scale = 1.0 / (1024 * 1024) if sys.platform == "darwin" else 1.0 / 1024.0
    return {
        "extra_mib": round((peak - base_peak) * scale, 3),
        "peak_mib": round(peak * scale, 2),
        "total_data_mib": round(total_data / 1048576, 2),
        "txn_count": txn_count,
    }


@check("32 MiB incremental archive extra RSS < 12 MiB (fresh subprocess)")
def check_rss(workdir):
    rss_dir = workdir / "rss32"
    rss_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    build = subprocess.run(
        [sys.executable, str(RSS_DRIVER), "--rss-build", str(rss_dir)],
        capture_output=True, text=True, env=env, timeout=300,
    )
    assert build.returncode == 0, build.stderr
    measure = subprocess.run(
        [sys.executable, str(RSS_DRIVER), "--rss-measure", str(rss_dir)],
        capture_output=True, text=True, env=env, timeout=300,
    )
    assert measure.returncode == 0, measure.stderr
    line = next(
        ln for ln in measure.stdout.splitlines()
        if ln.startswith("RSS_RESULT "))
    report = json.loads(line[len("RSS_RESULT "):])
    assert report["total_data_mib"] >= 32.0, report
    assert report["txn_count"] == 256, report
    assert report["extra_mib"] < 12.0, report
    return json.dumps(report, ensure_ascii=False)


def run_all():
    workdir = Path(os.environ.get("W15_VERIFY_WORKDIR") or tempfile.mkdtemp(
        prefix="w15-verify-"))
    print(f"[verify_w15] workdir: {workdir}")
    results = []
    for name, func in CHECKS:
        started = time.time()
        try:
            detail = func(workdir)
            results.append((name, True, detail, time.time() - started))
            print(f"PASS  {name}  ({time.time() - started:.1f}s)")
            print(f"      {detail}")
        except Exception as exc:  # noqa: BLE001
            results.append((name, False, f"{type(exc).__name__}: {exc}",
                            time.time() - started))
            print(f"FAIL  {name}  ({time.time() - started:.1f}s)")
            traceback.print_exc()
    receipt = workdir / "verification-receipt.json"
    rows = [
        {"check": n, "ok": ok, "detail": d, "seconds": round(s, 2)}
        for n, ok, d, s in results
    ]
    receipt.write_text(json.dumps(
        {"workdir": str(workdir), "results": rows},
        indent=2, ensure_ascii=False))
    passed = sum(1 for _, ok, _, _ in results if ok)
    print(
        f"\n[verify_w15] {passed}/{len(results)} checks passed; "
        f"receipt: {receipt}"
    )
    if passed != len(results):
        print("W15_VERIFY_FAILED")
        return 1
    print("W15_VERIFY_ALL_PASS")
    return 0


def main(argv):
    if len(argv) == 3 and argv[1] == "--rss-build":
        rss_build(Path(argv[2]))
        print("RSS_BUILD_OK")
        return 0
    if len(argv) == 3 and argv[1] == "--rss-measure":
        report = rss_measure(Path(argv[2]))
        print("RSS_RESULT " + json.dumps(report))
        return 0
    return run_all()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
