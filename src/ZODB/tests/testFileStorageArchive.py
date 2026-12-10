##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE.
#
##############################################################################
"""Tests for the pack-safe, resumable transaction archive cursor.

These tests exercise the acceptance scenario from
FB-20261209-SS-W15: an archive consumer resumes a TID progress credential
after FileStorage pack and concurrent writes, must keep delivering the
retained range once and in order, must report recycled intervals as
explicit gaps with real TID bounds, must reconcile both reopen scenes
around the pack file handoff, must preserve old read-transaction
revisions, and must stay memory-bounded while streaming a 32 MiB range.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import persistent
import transaction
from BTrees.OOBTree import OOBTree

from ZODB import DB
from ZODB.FileStorage import FileStorage
from ZODB.FileStorage.archive import ArchiveCheckpoint
from ZODB.FileStorage.archive import ArchiveGap
from ZODB.FileStorage.archive import CheckpointStore
from ZODB.FileStorage.archive import TransactionArchive
from ZODB.FileStorage.archive import reconcile_gap_tids
from ZODB.FileStorage.archive import scan_tids


class Payload(persistent.Persistent):
    """A persisted object carrying an arbitrary byte payload."""

    def __init__(self, payload):
        self.payload = payload


def sha256_bytes(data):
    return hashlib.sha256(data or b"").hexdigest()


class ArchiveScenario(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="zodb-w15-archive-")
        self.fs_path = os.path.join(self.tmpdir, "Data.fs")
        self.storage = FileStorage(self.fs_path)
        self.db = DB(self.storage)
        self.conn = self.db.open()
        self.tree = OOBTree()
        self.conn.root()["tree"] = self.tree
        transaction.commit()
        self.setup_tid = self.storage.lastTransaction()
        self._writer_lock = threading.Lock()

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.db.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.storage.close()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    # -- helpers ---------------------------------------------------------

    def add_item(self, key, size=1024, fill=0x61, *, conn=None):
        connection = conn or self.conn
        tree = connection.root()["tree"]
        tree[key] = Payload(bytes([fill & 0xFF]) * size)
        transaction.commit()
        return self.storage.lastTransaction()

    def add_versioned_doc(self, payload):
        root = self.conn.root()
        doc = root.get("doc")
        if doc is None:
            doc = Payload(payload)
            root["doc"] = doc
        else:
            doc.payload = payload
        transaction.commit()
        return doc, self.storage.lastTransaction()

    def drain(self, archive, checkpoint, *, max_transactions=4, stop=None):
        """Stream every batch from ``checkpoint``; return delivered TIDs."""
        delivered = []
        gaps = []
        current = checkpoint
        for _ in range(100000):
            with archive.read_batch(
                current,
                max_transactions=max_transactions,
                stop=stop,
            ) as batch:
                gaps.extend(batch.gaps)
                for txn in batch:
                    delivered.append(txn.tid)
                if batch.checkpoint is not None:
                    current = batch.checkpoint
                count = batch.count
            if count == 0:
                break
        return delivered, gaps, current

    def pack_now(self, *, keep_old=True, pack_time=None):
        self.storage.pack_keep_old = keep_old
        self.db.pack(time.time() if pack_time is None else pack_time)


class CheckpointCredentialTests(unittest.TestCase):

    def test_token_roundtrip_and_input_coercion(self):
        tid = bytes.fromhex("040d9b9187797699")
        cp = ArchiveCheckpoint(tid, epoch="epoch-x", batches=2)
        restored = ArchiveCheckpoint.from_token(cp.to_token())
        self.assertEqual(restored, cp)
        as_int = ArchiveCheckpoint(int.from_bytes(tid, "big"))
        self.assertEqual(as_int.tid, tid)
        self.assertEqual(
            ArchiveCheckpoint("040d9b9187797699").tid,
            tid,
        )
        self.assertEqual(cp.advanced(tid, epoch="e2").batches, 3)
        self.assertEqual(cp.advanced(tid).epoch, "epoch-x")

    def test_invalid_credentials_rejected(self):
        with self.assertRaises(Exception):
            ArchiveCheckpoint(b"short")
        with self.assertRaises(Exception):
            ArchiveCheckpoint.from_token("not-a-token")
        store = CheckpointStore(os.path.join(tempfile.mkdtemp(), "cp.json"))
        self.assertIsNone(store.load())
        cp = ArchiveCheckpoint(b"\x00" * 8)
        store.save(cp)
        self.assertEqual(store.load(), cp)
        store.clear()
        self.assertIsNone(store.load())


class ContinuousDeliveryTests(ArchiveScenario):

    def test_continuous_delivery_follows_checkpoint_without_duplicates(self):
        tids = [
            self.add_item(f"k{i}", size=256, fill=0x40 + i)
            for i in range(10)
        ]

        store_path = os.path.join(self.tmpdir, "archive-checkpoint.json")
        store = CheckpointStore(store_path)
        store.save(ArchiveCheckpoint(tids[2]))

        # Simulate service restart: fresh archive object and ledger read.
        archive = TransactionArchive(self.fs_path)
        cp = store.load()
        resolution = archive.resolve(cp)
        self.assertEqual(resolution.status, "exact")
        self.assertEqual(resolution.resume_tid, tids[3])

        delivered, gaps, final_cp = self.drain(archive, cp, max_transactions=3)
        self.assertEqual(gaps, [])
        self.assertEqual(delivered, tids[3:])
        self.assertEqual(len(delivered), len(set(delivered)))
        store.save(final_cp)

        # A second recovery resumes exactly at the new frontier: nothing new.
        archive2 = TransactionArchive(self.fs_path)
        cp2 = CheckpointStore(store_path).load()
        self.assertEqual(cp2.tid, tids[-1])
        delivered2, _, _ = self.drain(archive2, cp2)
        self.assertEqual(delivered2, [])
        archive.close()
        archive2.close()

    def test_batch_respects_transaction_and_byte_bounds(self):
        for i in range(6):
            self.add_item(f"b{i}", size=4096)
        archive = TransactionArchive(self.fs_path)
        with archive.read_batch(None, max_transactions=2) as batch:
            tids = [txn.tid for txn in batch]
            self.assertEqual(len(tids), 2)
            self.assertGreater(batch.bytes_read, 0)
            self.assertEqual(batch.count, 2)
            self.assertIsNotNone(batch.checkpoint)
        with archive.read_batch(
            None, max_transactions=100, max_bytes=2000) as batch:
            count = 0
            for txn in batch:
                count += 1
                self.assertGreaterEqual(batch.bytes_read, 0)
            self.assertGreaterEqual(count, 1)
        archive.close()

    def test_streamed_records_match_transaction_tid_and_payload(self):
        item_oids = {}
        expected_digests = {}
        tids = []
        for i in range(4):
            payload = bytes([0x70 + i]) * 512
            tid = self.add_item(f"p{i}", size=len(payload), fill=0x70 + i)
            item_oid = self.tree[f"p{i}"]._p_oid
            item_oids[tid] = item_oid
            expected_digests[tid] = sha256_bytes(
                self.storage.loadSerial(item_oid, tid)
            )
            tids.append(tid)
        oid_to_tid = {oid: tid for tid, oid in item_oids.items()}
        archive = TransactionArchive(self.fs_path)
        with archive.read_batch(self.setup_tid, max_transactions=100) as batch:
            seen_digests = {}
            for txn in batch:
                for record in txn:
                    self.assertEqual(record.tid, txn.tid)
                    if record.oid in oid_to_tid and record.data:
                        self.assertEqual(record.tid, oid_to_tid[record.oid])
                        seen_digests[txn.tid] = sha256_bytes(record.data)
            for tid in tids:
                self.assertEqual(seen_digests[tid], expected_digests[tid])
        archive.close()


class PackHandoffTests(ArchiveScenario):

    def _build_gap_history(self):
        before = [
            self.add_item(f"h{i}", size=1024, fill=0x50 + i)
            for i in range(3)
        ]
        # The acknowledged checkpoint transaction publishes a victim.
        self.conn.root()["tree"]["victim"] = Payload(b"V" * 4096)
        transaction.commit()
        checkpoint = self.storage.lastTransaction()
        # Removing the victim makes the create and delete transactions
        # garbage once pack GC runs.
        del self.conn.root()["tree"]["victim"]
        transaction.commit()
        delete_tid = self.storage.lastTransaction()
        after = [
            self.add_item(f"j{i}", size=1024, fill=0x60 + i)
            for i in range(3)
        ]
        return before, checkpoint, delete_tid, after

    def test_pack_preserves_checkpoint_and_continues_after_it(self):
        tids = [self.add_item(f"k{i}", size=256) for i in range(8)]
        checkpoint = tids[3]
        before_positions = {}
        with TransactionArchive(self.fs_path) as archive:
            resolution = archive.resolve(checkpoint)
            self.assertEqual(resolution.status, "exact")
            # Capture the resume offset in the old generation.
            before_positions["live"] = resolution.resume_pos

        self.pack_now()

        self.assertIn(checkpoint, scan_tids(self.fs_path))
        with TransactionArchive(self.fs_path) as archive:
            resolution = archive.resolve(checkpoint)
            self.assertEqual(resolution.status, "exact")
            self.assertEqual(resolution.resume_tid, tids[4])
            after_pos = resolution.resume_pos

            delivered, gaps, final_cp = self.drain(
                archive, ArchiveCheckpoint(checkpoint), max_transactions=2
            )
            self.assertEqual(gaps, [])
            self.assertEqual(delivered, tids[4:])
            self.assertEqual(final_cp.tid, tids[-1])

        # The same TID frontier resolves in the preserved pre-pack file too.
        # ``.old`` is the untouched pre-pack generation, so its offset equals
        # the one captured before the pack and differs from the rewritten
        # offset in the packed live file; the credential stays TID-based.
        old_path = self.fs_path + ".old"
        self.assertTrue(os.path.exists(old_path))
        with TransactionArchive(old_path) as old_archive:
            old_resolution = old_archive.resolve(checkpoint)
            self.assertEqual(old_resolution.status, "exact")
            self.assertEqual(old_resolution.resume_tid, tids[4])
            self.assertEqual(
                old_resolution.resume_pos, before_positions["live"]
            )
            self.assertNotEqual(old_resolution.resume_pos, after_pos)

    def test_recycled_interval_is_reported_as_explicit_gap(self):
        before, checkpoint, delete_tid, after = self._build_gap_history()

        self.pack_now()
        live_tids = scan_tids(self.fs_path)
        old_tids = scan_tids(self.fs_path + ".old")
        self.assertNotIn(checkpoint, live_tids)
        self.assertIn(checkpoint, old_tids)

        with TransactionArchive(self.fs_path) as archive:
            resolution = archive.resolve(checkpoint)
            self.assertEqual(resolution.status, "gap")
            gap = resolution.gap
            self.assertIsInstance(gap, ArchiveGap)
            self.assertEqual(gap.checkpoint, checkpoint)
            self.assertEqual(gap.first_available, after[0])
            self.assertEqual(gap.nearest_before, before[-1])
            self.assertEqual(resolution.resume_tid, after[0])

            # The old generation names exactly the recycled published TIDs.
            missing = reconcile_gap_tids(gap, self.fs_path + ".old")
            self.assertEqual(missing, [checkpoint, delete_tid])

            delivered, gaps, final_cp = self.drain(
                archive, ArchiveCheckpoint(checkpoint), max_transactions=2
            )
            self.assertEqual(len(gaps), 1)
            self.assertEqual(gaps[0], gap)
            # Retained history is delivered completely, in order, once.
            self.assertEqual(delivered, after)
            self.assertEqual(len(delivered), len(set(delivered)))
            self.assertEqual(delivered, live_tids[live_tids.index(after[0]):])
            self.assertEqual(final_cp.tid, after[-1])

            # After consuming the gap suffix the frontier is exact again.
            next_resolution = archive.resolve(final_cp)
            self.assertEqual(next_resolution.status, "exact")
            self.assertIsNone(next_resolution.gap)

    def test_both_reopen_scenes_align_with_real_transaction_numbers(self):
        before, checkpoint, delete_tid, after = self._build_gap_history()
        self.pack_now()

        old_path = self.fs_path + ".old"
        live_path = self.fs_path
        old_real = scan_tids(old_path)
        live_real = scan_tids(live_path)

        # Scene 1: reopen against the pre-handoff generation (the file the
        # storage still had when the service crashed before the rename).
        with TransactionArchive(old_path) as old_archive:
            old_resolution = old_archive.resolve(checkpoint)
            self.assertEqual(old_resolution.status, "exact")
            old_delivered, old_gaps, _ = self.drain(
                old_archive, ArchiveCheckpoint(checkpoint), max_transactions=5
            )
            self.assertEqual(old_gaps, [])
            self.assertEqual(
                old_delivered, old_real[old_real.index(checkpoint) + 1:]
            )
            for tid in old_delivered:
                self.assertIn(tid, old_real)

        # Scene 2: reopen against the post-handoff packed file.
        with TransactionArchive(live_path) as live_archive:
            live_resolution = live_archive.resolve(checkpoint)
            self.assertEqual(live_resolution.status, "gap")
            self.assertEqual(live_resolution.gap.first_available, after[0])
            live_delivered, live_gaps, _ = self.drain(
                live_archive, ArchiveCheckpoint(checkpoint), max_transactions=5
            )
            self.assertEqual(len(live_gaps), 1)
            live_start = live_real.index(after[0])
            self.assertEqual(live_delivered, live_real[live_start:])
            for tid in live_delivered:
                self.assertIn(tid, live_real)

        # A stray staging file from an interrupted handoff is never read.
        staging = live_path + ".pack"
        with open(staging, "wb") as handle:
            handle.write(b"not a real packed file")
        with TransactionArchive(live_path) as archive:
            resolution = archive.resolve(checkpoint)
            self.assertEqual(resolution.status, "gap")
            self.assertEqual(resolution.gap.first_available, after[0])
        os.unlink(staging)

    def test_new_transactions_after_handoff_keep_their_identity(self):
        _before, checkpoint, _delete, after = self._build_gap_history()
        self.pack_now()
        old_epoch = TransactionArchive(self.fs_path + ".old").boundary().epoch

        # New writes land in the replacement file with fresh TIDs.
        new_tids = [
            self.add_item(f"new{i}", size=512, fill=0x80 + i)
            for i in range(4)
        ]

        cp_with_old_epoch = ArchiveCheckpoint(checkpoint, epoch=old_epoch)
        with TransactionArchive(self.fs_path) as archive:
            resolution = archive.resolve(cp_with_old_epoch)
            self.assertEqual(resolution.status, "gap")
            self.assertTrue(resolution.handoff)
            self.assertNotEqual(resolution.boundary.epoch, old_epoch)

            delivered, gaps, final_cp = self.drain(
                archive, cp_with_old_epoch, max_transactions=2
            )
            self.assertEqual(gaps[0].first_available, after[0])
            # Old retained suffix first, then the brand-new transactions.
            self.assertEqual(delivered, after + new_tids)
            self.assertEqual(final_cp.tid, new_tids[-1])
            self.assertEqual(final_cp.epoch, resolution.boundary.epoch)

        # The independent physical scan agrees with the archive ordering.
        self.assertEqual(scan_tids(self.fs_path)[-4:], new_tids)


class OldReadTransactionTests(ArchiveScenario):

    def test_historical_reader_revisions_stay_consistent_across_pack(self):
        from persistent.TimeStamp import TimeStamp

        # Open a clear time window between the setup transaction and the
        # document revisions so a pack can rewrite the file while copying
        # the whole revision chain (pack stop between setup and r0).
        time.sleep(1.1)
        doc, r0 = self.add_versioned_doc(b"revision-zero")
        doc.payload = b"revision-one"
        transaction.commit()
        r1 = self.storage.lastTransaction()
        doc.payload = b"revision-two"
        transaction.commit()
        r2 = self.storage.lastTransaction()
        oid = doc._p_oid

        expected = {
            r0: sha256_bytes(self.storage.loadSerial(oid, r0)),
            r1: sha256_bytes(self.storage.loadSerial(oid, r1)),
            r2: sha256_bytes(self.storage.loadSerial(oid, r2)),
        }

        # A long-lived old read transaction opened at r1 stays open across
        # the pack handoff and must keep seeing revision one.
        historical = self.db.open(at=r1)
        self.addCleanup(historical.close)
        self.assertEqual(historical.root()["doc"].payload, b"revision-one")

        pack_target = TimeStamp(self.setup_tid).timeTime() + 0.5
        self.pack_now(pack_time=pack_target)
        self.assertTrue(os.path.exists(self.fs_path + ".old"))

        # Raw serial reads still return identical revision bytes after the
        # physical rewrite and offset remapping.
        for tid, digest in expected.items():
            data = self.storage.loadSerial(oid, tid)
            self.assertEqual(sha256_bytes(data), digest)

        # The already-open old transaction is unaffected by the handoff.
        self.assertEqual(historical.root()["doc"].payload, b"revision-one")

        # Reopening the historical view at the same TID is consistent too;
        # the fresh connection loads through loadBefore on the rewritten log.
        historical2 = self.db.open(at=r1)
        self.addCleanup(historical2.close)
        self.assertEqual(historical2.root()["doc"].payload, b"revision-one")

        # The archive stream reports the same object revisions with matching
        # transaction ids.
        archive = TransactionArchive(self.fs_path)
        self.addCleanup(archive.close)
        found = {}
        with archive.read_batch(None, max_transactions=1000) as batch:
            for txn in batch:
                for record in txn:
                    if record.oid == oid and record.data:
                        found.setdefault(txn.tid, sha256_bytes(record.data))
        for tid, digest in expected.items():
            self.assertIn(tid, found)
            self.assertEqual(found[tid], digest)
        archive.close()


class ConcurrentPackWriteTests(ArchiveScenario):

    def test_archive_reconciles_after_interleaved_pack_and_writes(self):
        writer_tids = []
        writer_errors = []
        start_writer = threading.Event()
        half_done = threading.Event()

        def writer():
            try:
                start_writer.wait(5)
                for i in range(40):
                    conn = self.db.open()
                    try:
                        tree = conn.root()["tree"]
                        tree[f"w{i:03d}"] = Payload(bytes([i % 256]) * 2048)
                        transaction.commit()
                        writer_tids.append(self.storage.lastTransaction())
                    finally:
                        conn.close()
                    if i == 19:
                        half_done.set()
            except BaseException as exc:  # noqa: BLE001
                writer_errors.append(exc)

        thread = threading.Thread(target=writer)
        thread.start()
        start_writer.set()
        self.assertTrue(half_done.wait(10))

        pack_error = []

        def do_pack():
            try:
                self.db.pack(time.time())
            except BaseException as exc:  # noqa: BLE001
                pack_error.append(exc)

        pack_thread = threading.Thread(target=do_pack)
        pack_thread.start()
        pack_thread.join(60)
        thread.join(60)
        self.assertFalse(pack_thread.is_alive())
        self.assertFalse(thread.is_alive())
        self.assertFalse(writer_errors, writer_errors)
        self.assertFalse(pack_error, pack_error)
        self.assertEqual(len(writer_tids), 40)

        final_real = scan_tids(self.fs_path)
        old_real = scan_tids(self.fs_path + ".old") if os.path.exists(
            self.fs_path + ".old"
        ) else []

        archive = TransactionArchive(self.fs_path)
        delivered, gaps, final_cp = self.drain(
            archive, ArchiveCheckpoint(self.setup_tid), max_transactions=6
        )
        archive.close()

        # The stream is strictly ordered and duplicate-free.
        self.assertEqual(delivered, sorted(delivered))
        self.assertEqual(len(delivered), len(set(delivered)))
        for tid in delivered:
            self.assertTrue(tid in final_real or tid in old_real)
        # Every writer transaction survives as a reachable item record.
        for tid in writer_tids:
            self.assertIn(tid, final_real)
        self.assertEqual(final_cp.tid, final_real[-1])
        # Any gap must carry real bounds present in the two generations.
        for gap in gaps:
            self.assertIn(gap.first_available, final_real)
            if gap.nearest_before is not None:
                self.assertIn(gap.nearest_before, final_real + old_real)


class RssBoundedArchiveTests(unittest.TestCase):
    """The 32 MiB incremental archive must add < 12 MiB peak RSS."""

    DRIVER = r'''
import hashlib, json, os, resource, sys, tempfile
from pathlib import Path
import persistent, transaction
from BTrees.OOBTree import OOBTree
from ZODB import DB
from ZODB.FileStorage import FileStorage
from ZODB.FileStorage.archive import TransactionArchive

db_dir = Path(sys.argv[1])
mode = sys.argv[2]
path = str(db_dir / "Data.fs")

class Item(persistent.Persistent):
    def __init__(self, p): self.p = p

if mode == "build":
    st = FileStorage(path); db = DB(st)
    conn = db.open(); root = conn.root()
    root["tree"] = OOBTree(); transaction.commit()
    base_tid = st.lastTransaction()
    MiB = 1024 * 1024
    n = 256; size = 128 * 1024
    for i in range(n):
        root["tree"][f"i{i}"] = Item(bytes([i & 255]) * size)
        transaction.commit()
    end_tid = st.lastTransaction()
    (db_dir / "tids.json").write_text(json.dumps(
        {"base": base_tid.hex(), "end": end_tid.hex(), "n": n, "size": size}))
    conn.close(); db.close(); st.close()
    print("BUILT", n * size)
else:
    info = json.loads((db_dir / "tids.json").read_text())
    base = bytes.fromhex(info["base"])
    archive = TransactionArchive(path)
    base_peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    digest = hashlib.sha256()
    total_data = 0; txn_count = 0; rec_count = 0
    cp = base
    for _ in range(10000):
        with archive.read_batch(cp, max_transactions=16) as batch:
            for txn in batch:
                txn_count += 1
                for rec in txn:
                    data = rec.data
                    if data:
                        digest.update(data)
                        total_data += len(data)
                        rec_count += 1
            if batch.checkpoint is not None:
                cp = batch.checkpoint.tid
            if batch.count == 0:
                break
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    archive.close()
    if sys.platform == "darwin":
        scale = 1.0 / (1024 * 1024)
    else:
        scale = 1.0 / 1024.0  # ru_maxrss is KiB on Linux
    result = {
        "base_peak_mib": base_peak * scale,
        "peak_mib": peak * scale,
        "extra_mib": (peak - base_peak) * scale,
        "total_data_bytes": total_data,
        "txn_count": txn_count,
        "rec_count": rec_count,
        "digest": digest.hexdigest(),
    }
    print("RSS_RESULT " + json.dumps(result))
'''

    def test_32mib_incremental_archive_extra_rss_under_12mib(self):
        tmp = tempfile.mkdtemp(prefix="zodb-w15-rss-")
        try:
            driver = Path(tmp) / "rss_driver.py"
            driver.write_text(self.DRIVER)
            env = dict(os.environ)
            build = subprocess.run(
                [sys.executable, str(driver), tmp, "build"],
                capture_output=True, text=True, env=env, timeout=300,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            measured = subprocess.run(
                [sys.executable, str(driver), tmp, "measure"],
                capture_output=True, text=True, env=env, timeout=300,
            )
            self.assertEqual(measured.returncode, 0, measured.stderr)
            line = next(
                (ln for ln in measured.stdout.splitlines()
                 if ln.startswith("RSS_RESULT ")),
                None,
            )
            self.assertIsNotNone(line, measured.stdout + measured.stderr)
            report = json.loads(line[len("RSS_RESULT "):])
            # 256 * 128 KiB of payload plus pickle framing.
            self.assertGreaterEqual(
                report["total_data_bytes"], 32 * 1024 * 1024)
            self.assertEqual(report["txn_count"], 256)
            self.assertLess(
                report["extra_mib"], 12.0,
                "archive added %.2f MiB peak RSS (report=%s stderr=%s)"
                % (report["extra_mib"], report, measured.stderr[-2000:]),
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


def test_suite():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    suite.addTests(loader.loadTestsFromModule(sys.modules[__name__]))
    return suite


test_suite.__test__ = False  # for pytest; zope.testrunner calls test_suite()


if __name__ == "__main__":
    unittest.main(verbosity=2)
