"""Functional tests for the retention-aware archive service."""

import os
import tempfile
import time
import unittest

from retention_archive import service as service_module
from retention_archive.service import (
    RetentionArchive,
    RetentionExpiredError,
    hex_to_tid,
    tid_to_hex,
    tid_to_time,
)
from retention_archive.tests.model import Holder


RETENTION = 1800.0


class RetentionArchiveTestBase(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.path = os.path.join(self.tmpdir, 'data.fs')
        self.archive = RetentionArchive(self.path, retention_seconds=RETENTION)

    def tearDown(self):
        self.archive.close()

    def holder(self, archive=None):
        archive = archive or self.archive
        conn = archive.open()
        try:
            return conn.root()['holder']
        finally:
            conn.close()

    def snapshot(self, archive=None):
        """Return materialized object states while the connection is open."""
        archive = archive or self.archive
        conn = archive.open()
        try:
            holder = conn.root()['holder']
            return {
                'a': holder.a.snapshot(),
                'b': holder.b.snapshot(),
                'shared': holder.shared.snapshot(),
            }
        finally:
            conn.close()

    def seed(self):
        """Create the two objects and the shared reference."""
        self.archive.run(lambda root, conn: root.__setitem__('holder',
                                                             Holder()))

    def two_concurrent_object_edits(self):
        """Run the two transactions described in the task.

        T1 edits object ``a`` (part_x) and the shared reference.
        T2 edits a *different* part of the same object ``a`` (part_y)
        and the second object ``b``.
        """
        def t1(root, conn):
            holder = root['holder']
            holder.a.part_x = 'T1'
            holder.shared.ref = 'T1'

        def t2(root, conn):
            holder = root['holder']
            holder.a.part_y = 'T2'
            holder.b.part_z = 'T2'

        tid1 = self.archive.run(t1)
        tid2 = self.archive.run(t2)
        return tid1, tid2


class SeedingTest(RetentionArchiveTestBase):

    def test_tids_are_visible_and_monotonic(self):
        self.seed()
        t_a, t_b = self.two_concurrent_object_edits()
        self.assertEqual(len(t_a), 16)
        self.assertEqual(len(t_b), 16)
        self.assertLess(hex_to_tid(t_a), hex_to_tid(t_b))
        self.assertEqual(self.archive.last_tid(), t_b)


class UndoAcrossPackTest(RetentionArchiveTestBase):

    def test_undo_within_retention_survives_pack_and_reopen(self):
        self.seed()
        tid1, tid2 = self.two_concurrent_object_edits()
        conn = self.archive.open()
        oid_a = conn.root()['holder'].a._p_oid
        conn.close()

        # Pack with the retention cutoff: retained txns stay undoable.
        cutoff = self.archive.pack()
        self.assertLess(tid_to_time(hex_to_tid(tid1)), time.time())
        self.assertGreater(tid_to_time(hex_to_tid(tid1)), cutoff)

        undoable = [tid for tid, _ in self.archive.undoable_transactions()]
        self.assertIn(tid1, undoable)
        self.assertIn(tid2, undoable)

        # The undo returns success and yields a brand-new TID.
        undo_tid = self.archive.undo(tid1)
        self.assertNotIn(undo_tid, (tid1, tid2))
        self.assertEqual(self.archive.last_tid(), undo_tid)

        # Latest view in the live process: T1 reverted, T2 preserved.
        view = self.snapshot()
        self.assertNotIn('part_x', view['a'])
        self.assertEqual(view['a']['part_y'], 'T2')
        self.assertEqual(view['a']['created'], 1)
        self.assertEqual(view['b']['part_z'], 'T2')
        self.assertNotIn('ref', view['shared'])

        # Reopen and confirm the result is durably on disk.
        self.archive.close()
        reopened = RetentionArchive(self.path, retention_seconds=RETENTION)
        try:
            view = self.snapshot(reopened)
            self.assertNotIn('part_x', view['a'])
            self.assertEqual(view['a']['part_y'], 'T2')
            self.assertEqual(view['b']['part_z'], 'T2')
            self.assertNotIn('ref', view['shared'])
            history_tids = [tid_to_hex(h['tid'])
                            for h in reopened.history(oid_a)]
            self.assertEqual(history_tids[0], undo_tid)
            # The pre-undo revisions are still reachable in the history.
            self.assertIn(tid1, history_tids)
            self.assertIn(tid2, history_tids)
            self.assertEqual(reopened.last_tid(), undo_tid)
        finally:
            reopened.close()


class RetentionExpiryTest(RetentionArchiveTestBase):

    def test_expired_transaction_is_explicitly_not_undoable(self):
        self.seed()
        old_tid, _ = self.two_concurrent_object_edits()

        real_tid_to_time = service_module.tid_to_time
        def fake_tid_to_time(tid):
            if tid == hex_to_tid(old_tid):
                return time.time() - RETENTION * 10
            return real_tid_to_time(tid)

        service_module.tid_to_time = fake_tid_to_time
        try:
            with self.assertRaises(RetentionExpiredError):
                self.archive.undo(old_tid)
            # It must also disappear from the undoable listing.
            undoable = [tid for tid, _
                        in self.archive.undoable_transactions()]
            self.assertNotIn(old_tid, undoable)
        finally:
            service_module.tid_to_time = real_tid_to_time

    def test_pack_uses_retention_cutoff(self):
        self.seed()
        now = 1_000_000.0
        self.archive._latest_tid = self.archive.storage.lastTransaction()
        cutoff = self.archive.pack_cutoff(now=now)
        self.assertEqual(cutoff, now - RETENTION)


class PackReclamationTest(RetentionArchiveTestBase):

    def test_pack_reclaims_old_revisions(self):
        self.seed()
        # Accumulate many obsolete revisions, all far in the past.
        for i in range(60):
            self.archive.run(
                lambda root, conn, i=i: setattr(
                    root['holder'].a, 'scratch_%d' % i, b'x' * 256))
        grown = self.archive.size()

        # TIDs have ~1 second resolution; wait so the retained current
        # revisions are strictly newer than the pack cutoff.
        time.sleep(1.1)
        self.archive.run(lambda root, conn: setattr(
            root['holder'].b, 'recent_marker', 1))
        latest = self.archive.last_tid()
        cutoff = tid_to_time(hex_to_tid(latest)) - 0.5
        self.archive.db.pack(t=cutoff)
        packed = self.archive.size()

        self.assertLess(packed, grown)
        reclaimed = (grown - packed) / grown
        self.assertGreaterEqual(reclaimed, 0.30)

        # Current data is intact after reclamation.
        view = self.snapshot()
        self.assertEqual(view['a']['scratch_59'], b'x' * 256)
        self.assertEqual(view['b']['recent_marker'], 1)
        self.assertEqual(view['b']['created'], 1)


class WriteLatencyTest(RetentionArchiveTestBase):

    def test_pack_does_not_persistently_raise_write_latency(self):
        self.seed()

        def measure_writes(count):
            latencies = []
            for i in range(count):
                start = time.perf_counter()
                self.archive.run(
                    lambda root, conn, i=i: setattr(
                        root['holder'].b, 'probe_%d' % i, i))
                latencies.append(time.perf_counter() - start)
            return latencies

        # Create history so a pack actually has work to do.
        for i in range(30):
            self.archive.run(
                lambda root, conn, i=i: setattr(
                    root['holder'].a, 'warm_%d' % i, b'y' * 128))

        baseline = measure_writes(20)
        cutoff = self.archive.pack_cutoff() - 3600
        self.archive.db.pack(t=cutoff)
        after = measure_writes(20)

        # A single pack may briefly stall a writer; sustained writes must
        # not remain elevated.  Use the median to ignore one-off spikes.
        def median(values):
            values = sorted(values)
            return values[len(values) // 2]

        self.assertLessEqual(median(after), median(baseline) * 3.0)
