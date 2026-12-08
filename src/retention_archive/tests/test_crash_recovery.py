"""Crash-recovery tests around the FileStorage pack file handoff.

A separate process is killed at the two dangerous moments of the pack
handoff; a fresh process then reopens the storage.  The retained
transactions must remain undoable, the undo result must survive the
reopen, and the latest view must match the acknowledged TID.
"""

import os
import subprocess
import sys
import tempfile
import unittest

from retention_archive.service import (
    RetentionArchive,
    hex_to_tid,
    tid_to_hex,
    tid_to_time,
)
from retention_archive.tests._crash_worker import CRASH_POINTS


WORKER = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                      '_crash_worker.py'))


class PackHandoffCrashTest(unittest.TestCase):

    def _run_worker(self, crash_point, data_path):
        env = dict(os.environ)
        src_dir = os.path.abspath(
            os.path.join(os.path.dirname(__file__), '..', '..'))
        env['PYTHONPATH'] = src_dir + os.pathsep + env.get('PYTHONPATH', '')
        proc = subprocess.run(
            [sys.executable, WORKER, crash_point, data_path],
            env=env, capture_output=True, text=True)
        return proc

    def _reopen_and_verify(self, data_path, tid1, tid2, oid_a):
        archive = RetentionArchive(data_path, retention_seconds=1800)
        closed = False
        try:
            # The retained transactions are still advertised as undoable.
            undoable = [tid for tid, _ in archive.undoable_transactions()]
            self.assertIn(tid1, undoable)
            self.assertIn(tid2, undoable)

            # Undo the retained transaction after the interrupted pack.
            undo_tid = archive.undo(tid1)
            self.assertEqual(archive.last_tid(), undo_tid)

            view = archive.snapshot()
            # T1 reverted, T2 preserved through the conflict merge.
            self.assertNotIn('part_x', view['a'])
            self.assertEqual(view['a']['part_y'], 'T2')
            self.assertEqual(view['b']['part_z'], 'T2')
            self.assertNotIn('ref', view['shared'])

            # A second restart must keep the undo result and history.
            archive.close()
            closed = True
            reopened = RetentionArchive(data_path,
                                        retention_seconds=1800)
            try:
                view = reopened.snapshot()
                self.assertNotIn('part_x', view['a'])
                self.assertEqual(view['a']['part_y'], 'T2')
                self.assertEqual(view['b']['part_z'], 'T2')
                self.assertNotIn('ref', view['shared'])
                history = [tid_to_hex(h['tid'])
                           for h in reopened.history(oid_a)]
                self.assertEqual(history[0], undo_tid)
                self.assertIn(tid1, history)
                self.assertIn(tid2, history)
                self.assertEqual(reopened.last_tid(), undo_tid)
            finally:
                reopened.close()
        finally:
            if not closed:
                archive.close()

    def test_crash_at_each_handoff_point(self):
        for crash_point in CRASH_POINTS:
            with self.subTest(crash_point=crash_point):
                tmpdir = tempfile.mkdtemp()
                data_path = os.path.join(tmpdir, 'data.fs')

                proc = self._run_worker(crash_point, data_path)
                # The worker is killed; a normal completion here means the
                # crash hook did not fire and the test is invalid.
                self.assertEqual(
                    proc.returncode, 7,
                    msg='worker did not crash: %s' % proc.stderr)
                self.assertIn('CRASH', proc.stderr)

                # A .pack and/or .old file is left behind by the crash.
                leftovers = [name for name in os.listdir(tmpdir)
                             if name.endswith('.pack')
                             or name.endswith('.old')]
                self.assertTrue(leftovers)

                with open(data_path + '.expected') as fh:
                    tid1, tid2, oid_a_hex, _cutoff = (
                        line.strip() for line in fh if line.strip())
                oid_a = bytes.fromhex(oid_a_hex)

                self._reopen_and_verify(data_path, tid1, tid2, oid_a)

                # Recovery always consumes the staged .pack file.  The .old
                # backup may legitimately remain (pack_keep_old defaults on)
                # once the handoff itself has completed.
                remaining = os.listdir(tmpdir)
                self.assertNotIn('data.fs.pack', remaining)
                if crash_point in ('before_first_rename', 'between_renames'):
                    self.assertNotIn('data.fs.old', remaining)


class RetentionBoundaryTest(unittest.TestCase):

    def test_pack_cutoff_keeps_retention_window(self):
        tmpdir = tempfile.mkdtemp()
        path = os.path.join(tmpdir, 'data.fs')
        archive = RetentionArchive(path, retention_seconds=1800)
        try:
            now = 2_000_000.0
            self.assertEqual(archive.pack_cutoff(now=now), now - 1800.0)
            # TIDs newer than the cutoff retain their undoable status:
            # sanity-check the time mapping helper.
            tid = archive.storage.lastTransaction()
            self.assertIsInstance(tid_to_time(tid), float)
            self.assertEqual(hex_to_tid(tid_to_hex(tid)), tid)
        finally:
            archive.close()


if __name__ == '__main__':
    unittest.main()
