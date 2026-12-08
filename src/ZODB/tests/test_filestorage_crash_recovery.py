"""Tests for FileStorage crash/recovery tail-transaction atomicity.

The scenarios run in child processes (see
``ZODB.tests.filestorage_crash_recovery``) so that a commit can be
interrupted by a genuine abnormal exit and the database can be
reopened by independent processes that prove the result by reads.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from ZODB.tests.filestorage_crash_recovery import CRASH_EXIT_CODE
from ZODB.tests.filestorage_crash_recovery import DEFAULT_SIZE

HARNESS = [sys.executable, '-m', 'ZODB.tests.filestorage_crash_recovery']


class FileStorageCrashRecoveryTests(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='zodb-crash-recovery-')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.db = os.path.join(self.dir, 'data.fs')

    def run_step(self, *args, **kwargs):
        expect = kwargs.pop('expect', 0)
        proc = subprocess.run(
            HARNESS + list(args),
            capture_output=True, text=True, timeout=300)
        if proc.returncode != expect:
            self.fail(
                '{} exited {}, expected {}\nstdout:\n{}\nstderr:\n{}'
                .format(args, proc.returncode, expect,
                        proc.stdout, proc.stderr))
        return proc

    def crash_and_recover(self, mode, reqno='R-1'):
        self.run_step('setup', self.db)
        crash = self.run_step('crash', self.db, reqno, mode,
                              expect=CRASH_EXIT_CODE)
        return crash

    def test_crash_before_finish_hides_whole_tail(self):
        crash = self.crash_and_recover('before_finish')
        self.assertIn('EXIT_POINT=after_tpc_vote', crash.stdout)
        check = self.run_step('check', self.db, 'R-1')
        self.assertIn('HISTORY_OK', check.stdout)
        self.assertIn('TAIL_VISIBLE=0/3', check.stdout)
        self.assertIn('CHECK_OK', check.stdout)

    def test_crash_after_finish_keeps_whole_tail(self):
        crash = self.crash_and_recover('after_finish')
        self.assertIn('EXIT_POINT=after_tpc_finish', crash.stdout)
        check = self.run_step('check', self.db, 'R-1')
        self.assertIn('HISTORY_OK', check.stdout)
        self.assertIn('TAIL_VISIBLE=3/3', check.stdout)
        self.assertIn('CHECK_OK', check.stdout)

    def test_retry_leaves_exactly_one_result(self):
        for mode in ('before_finish', 'after_finish'):
            with self.subTest(mode=mode):
                self.db = os.path.join(
                    self.dir, 'data-{}.fs'.format(mode))
                self.crash_and_recover(mode, reqno='R-retry')
                retry = self.run_step('retry', self.db, 'R-retry')
                if mode == 'before_finish':
                    # The crashed attempt never landed; the retry
                    # applies the three revisions.
                    self.assertIn('RETRY=APPLIED', retry.stdout)
                else:
                    # The crashed attempt did land; the retry keyed
                    # on the request number must be a no-op.
                    self.assertIn('RETRY=DUPLICATE_NOOP', retry.stdout)
                # A second retry of the same request number changes
                # nothing either.
                again = self.run_step('retry', self.db, 'R-retry')
                self.assertIn('RETRY=DUPLICATE_NOOP', again.stdout)
                count = self.run_step('count', self.db, 'R-retry')
                self.assertIn('RESULT_TXNS=1', count.stdout)
                self.assertIn('RESULT_RECORDS=3', count.stdout)
                self.assertIn('FINAL_OK', count.stdout)

    def test_16MiB_recovery_within_2s_and_next_txn_commits(self):
        self.run_step('setup', self.db)
        self.run_step('fill', self.db, str(DEFAULT_SIZE))
        self.assertGreaterEqual(os.path.getsize(self.db), DEFAULT_SIZE)
        self.run_step('crash', self.db, 'R-16m', 'before_finish',
                      expect=CRASH_EXIT_CODE)
        check = self.run_step('check', self.db, 'R-16m')
        seconds = float(re.search(
            r'RECOVERY_SECONDS=([\d.]+)', check.stdout).group(1))
        self.assertLess(
            seconds, 2.0,
            'recovery of the 16 MiB database took {:.3f}s'.format(seconds))
        self.assertIn('HISTORY_OK', check.stdout)
        self.assertIn('TAIL_VISIBLE=0/3', check.stdout)
        retry = self.run_step('retry', self.db, 'R-16m')
        self.assertIn('RETRY=APPLIED', retry.stdout)
        count = self.run_step('count', self.db, 'R-16m')
        self.assertIn('RESULT_TXNS=1', count.stdout)
        next_txn = self.run_step('next-txn', self.db)
        self.assertIn('NEXT_TXN_OK', next_txn.stdout)


if __name__ == '__main__':
    unittest.main()
