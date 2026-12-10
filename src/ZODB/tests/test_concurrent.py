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
"""Tests for concurrent cumulative updates and durable commit recovery."""

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import transaction
from persistent.mapping import PersistentMapping

from ZODB import DB
from ZODB.concurrent import DurableFileStorage
from ZODB.concurrent import MergeableMapping
from ZODB.FileStorage.FileStorage import FileStorage
from ZODB.POSException import ConflictError


CRASH_EXIT_CODE = 42


def _open_db(path, storage_cls=FileStorage):
    db = DB(storage_cls(path))
    return db


class MergeableMappingTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, 'db.fs')
        self.db = _open_db(self.path)
        conn = self.db.open()
        conn.root()['acc'] = MergeableMapping(total=0, note='base')
        transaction.commit()
        conn.close()

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp)

    def _clients(self):
        tm1 = transaction.TransactionManager()
        tm2 = transaction.TransactionManager()
        c1 = self.db.open(tm1)
        c2 = self.db.open(tm2)
        a1 = c1.root()['acc']
        a2 = c2.root()['acc']
        # Activate both snapshots before either side commits.
        _ = (a1['total'], a2['total'])
        return tm1, tm2, c1, c2, a1, a2

    def test_cumulative_values_merge_with_disjoint_fields(self):
        tm1, tm2, c1, c2, a1, a2 = self._clients()
        a1['total'] += 10
        a1['side'] = 'one'
        tm1.commit()
        c1.close()

        a2['total'] += 5
        a2['other'] = 'two'
        tm2.commit()
        c2.close()

        view = self.db.open().root()['acc']
        self.assertEqual(view['total'], 15)
        self.assertEqual(view['side'], 'one')
        self.assertEqual(view['other'], 'two')

    def test_unmergeable_field_raises_and_keeps_last_state(self):
        tm1, tm2, c1, c2, a1, a2 = self._clients()
        a1['total'] += 10
        a1['note'] = 'from-client-one'
        tm1.commit()
        c1.close()

        a2['total'] += 5
        a2['note'] = 'from-client-two'
        with self.assertRaises(ConflictError):
            tm2.commit()
        tm2.abort()
        c2.close()

        view = self.db.open().root()['acc']
        # Last confirmed transaction is fully visible; the losing side's
        # tentative change is not.
        self.assertEqual(view['total'], 10)
        self.assertEqual(view['note'], 'from-client-one')
        self.assertNotIn('from-client-two', view.values())

    def test_chained_three_way_merge(self):
        managers = [transaction.TransactionManager() for _ in range(3)]
        conns = [self.db.open(tm) for tm in managers]
        accounts = [c.root()['acc'] for c in conns]
        for account in accounts:
            _ = account['total']
        deltas = (10, 20, 30)
        for conn, tm, account, delta in zip(conns, managers, accounts, deltas):
            account['total'] += delta
            tm.commit()
            conn.close()
        self.assertEqual(self.db.open().root()['acc']['total'], sum(deltas))

    def test_merged_revision_chain_is_ordered(self):
        self.test_cumulative_values_merge_with_disjoint_fields()
        storage = self.db.storage
        oid = self.db.open().root()['acc']._p_oid
        tids = [record['tid'] for record in storage.history(oid, size=100)]
        self.assertTrue(
            all(tids[i] > tids[i + 1] for i in range(len(tids) - 1)),
            tids,
        )

    def test_stress_threaded_increments_never_loses_a_delta(self):
        n_threads = 8
        per_thread = 25
        errors = []

        def worker(thread_id):
            for _ in range(per_thread):
                for _attempt in range(100):
                    tm = transaction.TransactionManager()
                    conn = self.db.open(tm)
                    try:
                        account = conn.root()['acc']
                        account['total'] += 1
                        account['field-%d' % thread_id] = True
                        tm.commit()
                        break
                    except ConflictError:
                        tm.abort()
                    finally:
                        conn.close()
                else:
                    errors.append(thread_id)

        threads = [
            threading.Thread(target=worker, args=(i,))
            for i in range(n_threads)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        account = self.db.open().root()['acc']
        self.assertEqual(account['total'], n_threads * per_thread)


def _run_crash_scenario(path, mode, storage_name):
    """Drive a crash scenario in a fresh interpreter.

    Returns the completed process so the test can inspect its exit code.
    A separate process is required because the failure mode is a hard
    process exit, which cannot be simulated inside the test runner.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    script = os.path.join(here, '_crash_scenario.py')
    return subprocess.run(
        [sys.executable, script, path, mode, storage_name],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=60,
    )


class DurableRecoveryTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, 'db.fs')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _reopen(self, storage_cls=FileStorage):
        db = DB(storage_cls(self.path))
        conn = db.open()
        return db, conn

    def test_complete_merged_txn_survives_hard_exit(self):
        result = _run_crash_scenario(
            self.path, 'finish', 'DurableFileStorage')
        self.assertEqual(result.returncode, CRASH_EXIT_CODE,
                         result.stderr.decode('utf-8', 'replace'))

        db, conn = self._reopen()
        account = conn.root()['acc']
        self.assertEqual(account['total'], 15)
        self.assertEqual(account['side'], 'one')
        self.assertEqual(account['other'], 'two')
        db.close()

    def test_checkpoint_after_vote_crash_is_truncated(self):
        # A crash before the checkpoint flag is cleared means the
        # transaction was not confirmed; reopen must roll it back.
        result = _run_crash_scenario(
            self.path, 'vote', 'FileStorage')
        self.assertEqual(result.returncode, CRASH_EXIT_CODE,
                         result.stderr.decode('utf-8', 'replace'))

        db, conn = self._reopen()
        self.assertEqual(conn.root()['acc']['total'], 0)
        db.close()


class PackOverlapTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, 'db.fs')
        self.db = DB(FileStorage(self.path))
        conn = self.db.open()
        conn.root()['items'] = PersistentMapping()
        for i in range(20):
            conn.root()['items'][i] = PersistentMapping(
                n=i, payload=b'p' * 2000)
        transaction.commit()
        conn.close()

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp)

    def test_old_view_isolated_while_pack_overlaps_commits(self):
        tm_old = transaction.TransactionManager()
        old_conn = self.db.open(tm_old)
        old_view = old_conn.root()['items']
        old_view[0]['n']  # activate snapshot

        errors = []

        def committer():
            # Bounded number of commits: packing takes the commit lock for
            # its final copy phase, so a thread that kept producing new work
            # forever would simply wait for the pack to finish.
            for key in range(1000, 1010):
                tm = transaction.TransactionManager()
                conn = self.db.open(tm)
                try:
                    conn.root()['items'][key] = PersistentMapping(n=key)
                    tm.commit()
                except ConflictError as conflict:
                    errors.append(conflict)
                    tm.abort()
                finally:
                    conn.close()

        thread = threading.Thread(target=committer)
        thread.start()
        time.sleep(0.02)
        self.db.pack()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])

        # The snapshot opened before packing must not see later revisions.
        self.assertEqual(set(old_view.keys()), set(range(20)))

        new_conn = self.db.open()
        self.assertGreater(len(new_conn.root()['items']), 20)

    def test_reopen_after_packed_overlap_keeps_revision_order(self):
        self.test_old_view_isolated_while_pack_overlaps_commits()
        self.db.close()

        db = DB(FileStorage(self.path))
        conn = db.open()
        items = conn.root()['items']
        oid = items[0]._p_oid
        tids = [record['tid'] for record in db.storage.history(oid, 100)]
        self.assertTrue(
            all(tids[i] > tids[i + 1] for i in range(len(tids) - 1)),
            tids,
        )
        db.close()


class PerformanceRegressionTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, 'db.fs')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _grow_to_16mib(self, storage_cls):
        db = DB(storage_cls(self.path))
        conn = db.open()
        root = conn.root()
        index = 0
        while os.path.getsize(self.path) < 16 * 1024 * 1024:
            root[index] = PersistentMapping(
                payload=b'x' * 4000, n=index)
            if index % 200 == 0:
                transaction.commit()
            index += 1
        transaction.commit()
        db.close()
        return index

    def test_reopen_16mib_under_two_seconds(self):
        self._grow_to_16mib(FileStorage)
        start = time.perf_counter()
        db = DB(FileStorage(self.path))
        conn = db.open()
        _ = conn.root()[0]['n']
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 2.0, elapsed)
        db.close()

    def test_durable_storage_matches_plain_commit_throughput(self):
        # The durable subclass only changes the error path; measure several
        # interleaved bursts so scheduling noise does not dominate a single
        # paired comparison.
        count = 200
        bursts = 3

        def burst(path):
            db = DB(FileStorage(path))
            conn = db.open()
            root = conn.root()
            for i in range(20):
                root[i] = PersistentMapping(n=i)
            transaction.commit()
            start = time.perf_counter()
            for i in range(count):
                tm = transaction.TransactionManager()
                conn = db.open(tm)
                obj = conn.root()[i % 20]
                obj['n'] = obj['n'] + 1
                tm.commit()
                conn.close()
            elapsed = time.perf_counter() - start
            db.close()
            return count / elapsed

        plain_rates = []
        durable_rates = []
        for _ in range(bursts):
            plain_path = os.path.join(
                self.tmp, 'plain-%d.fs' % len(plain_rates))
            durable_path = os.path.join(
                self.tmp, 'durable-%d.fs' % len(durable_rates))
            plain_rates.append(burst(plain_path))
            durable_rates.append(
                self._durable_burst(durable_path, count))

        plain_rate = sum(plain_rates) / len(plain_rates)
        durable_rate = sum(durable_rates) / len(durable_rates)
        self.assertGreaterEqual(durable_rate, plain_rate * 0.85)

    @staticmethod
    def _durable_burst(path, count):
        db = DB(DurableFileStorage(path))
        conn = db.open()
        root = conn.root()
        for i in range(20):
            root[i] = PersistentMapping(n=i)
        transaction.commit()
        start = time.perf_counter()
        for i in range(count):
            tm = transaction.TransactionManager()
            conn = db.open(tm)
            obj = conn.root()[i % 20]
            obj['n'] = obj['n'] + 1
            tm.commit()
            conn.close()
        elapsed = time.perf_counter() - start
        db.close()
        return count / elapsed


if __name__ == '__main__':  # pragma: no cover
    unittest.main()
