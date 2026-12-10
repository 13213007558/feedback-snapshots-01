import importlib.util
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from playhouse.durable_progress import DurableProgress
from playhouse.sqlite_ext import SqliteExtDatabase


class DurableProgressTestCase(unittest.TestCase):
    """Durable resume-position tracking on a WAL SQLite database."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='durable-progress-')
        self.path = os.path.join(self.dir, 'app.db')
        self.db = self.open_db()
        self.db.execute_sql(
            'CREATE TABLE item (seq INTEGER PRIMARY KEY, key TEXT)')
        # reserve_size=1 keeps sequences contiguous for exact assertions.
        self.progress = self.new_tracker()

    def new_tracker(self, **kwargs):
        options = {'reserve_size': 1,
                   'business_sequence': ('item', 'seq')}
        options.update(kwargs)
        return DurableProgress(self.db, **options)

    def tearDown(self):
        if not self.db.is_closed():
            self.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def open_db(self):
        return SqliteExtDatabase(
            self.path, pragmas={'journal_mode': 'wal'})

    def insert(self, seq, key):
        self.db.execute_sql(
            'INSERT INTO item (seq, key) VALUES (?, ?)', (seq, key))

    def rows(self):
        return [row[0] for row in self.db.execute_sql(
            'SELECT seq FROM item ORDER BY seq').fetchall()]

    def test_allocates_monotonic_non_reused_sequences(self):
        values = [self.progress.next_sequence() for _ in range(5)]
        self.assertEqual(values, [1, 2, 3, 4, 5])

        # A rolled-back sequence is never handed out again.
        with self.progress.tracked() as tracked:
            rolled = tracked.seq
            tracked.rollback()
        nxt = self.progress.next_sequence()
        self.assertEqual(rolled, 6)
        self.assertEqual(nxt, 7)

    def test_rollback_then_commit_on_shared_connection(self):
        # Request A rolls back; request B commits on the same connection.
        with self.progress.tracked() as tracked:
            seq_a = tracked.seq
            self.insert(seq_a, 'key-A')
            tracked.rollback()

        with self.progress.tracked() as tracked:
            seq_b = tracked.seq
            self.insert(seq_b, 'key-B')

        self.assertEqual(seq_a, 1)
        self.assertEqual(seq_b, 2)
        # The rolled-back rowid/sequence cannot be claimed by request B.
        self.assertEqual(self.rows(), [2])
        # Gap 1 blocks the watermark even though seq 2 durably committed.
        self.assertEqual(self.progress.confirmed_position(), 0)
        self.assertEqual(self.progress.pending_sequences(), [1])

    def test_exception_triggers_rollback_and_gap(self):
        with self.assertRaises(ValueError):
            with self.progress.tracked() as tracked:
                self.insert(tracked.seq, 'boom')
                raise ValueError('boom')

        self.assertEqual(self.rows(), [])
        self.assertEqual(self.progress.pending_sequences(), [1])

        with self.progress.tracked() as tracked:
            self.insert(tracked.seq, 'ok')
        self.assertEqual(tracked.seq, 2)
        self.assertEqual(self.progress.confirmed_position(), 0)

    def test_watermark_advances_when_gap_resolved(self):
        with self.progress.tracked() as tracked:
            tracked.rollback()
        committed = []
        for _ in range(3):
            with self.progress.tracked() as tracked:
                committed.append(tracked.seq)
                self.insert(tracked.seq, 'k')
        self.assertEqual(committed, [2, 3, 4])
        self.assertEqual(self.progress.watermark, 0)

        # Retry of the failed request retires the blocking gap.
        with self.progress.tracked() as tracked:
            retry_seq = tracked.seq
            self.insert(retry_seq, 'retry')
        self.assertEqual(retry_seq, 5)
        new_watermark = self.progress.resolve_gap(1)
        self.assertEqual(new_watermark, 5)
        self.assertEqual(self.progress.pending_sequences(), [])
        self.assertEqual(self.progress.confirmed_position(), 5)

    def test_multiple_gaps_block_independently(self):
        targets = {2, 5}
        rolled = []
        # Keep going past the second gap so a normal commit lands after it.
        for _ in range(7):
            with self.progress.tracked() as tracked:
                if tracked.seq in targets:
                    rolled.append(tracked.seq)
                    tracked.rollback()
                else:
                    self.insert(tracked.seq, 'k')
        self.assertEqual(rolled, [2, 5])
        self.assertEqual(self.progress.pending_sequences(), [2, 5])
        # Seq 1 is contiguous and confirmed; gaps stop further advancement.
        self.assertEqual(self.progress.watermark, 1)

        self.progress.resolve_gap(2)
        self.assertEqual(self.progress.watermark, 4)
        self.progress.resolve_gap(5)
        self.assertEqual(self.progress.watermark, 7)

    def test_reopen_recovers_without_losing_or_skipping_rows(self):
        for seq in range(1, 21):
            with self.progress.tracked() as tracked:
                if tracked.seq in (3, 11):
                    tracked.rollback()
                    continue
                self.insert(tracked.seq, 'key-%d' % tracked.seq)
        self.assertEqual(self.progress.confirmed_position(), 2)
        self.db.close()

        # Reopen while the WAL still holds the newest committed content.
        db2 = self.open_db()
        progress2 = DurableProgress(
            db2, reserve_size=1, business_sequence=('item', 'seq'))
        self.assertEqual(progress2.resume(), 2)
        self.assertEqual(progress2.pending_sequences(), [3, 11])

        rows = [r[0] for r in db2.execute_sql(
            'SELECT seq FROM item ORDER BY seq').fetchall()]
        self.assertNotIn(3, rows)
        self.assertNotIn(11, rows)
        self.assertEqual(len(rows), 18)
        # The allocator continues past every previously reserved value.
        self.assertGreater(progress2.next_sequence(), 20)
        # Highest committed sequence is recovered through the indexed MAX.
        self.assertEqual(progress2._highest_committed, 20)
        db2.close()

    def test_resume_cost_is_independent_of_history_size(self):
        # A fixed number of open gaps against two history sizes.
        timings = {}
        for rows in (2000, 20000):
            self.db.close()
            shutil.rmtree(self.dir, ignore_errors=True)
            os.makedirs(self.dir)
            self.db = self.open_db()
            self.db.execute_sql(
                'CREATE TABLE item (seq INTEGER PRIMARY KEY, key TEXT)')
            progress = DurableProgress(
                self.db, business_sequence=('item', 'seq'))
            open_gaps = 0
            for _ in range(rows):
                with progress.tracked() as tracked:
                    if open_gaps < 5:
                        tracked.rollback()
                        open_gaps += 1
                    else:
                        self.insert(tracked.seq, 'x')
            self.db.close()

            db2 = self.open_db()
            start = time.perf_counter()
            progress2 = DurableProgress(
                db2, business_sequence=('item', 'seq'))
            watermark = progress2.resume()
            pending = progress2.pending_sequences()
            timings[rows] = time.perf_counter() - start
            self.assertEqual(len(pending), 5)
            self.assertEqual(watermark, 0)
            db2.close()

        # Ten times the history must not produce a proportional resume cost.
        self.assertLess(timings[20000], timings[2000] * 5)

    def test_batched_checkpoint_keeps_durable_watermark_safe(self):
        progress = DurableProgress(
            self.db, table_name='batched', reserve_size=1,
            checkpoint_every=4)
        for _ in range(10):
            with progress.tracked() as tracked:
                self.insert(tracked.seq, 'x')
        # Two checkpoints of four are durable; the tail is still in memory.
        self.assertEqual(progress.confirmed_position(), 8)
        progress.flush()
        self.assertEqual(progress.confirmed_position(), 10)

    def test_reopen_reconciles_unflushed_watermark_to_committed_max(self):
        # Healthy commits with a very large checkpoint batch: the durable
        # watermark is still 0 when the process closes/crashes. Reopening must
        # reconcile the position from the indexed MAX(seq) of real rows.
        progress = DurableProgress(
            self.db, table_name='lagging', reserve_size=1,
            checkpoint_every=100000, business_sequence=('item', 'seq'))
        for seq in range(1, 13):
            with progress.tracked() as tracked:
                self.insert(tracked.seq, 'key-%02d' % seq)
        self.assertEqual(progress.confirmed_position(), 0)
        self.db.close()

        db2 = self.open_db()
        reopened = DurableProgress(
            db2, table_name='lagging', reserve_size=1,
            checkpoint_every=100000, business_sequence=('item', 'seq'))
        self.assertEqual(reopened.resume(), 12)
        self.assertEqual(
            db2.execute_sql(
                'SELECT watermark FROM lagging_state WHERE id = 1'
            ).fetchone()[0], 12)
        db2.close()

    def test_reader_keeps_its_snapshot_under_wal(self):
        reader = self.open_db()
        with self.progress.tracked() as tracked:
            self.insert(tracked.seq, 'visible-after-commit')
        # A freshly opened WAL reader sees the committed row and never the
        # rolled-back one.
        with self.progress.tracked() as tracked:
            tracked.rollback()
        visible = [r[0] for r in reader.execute_sql(
            'SELECT seq FROM item ORDER BY seq').fetchall()]
        self.assertEqual(visible, [1])
        reader.close()

    def test_savepoint_rollback_isolated_from_later_commit(self):
        # Request A rolls back a savepoint inside an outer transaction;
        # request B then commits on the same shared connection.
        seq_a = self.progress.next_sequence()
        self.db.begin()
        self.db.execute_sql('SAVEPOINT req_a')
        self.insert(seq_a, 'A')
        self.db.execute_sql('ROLLBACK TO SAVEPOINT req_a')
        self.db.execute_sql('RELEASE SAVEPOINT req_a')
        self.db.commit()
        self.progress.mark_rolled_back([seq_a])

        self.assertEqual(self.progress.pending_sequences(), [1])
        with self.progress.tracked() as tracked:
            seq_b = tracked.seq
            self.insert(seq_b, 'B')
        self.assertEqual(seq_b, 2)
        self.assertEqual(self.rows(), [2])
        # A's rolled-back sequence cannot be claimed by B's progress.
        self.assertEqual(self.progress.confirmed_position(), 0)

        with self.progress.tracked() as tracked:
            self.insert(tracked.seq, 'A-retry')
        self.progress.resolve_gap(seq_a)
        self.assertEqual(self.progress.watermark, 3)

    def test_reservation_inside_outer_transaction(self):
        # Allocating while an outer transaction is open must not issue a
        # nested BEGIN and must still hand out unique sequences.
        self.db.begin()
        first = self.progress.next_sequence()
        second = self.progress.next_sequence()
        self.insert(first, 'x')
        self.insert(second, 'y')
        self.db.commit()
        self.progress.commit([first, second])
        self.assertEqual((first, second), (1, 2))
        self.assertEqual(self.rows(), [1, 2])

    def test_invalid_constructor_arguments(self):
        with self.assertRaises(ValueError):
            DurableProgress(self.db, reserve_size=0)
        with self.assertRaises(ValueError):
            DurableProgress(self.db, checkpoint_every=0)


class W27EvidenceDrillTestCase(unittest.TestCase):
    """Runs the standalone W27 acceptance harness as a pytest case.

    The harness drives a real subprocess writer through the savepoint
    rollback / retry / cross-connection commit collision, SIGKILLs it with
    WAL frames resident, keeps an old reader snapshot in the orchestrator
    and verifies recovery in a fresh process.
    """

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='w27-evidence-test-')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def load_evidence_module(self):
        script = (Path(__file__).resolve().parents[1]
                  / 'scripts' / 'w27_evidence.py')
        spec = importlib.util.spec_from_file_location('w27_evidence', script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_subprocess_sigkill_wal_crash_old_reader_and_recovery(self):
        evidence = self.load_evidence_module()
        report = evidence.crash_drill(self.dir)
        self.assertTrue(report['passed'])
        self.assertGreater(report['wal_bytes_after_kill'], 32)
        self.assertTrue(report['old_reader_view']['stable'])
        self.assertEqual(report['old_reader_view']['count_before'], 0)
        self.assertEqual(report['old_reader_view']['count_after'], 0)
        self.assertEqual(report['old_reader_view']['rows'], [])

        worker = report['crash_worker']
        self.assertEqual(worker['seq_rolled_back_attempt'], 1)
        self.assertEqual(worker['seq_key_one_retry'], 2)
        self.assertEqual(worker['seq_key_two_other_conn'], 3)
        self.assertEqual(worker['keys_visible_before_kill'],
                         ['biz-key-1', 'biz-key-2'])

        recovery = report['recovery_worker']
        self.assertEqual(recovery['quick_check'], 'ok')
        self.assertEqual(recovery['rows_after_reopen'], [
            [2, 'biz-key-1', 'req-a-retry'],
            [3, 'biz-key-2', 'req-b-other-connection']])
        self.assertEqual(recovery['resume_position_with_open_gap'], 0)
        self.assertEqual(recovery['pending_gaps'], [1])
        self.assertEqual(recovery['watermark_after_gap_resolved'], 3)
        self.assertEqual(recovery['next_sequence_after_recovery'], 4)
        self.assertEqual(recovery['watermark_final'], 4)
        self.assertEqual(recovery['keys_final'],
                         ['biz-key-1', 'biz-key-2', 'biz-key-3'])

    def test_scale_check_is_indexed_and_sublinear(self):
        evidence = self.load_evidence_module()
        report = evidence.scale_check(small=2000, large=20000, repeats=3)
        self.assertTrue(report['passed'], report)
        self.assertLess(report['cost_ratio_large_over_small'], 3.0)
        self.assertTrue(
            any('INTEGER PRIMARY KEY' in plan
                for plan in report['query_plans']['gap_lookup']),
            report['query_plans'])


if __name__ == '__main__':
    unittest.main()
