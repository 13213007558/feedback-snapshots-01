"""Regression tests for completion-synchronizer notification handling.

Two recording synchronizers and an in-memory data manager that records the
two-phase commit sequence drive both commit and abort.  A scenario in which
one resource fails early *and* one ``afterCompletion`` callback raises
verifies that:

* every synchronizer is notified exactly once for its transaction and
  observes the true terminal status;
* the resource is actually committed or rolled back according to the
  outcome;
* the caller still receives the original failure together with the phase
  in which it occurred and the secondary callback failure;
* the same transaction manager can start an independent next transaction
  which only receives its own notifications.
"""

import unittest

from zope.interface import implementer

from transaction import TransactionManager
from transaction import _transaction
from transaction._transaction import _COMPLETION_ERRORS_ATTR
from transaction._transaction import Status
from transaction.interfaces import ISynchronizer
from transaction.tests.common import DummyLogger
from transaction.tests.common import Monkey


@implementer(ISynchronizer)
class RecordingSynchronizer:
    """Record all ``ISynchronizer`` notifications and their status.

    ``fail_for`` may name a transaction for which ``afterCompletion``
    raises; ``always_fail`` makes the callback raise for every
    transaction.
    """

    def __init__(self, name, always_fail=False):
        self.name = name
        self.always_fail = always_fail
        self.fail_for = None
        self.failures = []
        # Entries are (phase_name, transaction, status_at_callback).
        self.events = []
        self.new_transactions = []
        self.before_completions = []
        self.after_completions = []

    def newTransaction(self, txn):
        self.new_transactions.append(txn)
        self.events.append(('newTransaction', txn, txn.status))

    def beforeCompletion(self, txn):
        self.before_completions.append(txn)
        self.events.append(('beforeCompletion', txn, txn.status))

    def afterCompletion(self, txn):
        self.after_completions.append(txn)
        self.events.append(('afterCompletion', txn, txn.status))
        if self.always_fail or txn is self.fail_for:
            error = RuntimeError('%s: afterCompletion failure' % self.name)
            self.failures.append(error)
            raise error

    def __repr__(self):
        return 'RecordingSynchronizer(%r)' % self.name


class InMemoryTwoPhaseResource:
    """An in-memory resource recording every two-phase commit call."""

    def __init__(self, name, fail_phase=None, abort_raises=False):
        self.name = name
        self.fail_phase = fail_phase
        self.abort_raises = abort_raises
        self.calls = []
        self.committed = False
        self.rolled_back = False
        self.staged = 0
        self.applied = 0

    def sortKey(self):
        return self.name

    def tpc_begin(self, txn):
        self.calls.append('tpc_begin')
        if self.fail_phase == 'tpc_begin':
            raise ValueError('%s: failure in tpc_begin' % self.name)

    def commit(self, txn):
        self.calls.append('commit')
        if self.fail_phase == 'commit':
            raise ValueError('%s: failure in commit' % self.name)
        self.staged = 7

    def tpc_vote(self, txn):
        self.calls.append('tpc_vote')
        if self.fail_phase == 'tpc_vote':
            raise ValueError('%s: failure in tpc_vote' % self.name)

    def tpc_finish(self, txn):
        self.calls.append('tpc_finish')
        self.applied = self.staged
        self.committed = True

    def abort(self, txn):
        self.calls.append('abort')
        self.staged = 0
        self.rolled_back = True
        if self.abort_raises:
            raise ValueError('%s: failure in abort' % self.name)

    def tpc_abort(self, txn):
        self.calls.append('tpc_abort')
        self.staged = 0
        self.rolled_back = True


class CompletionNotificationTests(unittest.TestCase):

    def _make_manager(self, broken_first=False, always_fail=False):
        manager = TransactionManager()
        good = RecordingSynchronizer('good')
        broken = RecordingSynchronizer('broken', always_fail=always_fail)
        if broken_first:
            manager.registerSynch(broken)
            manager.registerSynch(good)
        else:
            manager.registerSynch(good)
            manager.registerSynch(broken)
        return manager, good, broken

    def test_commit_drives_both_synchronizers_and_resource(self):
        manager, first, second = self._make_manager()
        resource = InMemoryTwoPhaseResource('resource-commit')
        txn = manager.begin()
        txn.join(resource)

        self.assertIsNone(manager.commit())

        # The manager released the finished transaction.
        self.assertIsNone(manager._txn)

        # The resource really went through the full two-phase commit.
        self.assertEqual(
            resource.calls,
            ['tpc_begin', 'commit', 'tpc_vote', 'tpc_finish'])
        self.assertTrue(resource.committed)
        self.assertFalse(resource.rolled_back)
        self.assertEqual(resource.applied, 7)

        # Both synchronizers received exactly the lifecycle notifications
        # for this transaction and observed the committed status.
        for synch in (first, second):
            self.assertEqual(synch.new_transactions, [txn])
            self.assertEqual(synch.before_completions, [txn])
            self.assertEqual(synch.after_completions, [txn])
            after_events = [
                event for event in synch.events
                if event[0] == 'afterCompletion']
            self.assertEqual(len(after_events), 1)
            self.assertIs(after_events[0][1], txn)
            self.assertEqual(after_events[0][2], Status.COMMITTED)

    def test_abort_drives_both_synchronizers_and_rolls_back_resource(self):
        manager, first, second = self._make_manager()
        resource = InMemoryTwoPhaseResource('resource-abort')
        txn = manager.begin()
        txn.join(resource)

        manager.abort()

        self.assertIsNone(manager._txn)
        self.assertEqual(resource.calls, ['abort'])
        self.assertFalse(resource.committed)
        self.assertTrue(resource.rolled_back)
        self.assertEqual(resource.applied, 0)

        for synch in (first, second):
            self.assertEqual(synch.new_transactions, [txn])
            self.assertEqual(synch.before_completions, [txn])
            self.assertEqual(synch.after_completions, [txn])
            after_events = [
                event for event in synch.events
                if event[0] == 'afterCompletion']
            self.assertEqual(len(after_events), 1)
            self.assertIs(after_events[0][1], txn)
            # Abort leaves the transaction in its active status until the
            # transaction object is freed; the outcome is carried by the
            # resource rollback and by the notification itself.
            self.assertEqual(after_events[0][2], Status.ACTIVE)

    def test_resource_failure_and_callback_error_preserve_primary(self):
        for broken_first in (True, False):
            with self.subTest(broken_first=broken_first):
                self._assert_mixed_failure(broken_first)

    def _assert_mixed_failure(self, broken_first):
        logger = DummyLogger()
        with Monkey(_transaction, _LOGGER=logger):
            manager, good, broken = self._make_manager(
                broken_first=broken_first)
            resource = InMemoryTwoPhaseResource(
                'resource-fail', fail_phase='tpc_vote')
            # A second, healthy resource participating in the same commit
            # must still be cleaned up when the first resource fails.
            other_resource = InMemoryTwoPhaseResource('resource-ok')
            txn = manager.begin()
            # The callback failure belongs to this transaction only.
            broken.fail_for = txn
            txn.join(resource)
            txn.join(other_resource)

            with self.assertRaises(ValueError) as caught:
                manager.commit()
            error = caught.exception

            # The original resource failure (and its phase) is what the
            # caller receives; the synchronizer error must not mask it.
            self.assertIn('tpc_vote', str(error))
            self.assertEqual(
                getattr(error, '_transaction_failure_phase', None),
                'tpc_vote')
            # The transaction keeps the full failure traceback, including
            # the two-phase commit frame where the resource failed.
            failure_traceback = txn._failure_traceback.getvalue()
            self.assertIn('rm.tpc_vote', failure_traceback)
            self.assertIn('resource-fail: failure in tpc_vote',
                          failure_traceback)

            # The secondary afterCompletion failure is preserved with its
            # phase and its owning synchronizer.
            records = getattr(error, _COMPLETION_ERRORS_ATTR, None)
            self.assertIsNotNone(records)
            self.assertEqual(len(records), 1)
            record = records[0]
            self.assertEqual(record.phase, 'afterCompletion')
            self.assertIs(record.synchronizer, broken)
            self.assertIsInstance(record.error, RuntimeError)
            self.assertIsNotNone(record.traceback)
            self.assertIn('CompletionCallbackError', repr(record))
            self.assertIn('broken', repr(record))
            self.assertIn(
                'broken: afterCompletion failure',
                str(record.error))
            self.assertEqual(len(broken.failures), 1)

            # The transaction ends in the failed status and the resource
            # was cleaned up (rolled back), never finished.
            self.assertEqual(txn.status, Status.COMMITFAILED)
            self.assertEqual(
                resource.calls,
                ['tpc_begin', 'commit', 'tpc_vote', 'abort',
                 'tpc_abort'])
            self.assertFalse(resource.committed)
            self.assertTrue(resource.rolled_back)
            self.assertEqual(resource.applied, 0)

            # The other resource was reverted as well: it reached
            # tpc_begin/commit but never voted or finished, and received
            # abort plus tpc_abort during cleanup.
            self.assertEqual(
                other_resource.calls,
                ['tpc_begin', 'commit', 'abort', 'tpc_abort'])
            self.assertFalse(other_resource.committed)
            self.assertTrue(other_resource.rolled_back)
            self.assertEqual(other_resource.applied, 0)

            # Both synchronizers were notified exactly once for the failed
            # transaction, and the healthy one observed the failed status.
            for synch in (good, broken):
                self.assertEqual(synch.new_transactions, [txn])
                self.assertEqual(synch.before_completions, [txn])
                self.assertEqual(synch.after_completions, [txn])
            good_after = [
                event for event in good.events
                if event[0] == 'afterCompletion']
            broken_after = [
                event for event in broken.events
                if event[0] == 'afterCompletion']
            self.assertEqual(good_after[0][2], Status.COMMITFAILED)
            self.assertEqual(broken_after[0][2], Status.COMMITFAILED)

            # The secondary callback failure was logged for operators.
            error_logs = [entry for entry in logger._log
                          if entry[0] == 'error']
            self.assertTrue(
                any('afterCompletion' in message
                    for _, message in error_logs))

            return manager, txn, good, broken, resource

    def test_next_transaction_receives_only_its_own_notifications(self):
        manager, txn1, good, broken, _resource1 = (
            self._assert_mixed_failure(broken_first=True))

        resource2 = InMemoryTwoPhaseResource('resource-next')
        # begin() must succeed on the same manager and must not re-abort
        # the already terminated first transaction.
        txn2 = manager.begin()
        self.assertIs(manager._txn, txn2)
        txn2.join(resource2)
        manager.commit()

        # The second resource committed independently.
        self.assertEqual(
            resource2.calls,
            ['tpc_begin', 'commit', 'tpc_vote', 'tpc_finish'])
        self.assertTrue(resource2.committed)
        self.assertFalse(resource2.rolled_back)

        # Each synchronizer has exactly one notification set per
        # transaction; the failed first transaction is not re-notified by
        # the implicit abort that the old begin() performed.
        for synch in (good, broken):
            self.assertEqual(
                [txn for txn in synch.new_transactions if txn is txn1],
                [txn1])
            self.assertEqual(
                [txn for txn in synch.new_transactions if txn is txn2],
                [txn2])
            self.assertEqual(
                [txn for txn in synch.before_completions if txn is txn1],
                [txn1])
            self.assertEqual(
                [txn for txn in synch.before_completions if txn is txn2],
                [txn2])
            self.assertEqual(
                [txn for txn in synch.after_completions if txn is txn1],
                [txn1])
            self.assertEqual(
                [txn for txn in synch.after_completions if txn is txn2],
                [txn2])

        good_after_status = {
            txn: status for _, txn, status in good.events
            if _ == 'afterCompletion'}
        self.assertEqual(good_after_status[txn1], Status.COMMITFAILED)
        self.assertEqual(good_after_status[txn2], Status.COMMITTED)
        # The broken callback only failed for the first transaction.
        self.assertEqual(len(broken.failures), 1)

    def test_abort_with_failing_callback_notifies_other_synchronizer(self):
        manager, good, broken = self._make_manager(broken_first=True,
                                                   always_fail=True)
        resource = InMemoryTwoPhaseResource('resource-abort-broken-synch')
        txn = manager.begin()
        txn.join(resource)

        with self.assertRaises(RuntimeError) as caught:
            manager.abort()
        self.assertIn('broken: afterCompletion failure',
                      str(caught.exception))

        # Both synchronizers were called once despite the first raising.
        self.assertEqual(broken.after_completions, [txn])
        self.assertEqual(good.after_completions, [txn])
        good_after = [event for event in good.events
                      if event[0] == 'afterCompletion']
        self.assertEqual(good_after[0][2], Status.ACTIVE)

        # The resource was aborted according to the abort fact.
        self.assertEqual(resource.calls, ['abort'])
        self.assertTrue(resource.rolled_back)

        # The manager stays usable: a new transaction starts and commits,
        # the healthy synchronizer sees the committed status and the broken
        # synchronizer's failure remains isolated to its own callback.
        resource2 = InMemoryTwoPhaseResource('resource-abort-next')
        txn2 = manager.begin()
        txn2.join(resource2)
        with self.assertRaises(RuntimeError):
            manager.commit()
        self.assertTrue(resource2.committed)
        self.assertEqual(good.after_completions, [txn, txn2])
        good_after_status = [
            status for phase, _txn, status in good.events
            if phase == 'afterCompletion']
        self.assertEqual(good_after_status,
                         [Status.ACTIVE, Status.COMMITTED])

    def test_abort_resource_error_and_callback_error_keep_primary(self):
        logger = DummyLogger()
        with Monkey(_transaction, _LOGGER=logger):
            manager, good, broken = self._make_manager(broken_first=True)
            resource = InMemoryTwoPhaseResource(
                'resource-abort-fail', abort_raises=True)
            txn = manager.begin()
            broken.fail_for = txn
            txn.join(resource)

            with self.assertRaises(ValueError) as caught:
                manager.abort()
            error = caught.exception
            # The resource abort failure is the original cause.
            self.assertIn('failure in abort', str(error))
            records = getattr(error, _COMPLETION_ERRORS_ATTR, None)
            self.assertIsNotNone(records)
            self.assertEqual(len(records), 1)
            self.assertIs(records[0].synchronizer, broken)
            self.assertIsInstance(records[0].error, RuntimeError)

            # The healthy synchronizer still got the completion callback.
            self.assertEqual(good.after_completions, [txn])
            self.assertEqual(broken.after_completions, [txn])
            self.assertTrue(resource.rolled_back)


if __name__ == '__main__':
    unittest.main()
