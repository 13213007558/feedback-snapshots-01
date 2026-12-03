############################################################################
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
############################################################################
"""Rehearsal for CompletionVoucher with three recording-only resources.

One resource is made to fail at the vote phase, another at the final
commit (tpc_finish) phase, and each outcome is checked for what it
actually allows one to claim.
"""
import unittest


class RecordingResource:
    """A local resource manager that only records the calls made to it."""

    def __init__(self, key, fail_at=None):
        self.key = key
        self.fail_at = fail_at
        self.calls = []

    def __repr__(self):
        return 'RecordingResource: %s' % self.key

    def sortKey(self):
        return self.key

    def _record(self, phase):
        self.calls.append(phase)
        if phase == self.fail_at:
            raise ValueError('%s failed at %s' % (self.key, phase))

    def tpc_begin(self, txn):
        self._record('tpc_begin')

    def commit(self, txn):
        self._record('commit')

    def tpc_vote(self, txn):
        self._record('tpc_vote')

    def tpc_finish(self, txn):
        self._record('tpc_finish')

    def abort(self, txn):
        self._record('abort')

    def tpc_abort(self, txn):
        self._record('tpc_abort')


class CompletionVoucherTests(unittest.TestCase):

    def _makeTxn(self, *resources):
        from transaction._transaction import Transaction
        txn = Transaction()
        for resource in resources:
            txn.join(resource)
        return txn

    def _check_voucher_matches_logs(self, voucher, resources):
        # Cross-check the voucher against the resources' own call logs:
        # every recorded two-phase-commit call shows up as either a
        # completed phase or a recorded failure, in order.  After-commit
        # hooks make the transaction abort() all resources once more as
        # hygiene (see Transaction._call_hooks with clean=True); that is
        # not part of the commit protocol, so the logs may show trailing
        # 'abort' calls beyond what the voucher records.
        by_repr = {record.resource: record for record in voucher.records}
        self.assertEqual(len(by_repr), len(resources))
        for resource in resources:
            record = by_repr[repr(resource)]
            failed = {phase for phase, _ in record.failures}
            # The phases on the voucher are exactly the calls in the
            # resource's own log, in order, minus the failed call and
            # any trailing hook-cleanup aborts.
            kept = []
            seen = {}
            for call in resource.calls:
                if call in failed:
                    continue
                seen[call] = seen.get(call, 0) + 1
                if seen[call] <= record.phases.count(call):
                    kept.append(call)
                else:
                    self.assertEqual(call, 'abort')  # hook cleanup
            self.assertEqual(kept, record.phases)
            # The recorded failure is the injected one.
            self.assertEqual([p for p, _ in record.failures],
                             [resource.fail_at] if resource.fail_at else [])

    def test_no_voucher_before_commit(self):
        txn = self._makeTxn()
        self.assertIsNone(txn.completion_voucher)

    def test_all_resources_commit(self):
        resources = [RecordingResource(k) for k in ('aaa', 'bbb', 'ccc')]
        txn = self._makeTxn(*resources)
        hook_calls = []
        txn.addAfterCommitHook(lambda status: hook_calls.append(status))

        txn.commit()

        from transaction import CompletionVoucher
        voucher = txn.completion_voucher
        self.assertIsInstance(voucher, CompletionVoucher)
        self.assertEqual(voucher.outcome, CompletionVoucher.COMMITTED)
        # The voucher survives _free(), so it is still readable here.
        for record in voucher.records:
            self.assertEqual(record.phases,
                             ['tpc_begin', 'commit', 'tpc_vote',
                              'tpc_finish'])
            self.assertEqual(record.failures, [])
        self._check_voucher_matches_logs(voucher, resources)
        self.assertEqual(hook_calls, [True])
        self.assertEqual(voucher.fingerprint, voucher.fingerprint)
        self.assertIn('committed', voucher.summary().splitlines()[0])

    def test_vote_failure_outcome_is_aborted(self):
        resources = [
            RecordingResource('aaa'),
            RecordingResource('bbb', fail_at='tpc_vote'),
            RecordingResource('ccc'),
        ]
        txn = self._makeTxn(*resources)
        hook_calls = []
        txn.addAfterCommitHook(lambda status: hook_calls.append(status))

        # The original exception still propagates.
        with self.assertRaises(ValueError) as caught:
            txn.commit()
        self.assertEqual(str(caught.exception), 'bbb failed at tpc_vote')

        from transaction._transaction import Status
        self.assertEqual(txn.status, Status.COMMITFAILED)
        # Normal hooks still ran, with a false status.
        self.assertEqual(hook_calls, [False])

        from transaction import CompletionVoucher
        voucher = txn.completion_voucher
        # The failure happened before the second phase and every
        # resource was reverted, so the voucher may claim "aborted":
        # nothing was committed anywhere.
        self.assertEqual(voucher.outcome, CompletionVoucher.ABORTED)
        aaa, bbb, ccc = voucher.records
        self.assertEqual(aaa.phases,
                         ['tpc_begin', 'commit', 'tpc_vote', 'tpc_abort'])
        self.assertEqual(bbb.phases, ['tpc_begin', 'commit', 'abort',
                                      'tpc_abort'])
        self.assertEqual(bbb.failures[0][0], 'tpc_vote')
        self.assertIn('ValueError', bbb.failures[0][1])
        self.assertEqual(ccc.phases,
                         ['tpc_begin', 'commit', 'abort', 'tpc_abort'])
        # No resource reached tpc_finish: "nothing committed" holds.
        for resource in resources:
            self.assertNotIn('tpc_finish', resource.calls)
        self._check_voucher_matches_logs(voucher, resources)

    def test_finish_failure_outcome_is_indeterminate(self):
        resources = [
            RecordingResource('aaa'),
            RecordingResource('bbb', fail_at='tpc_finish'),
            RecordingResource('ccc'),
        ]
        txn = self._makeTxn(*resources)
        hook_calls = []
        txn.addAfterCommitHook(lambda status: hook_calls.append(status))

        with self.assertRaises(ValueError) as caught:
            txn.commit()
        self.assertEqual(str(caught.exception), 'bbb failed at tpc_finish')

        self.assertEqual(hook_calls, [False])

        from transaction import CompletionVoucher
        voucher = txn.completion_voucher
        # tpc_finish was attempted without succeeding everywhere, so no
        # global claim is possible: aaa is committed, ccc is not, and
        # bbb's state is unknown.
        self.assertEqual(voucher.outcome, CompletionVoucher.INDETERMINATE)
        aaa, bbb, ccc = voucher.records
        self.assertEqual(aaa.phases,
                         ['tpc_begin', 'commit', 'tpc_vote', 'tpc_finish',
                          'tpc_abort'])
        self.assertEqual(bbb.phases, ['tpc_begin', 'commit', 'tpc_vote',
                                      'tpc_abort'])
        self.assertEqual(bbb.failures[0][0], 'tpc_finish')
        self.assertEqual(ccc.phases, ['tpc_begin', 'commit', 'tpc_vote',
                                      'tpc_abort'])
        # tpc_abort ran everywhere, but too late for aaa: it had already
        # finished.  That is exactly why nothing may be claimed about
        # rollback here.
        self.assertIn('tpc_finish', aaa.phases)
        self.assertNotIn('tpc_finish', ccc.phases)
        self._check_voucher_matches_logs(voucher, resources)

    def test_voucher_still_readable_after_commitfailed(self):
        from transaction.interfaces import TransactionFailedError
        resource = RecordingResource('aaa', fail_at='tpc_vote')
        txn = self._makeTxn(resource)
        self.assertRaises(ValueError, txn.commit)
        voucher = txn.completion_voucher
        # A retry raises TransactionFailedError, as before, and the
        # voucher from the failed attempt remains readable.
        self.assertRaises(TransactionFailedError, txn.commit)
        self.assertIs(txn.completion_voucher, voucher)
        self.assertEqual(voucher.outcome, 'aborted')


if __name__ == '__main__':
    unittest.main()
