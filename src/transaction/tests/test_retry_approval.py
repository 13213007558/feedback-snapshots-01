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
# FOR A PARTICULAR PURPOSE
#
##############################################################################
"""Regression tests for retrying an approved cleanup task.

A cleanup task runs inside a transaction manager and, on an ordinary
retryable conflict, is retried automatically.  An approval covers a fixed
*set of operations* -- never a particular transaction object.  These tests
pin down that contract through both retry entry points offered by the
manager (``TransactionManager.run`` and ``TransactionManager.attempts``):

* While the operations are unchanged, the already-approved input is reused
  on every attempt and is recorded exactly once, when it finally commits.

* As soon as the operations change, work stops for fresh review: nothing is
  handed to the resource and nothing is written to the approval record.

* The resources and synchronizer state consumed by the first attempt cannot
  leak into the new transaction: each attempt gets its own transaction
  object, its own resource list and a full, ordered synchronizer cycle.

The assertions cross-check the concrete parameters the resource actually
received, every synchronizer call and the final approval record -- merely
observing that a callable ran twice would not prove the authorization was
honored.
"""
import unittest


class ConflictError(Exception):
    """An ordinary, retryable conflict raised by the in-memory manager."""


class ApprovalRequired(Exception):
    """Raised when an operation set has not (yet) been approved."""


def fingerprint(operations):
    """Return the stable identity of an *ordered* set of operations.

    Approval is bound to this fingerprint rather than to a transaction, so
    the same fingerprint stays approved across every retry while a changed
    fingerprint needs a new review.
    """
    return tuple(
        (operation["action"], operation["key"])
        for operation in operations
    )


class ApprovalLedger:
    """Remembers which operation sets are approved and what got applied."""

    def __init__(self):
        self._approved = set()
        self.applied = []

    def approve(self, operations):
        self._approved.add(fingerprint(operations))

    def require_approved(self, operations):
        # The gate runs *before* the resource is touched, so an unapproved
        # change never reaches storage.
        identity = fingerprint(operations)
        if identity not in self._approved:
            raise ApprovalRequired(identity)
        return identity

    def record_applied(self, identity):
        self.applied.append(identity)


class InMemoryCleanupManager:
    """An in-memory data manager for a cleanup task.

    It stages a cleanup operation set on a transaction and reports a
    retryable conflict for its first ``conflicts`` votes.  Every call is
    recorded per transaction so a test can compare the concrete parameters
    each attempt received and prove that the first attempt's staged state
    does not carry into the next transaction.
    """

    def __init__(self, ledger, conflicts=1):
        self.ledger = ledger
        self.conflicts_left = conflicts
        # transaction id -> staged operations for that transaction only
        self.staged = {}
        # (method, transaction id, payload) in call order
        self.calls = []
        # operations that survived a successful tpc_finish
        self.committed = []
        # transaction id -> number of join() calls on that transaction
        self.join_counts = {}

    def sortKey(self):
        return "in-memory-cleanup"

    def stage_cleanup(self, transaction, operations, identity):
        txn_id = id(transaction)
        payload = [dict(operation) for operation in operations]
        self.calls.append(("stage_cleanup", txn_id, payload))
        # Keep the approved fingerprint alongside the staged payload so the
        # audit record is written from the approved input at finish time.
        self.staged[txn_id] = (payload, identity)
        transaction.join(self)
        self.join_counts[txn_id] = self.join_counts.get(txn_id, 0) + 1

    def should_retry(self, error):
        return isinstance(error, ConflictError)

    def tpc_begin(self, transaction):
        self.calls.append(("tpc_begin", id(transaction), None))

    def commit(self, transaction):
        self.calls.append(("commit", id(transaction), None))

    def tpc_vote(self, transaction):
        txn_id = id(transaction)
        self.calls.append(("tpc_vote", txn_id, None))
        if self.conflicts_left:
            self.conflicts_left -= 1
            raise ConflictError("ordinary retryable conflict")

    def tpc_finish(self, transaction):
        txn_id = id(transaction)
        self.calls.append(("tpc_finish", txn_id, None))
        payload, identity = self.staged.pop(txn_id)
        self.committed.extend(payload)
        # The work only becomes an applied, audited approval on success.
        self.ledger.record_applied(identity)

    def tpc_abort(self, transaction):
        txn_id = id(transaction)
        self.calls.append(("tpc_abort", txn_id, None))
        self.staged.pop(txn_id, None)

    def abort(self, transaction):
        txn_id = id(transaction)
        self.calls.append(("abort", txn_id, None))
        # idempotent: a failed commit is aborted again by the manager
        self.staged.pop(txn_id, None)


class RecordingSynchronizer:
    """Records each transaction-boundary notification in call order."""

    def __init__(self):
        self.calls = []

    def _note(self, name, transaction):
        self.calls.append((name, id(transaction)))

    def newTransaction(self, transaction):
        self._note("newTransaction", transaction)

    def beforeCompletion(self, transaction):
        self._note("beforeCompletion", transaction)

    def afterCompletion(self, transaction):
        self._note("afterCompletion", transaction)


class RetryApprovalTests(unittest.TestCase):

    # The single, fixed cleanup operation set that was reviewed and
    # approved up front.
    APPROVED_OPS = [
        {"action": "delete", "key": "tmp/cache-a"},
        {"action": "delete", "key": "tmp/cache-b"},
    ]

    def _make_harness(self, conflicts=1):
        from transaction import TransactionManager

        manager = TransactionManager()
        ledger = ApprovalLedger()
        ledger.approve(self.APPROVED_OPS)
        resource = InMemoryCleanupManager(ledger, conflicts=conflicts)
        synchronizer = RecordingSynchronizer()
        manager.registerSynch(synchronizer)
        return manager, resource, synchronizer, ledger

    def _cleanup_job(self, manager, resource, ledger, operations):
        # The approval gate is consulted first and returns the approved
        # fingerprint; the same approved input is then handed to the
        # resource.
        identity = ledger.require_approved(operations)
        transaction = manager.get()
        resource.stage_cleanup(transaction, operations, identity)
        return identity

    def _run_with_retry_entry(self, entry, manager, job):
        if entry == "run":
            manager.run(job, tries=3)
        else:
            self.assertEqual(entry, "attempts")
            for attempt in manager.attempts(3):
                with attempt:
                    job()

    def _assert_approved_retry_isolation(self, entry):
        manager, resource, synchronizer, ledger = self._make_harness(
            conflicts=1)
        seen_transactions = []

        def job():
            seen_transactions.append(manager.get())
            return self._cleanup_job(
                manager, resource, ledger, self.APPROVED_OPS)

        self._run_with_retry_entry(entry, manager, job)

        # Two attempts -> two distinct transaction objects.  Approval was
        # never tied to either object.
        self.assertEqual(len(seen_transactions), 2)
        first_txn, second_txn = seen_transactions
        self.assertIsNot(first_txn, second_txn)
        txn_ids = [id(first_txn), id(second_txn)]
        self.assertEqual(len(set(txn_ids)), 2)

        # The resource received the identical approved parameters on both
        # attempts; each transaction joined the one resource exactly once.
        stage_calls = [call for call in resource.calls
                       if call[0] == "stage_cleanup"]
        self.assertEqual(len(stage_calls), 2)
        self.assertEqual([call[1] for call in stage_calls], txn_ids)
        expected_payload = [dict(op) for op in self.APPROVED_OPS]
        for _, _, payload in stage_calls:
            self.assertEqual(payload, expected_payload)
        self.assertEqual(
            resource.join_counts,
            {txn_ids[0]: 1, txn_ids[1]: 1},
        )

        # The first (conflicted) transaction never finished; the second one
        # committed, following the full two-phase commit order.
        self.assertEqual(
            [call[0] for call in resource.calls
             if call[1] == txn_ids[0]],
            ["stage_cleanup", "tpc_begin", "commit", "tpc_vote",
             "abort", "tpc_abort", "abort"],
        )
        self.assertEqual(
            [call[0] for call in resource.calls
             if call[1] == txn_ids[1]],
            ["stage_cleanup", "tpc_begin", "commit", "tpc_vote",
             "tpc_finish"],
        )

        # First-attempt state cannot affect the new transaction: its staged
        # operations were discarded, only the second transaction's approved
        # operations persist and no staging is left behind.
        self.assertEqual(resource.staged, {})
        self.assertEqual(resource.committed, expected_payload)
        self.assertEqual(resource.conflicts_left, 0)
        # The manager has closed out the retry and holds no live transaction.
        self.assertIsNone(manager._txn)

        # Synchronizer: the failed transaction completes its whole abort
        # cycle before the new transaction begins, and each transaction gets
        # an ordered begin/before/after sequence.
        self.assertEqual(
            synchronizer.calls,
            [
                ("newTransaction", txn_ids[0]),
                ("beforeCompletion", txn_ids[0]),
                ("afterCompletion", txn_ids[0]),
                ("beforeCompletion", txn_ids[0]),
                ("afterCompletion", txn_ids[0]),
                ("newTransaction", txn_ids[1]),
                ("beforeCompletion", txn_ids[1]),
                ("afterCompletion", txn_ids[1]),
            ],
        )

        # The approval record stores approved operation fingerprints, never
        # transaction objects, and the unchanged input was recorded once.
        expected_identity = fingerprint(self.APPROVED_OPS)
        self.assertEqual(ledger.applied, [expected_identity])
        for recorded in ledger.applied:
            self.assertNotIn(first_txn, recorded)
            self.assertNotIn(second_txn, recorded)

    def test_run_retries_with_approved_input_and_fresh_state(self):
        self._assert_approved_retry_isolation("run")

    def test_attempts_retries_with_approved_input_and_fresh_state(self):
        self._assert_approved_retry_isolation("attempts")

    def _assert_changed_operations_stop_for_review(self, entry):
        manager, resource, synchronizer, ledger = self._make_harness(
            conflicts=1)
        changed_operations = [
            {"action": "delete", "key": "tmp/cache-a"},
            {"action": "delete", "key": "tmp/NOT-reviewed"},
        ]
        attempts_entered = []

        def job():
            attempts_entered.append(manager.get())
            return self._cleanup_job(
                manager, resource, ledger, changed_operations)

        with self.assertRaises(ApprovalRequired):
            self._run_with_retry_entry(entry, manager, job)

        # It stops on the first attempt instead of retrying: the changed
        # operation set is a review failure, not a transient conflict.
        self.assertEqual(len(attempts_entered), 1)

        # The gate ran before the resource was touched, so the resource got
        # no parameters and carries no state from the abandoned attempt.
        self.assertEqual(resource.calls, [])
        self.assertEqual(resource.staged, {})
        self.assertEqual(resource.committed, [])
        self.assertEqual(resource.join_counts, {})
        # The conflict was never even reached, so it is still pending.
        self.assertEqual(resource.conflicts_left, 1)

        # Nothing was written to the approval record, and the new/changed
        # fingerprint is genuinely different from the approved one.
        self.assertEqual(ledger.applied, [])
        self.assertNotEqual(
            fingerprint(changed_operations),
            fingerprint(self.APPROVED_OPS),
        )

        # A new transaction was begun and cleanly aborted; its synchronizer
        # cycle closed without ever reaching commit completion hooks twice.
        txn_id = id(attempts_entered[0])
        self.assertEqual(
            synchronizer.calls,
            [
                ("newTransaction", txn_id),
                ("beforeCompletion", txn_id),
                ("afterCompletion", txn_id),
            ],
        )
        self.assertIsNone(manager._txn)

    def test_run_stops_for_review_when_operations_change(self):
        self._assert_changed_operations_stop_for_review("run")

    def test_attempts_stop_for_review_when_operations_change(self):
        self._assert_changed_operations_stop_for_review("attempts")

    def test_both_retry_entries_produce_equivalent_evidence(self):
        # Drive the same conflict scenario through each entry and confirm
        # the authorization evidence matches, entry point notwithstanding.
        evidence = {}
        for entry in ("run", "attempts"):
            manager, resource, synchronizer, ledger = self._make_harness(
                conflicts=1)

            def job(manager=manager, resource=resource, ledger=ledger):
                return self._cleanup_job(
                    manager, resource, ledger, self.APPROVED_OPS)

            self._run_with_retry_entry(entry, manager, job)
            evidence[entry] = {
                "stage_params": [
                    call[2] for call in resource.calls
                    if call[0] == "stage_cleanup"
                ],
                "commit_methods": [
                    call[0] for call in resource.calls
                ],
                "committed": resource.committed,
                "applied": ledger.applied,
                "synch": synchronizer.calls,
                "txn_closed": manager._txn is None,
            }

        self.assertEqual(
            evidence["run"]["stage_params"],
            evidence["attempts"]["stage_params"],
        )
        self.assertEqual(
            evidence["run"]["commit_methods"],
            evidence["attempts"]["commit_methods"],
        )
        self.assertEqual(
            evidence["run"]["committed"], evidence["attempts"]["committed"])
        self.assertEqual(
            evidence["run"]["applied"], evidence["attempts"]["applied"])
        self.assertTrue(evidence["run"]["txn_closed"])
        self.assertTrue(evidence["attempts"]["txn_closed"])
        # Synchronizer traces contain distinct transaction ids per run, so
        # compare the ordered hook *names* rather than the ids themselves.
        self.assertEqual(
            [name for name, _ in evidence["run"]["synch"]],
            [name for name, _ in evidence["attempts"]["synch"]],
        )
