"""Acceptance test for sub-batch oriented savepoint rollback.

Scenario modelled here:

* A service processes a main ledger and an external index inside one
  transaction.  Index resources typically only register in the second
  sub-batch (i.e. *after* the first savepoint was taken).
* Two real transaction savepoints are taken, so rolling back the earlier
  one makes clear *which* sub-batch is undone.
* A third resource has no savepoint support of its own and relies on the
  library's existing optimistic savepoint pattern
  (``transaction.savepoint(optimistic=True)``).

The test drives the exact required sequence -- rollback to the earlier
savepoint, try to reuse the now invalidated later savepoint, then commit
the remaining work -- and asserts on the recorded ``rollback`` /
``abort`` / ``commit`` calls and on which resources stay usable after
the exception path.
"""
import unittest

import transaction
from transaction.interfaces import (
    IDataManager,
    IDataManagerSavepoint,
    ISavepointDataManager,
    InvalidSavepointRollbackError,
)
from zope.interface import implementer


class RecordingDataManager:
    """Common machinery for local, call-recording data managers.

    Every two-phase-commit / abort callback appends an entry to the
    manager's own ``calls`` list and, when a shared recorder is given, a
    ``(resource, method)`` tuple to that shared list so the whole
    transaction can be verified as one ordered call sequence.
    """

    def __init__(self, name, log):
        self.name = name
        self.log = log
        self.calls = []
        self.joined = False
        self.finished = False

    def _record(self, method):
        self.calls.append(method)
        self.log.append((self.name, method))

    # join() is an application-level helper, not part of IDataManager.
    def join(self, txn=None):
        if not self.joined:
            txn = transaction.get() if txn is None else txn
            txn.join(self)
            self.joined = True
            self._record("join")

    def tpc_begin(self, txn):
        self._record("tpc_begin")

    def commit(self, txn):
        self._record("commit")

    def tpc_vote(self, txn):
        self._record("tpc_vote")

    def tpc_finish(self, txn):
        self._record("tpc_finish")
        self.joined = False
        self.finished = True

    def tpc_abort(self, txn):
        self._record("tpc_abort")
        self.joined = False

    def sortKey(self):
        return self.name


@implementer(IDataManagerSavepoint)
class LedgerSavepoint:
    """Snapshot of the savepoint-capable main ledger."""

    def __init__(self, data_manager, state):
        self.data_manager = data_manager
        self.state = state.copy()

    def rollback(self):
        self.data_manager._restore(self.state)


@implementer(ISavepointDataManager)
class MainLedgerDataManager(RecordingDataManager):
    """The main account book; it fully supports savepoints."""

    def __init__(self, name, log):
        super().__init__(name, log)
        self.state = {}

    def write(self, key, value):
        self.join()
        self.state[key] = value

    def savepoint(self):
        self._record("savepoint")
        return LedgerSavepoint(self, self.state)

    def _restore(self, state):
        self.state = state.copy()
        self._record("savepoint_rollback")

    def abort(self, txn):
        self._record("abort")
        self.state = {}
        self.joined = False


@implementer(IDataManager)
class ExternalIndexDataManager(RecordingDataManager):
    """An external index that only registers in the second sub-batch.

    It has no savepoint support of its own.  When it joins a transaction
    that already has savepoints, the transaction wires in an
    ``AbortSavepoint`` for it, so rolling back an earlier savepoint
    aborts and un-joins it exactly once.
    """

    def __init__(self, name, log):
        super().__init__(name, log)
        self.entries = []

    def register_entry(self, entry):
        self.join()
        self.entries.append(entry)

    def abort(self, txn):
        self._record("abort")
        self.entries = []
        self.joined = False


@implementer(IDataManager)
class OptimisticResourceDataManager(RecordingDataManager):
    """A resource with no savepoint support, used via optimistic savepoints.

    It deliberately exposes no ``savepoint`` attribute.  A savepoint
    created with ``optimistic=True`` tolerates it (wrapping it in a
    ``NoRollbackSavepoint``) as long as that savepoint is never rolled
    back.
    """

    def __init__(self, name, log):
        super().__init__(name, log)
        self.payload = None

    def stage(self, payload):
        self.join()
        self.payload = payload

    def abort(self, txn):
        self._record("abort")
        self.payload = None
        self.joined = False


class SubBatchSavepointAcceptanceTests(unittest.TestCase):

    def setUp(self):
        # Each test gets a clean thread-local transaction and recorder.
        transaction.abort()
        self.log = []
        self.ledger = MainLedgerDataManager("ledger", self.log)
        self.index = ExternalIndexDataManager("index", self.log)
        self.optimistic = OptimisticResourceDataManager("optimistic",
                                                         self.log)

    def tearDown(self):
        transaction.abort()

    def test_two_real_savepoints_rollback_invalidation_and_commit(self):
        # --- Sub-batch 1: only the savepoint-capable main ledger joins. ---
        self.ledger.write("account-1", 100)
        savepoint_early = transaction.savepoint()          # real savepoint #1
        self.assertTrue(savepoint_early.valid)

        # More ledger work, still with no external index attached.
        self.ledger.write("account-2", 200)
        savepoint_late = transaction.savepoint()           # real savepoint #2
        self.assertTrue(savepoint_late.valid)

        # --- Sub-batch 2: the external index now registers *after* a
        # savepoint already exists.  It has no savepoint support, but joining
        # late is fine: the transaction wires an AbortSavepoint for it into
        # every earlier savepoint instead of asking it for a savepoint.
        self.ledger.write("account-3", 300)
        self.index.register_entry("index-account-3")

        self.assertEqual(
            self.ledger.state,
            {"account-1": 100, "account-2": 200, "account-3": 300},
        )
        self.assertEqual(self.index.entries, ["index-account-3"])
        self.assertTrue(self.index.joined)

        # 1) Roll back to the *earlier* savepoint.  The ledger restores its
        #    own snapshot; the late-joining index is aborted + un-joined and
        #    must not be notified a second time.
        savepoint_early.rollback()

        self.assertEqual(self.ledger.state, {"account-1": 100})
        self.assertEqual(self.index.entries, [])
        self.assertFalse(self.index.joined,
                         "the late-joining index must be un-joined")
        self.assertFalse(savepoint_late.valid,
                         "the later savepoint is invalidated")

        # The index saw exactly one abort (from the AbortSavepoint), never a
        # duplicate notification.
        self.assertEqual(self.index.calls,
                         ["join", "abort"])

        # 2) Reusing the invalidated later savepoint raises, but this error
        #    path must not poison the still-active transaction.
        with self.assertRaises(InvalidSavepointRollbackError):
            savepoint_late.rollback()
        self.assertTrue(savepoint_early.valid,
                        "the earlier savepoint stays usable")
        self.assertIsNone(transaction.get()._failure_traceback,
                          "an invalid-savepoint rollback is not a txn failure")

        # 3) The optimistic resource joins after rollback and is tolerated by
        #    an optimistic savepoint; the main transaction still commits the
        #    remaining work.
        self.ledger.write("account-4", 400)
        self.optimistic.stage("optimistic-payload")
        optimistic_savepoint = transaction.savepoint(optimistic=True)
        self.assertTrue(optimistic_savepoint.valid)

        transaction.commit()

        # ---- Call-sequence verification (ordered, across all resources). ----
        self.assertEqual(
            self.log,
            [
                ("ledger", "join"),
                ("ledger", "savepoint"),            # real savepoint #1
                ("ledger", "savepoint"),            # real savepoint #2
                ("index", "join"),                  # late joiner, sub-batch 2
                ("ledger", "savepoint_rollback"),   # rollback to early point
                ("index", "abort"),                 # AbortSavepoint, once
                ("optimistic", "join"),             # joins after rollback
                ("ledger", "savepoint"),            # optimistic savepoint
                ("ledger", "tpc_begin"),
                ("optimistic", "tpc_begin"),
                ("ledger", "commit"),
                ("optimistic", "commit"),
                ("ledger", "tpc_vote"),
                ("optimistic", "tpc_vote"),
                ("ledger", "tpc_finish"),
                ("optimistic", "tpc_finish"),
            ],
        )

        # No resource was aborted during the successful commit, and the
        # transaction never entered the two-phase-commit cleanup path.
        self.assertNotIn(("ledger", "tpc_abort"), self.log)
        self.assertNotIn(("index", "tpc_abort"), self.log)
        self.assertNotIn(("optimistic", "abort"), self.log)

        # ---- Resource usability after the exception path. ----
        # The ledger persisted exactly the work that survived the rollback.
        self.assertEqual(self.ledger.state,
                         {"account-1": 100, "account-4": 400})
        self.assertTrue(self.ledger.finished)
        # The optimistic resource committed its payload.
        self.assertEqual(self.optimistic.payload, "optimistic-payload")
        self.assertTrue(self.optimistic.finished)
        # The index was removed from the committed transaction and is idle;
        # it can still be re-used in a brand new transaction afterwards.
        self.assertFalse(self.index.joined)
        self.index.register_entry("fresh-entry")
        self.assertTrue(self.index.joined)
        transaction.abort()
        self.assertEqual(self.index.entries, [])


if __name__ == "__main__":
    unittest.main()
