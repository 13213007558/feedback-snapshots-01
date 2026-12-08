"""End-to-end expiry test using a real (short) retention window.

Unlike the mocked-time unit test, this lets wall-clock time pass and runs
a real pack, proving that an expired transaction is physically reclaimed
and then explicitly rejected for undo.
"""

import os
import tempfile
import time
import unittest

from retention_archive.service import (
    RetentionArchive,
    RetentionExpiredError,
)
from retention_archive.tests.model import Holder


class RealWindowExpiryTest(unittest.TestCase):

    def test_expired_and_packed_transaction_cannot_be_undone(self):
        tmpdir = tempfile.mkdtemp()
        path = os.path.join(tmpdir, 'data.fs')
        # A one-second window keeps the test fast but still exercises the
        # same cutoff logic as the production 30-minute window.
        archive = RetentionArchive(path, retention_seconds=1.0)
        try:
            archive.run(lambda root, conn: root.__setitem__('holder',
                                                            Holder()))
            expired_tid = archive.run(
                lambda root, conn: setattr(
                    root['holder'].a, 'doomed', 'old'))

            # Wait long enough that the transaction is unambiguously
            # outside the window (plus the TID clock grace).
            time.sleep(3.2)
            # A newer, retained transaction.
            fresh_tid = archive.run(
                lambda root, conn: setattr(
                    root['holder'].b, 'fresh', 'new'))

            archive.pack()

            # Expired TID is rejected explicitly.
            with self.assertRaises(RetentionExpiredError):
                archive.undo(expired_tid)

            # It is also gone from the undoable listing, while the fresh
            # transaction remains available.
            undoable = [tid for tid, _ in archive.undoable_transactions()]
            self.assertNotIn(expired_tid, undoable)
            self.assertIn(fresh_tid, undoable)

            # Undoing the retained transaction still works.
            new_tid = archive.undo(fresh_tid)
            self.assertEqual(archive.last_tid(), new_tid)
        finally:
            archive.close()


if __name__ == '__main__':
    unittest.main()
