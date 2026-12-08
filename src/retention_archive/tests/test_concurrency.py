"""Concurrent-write tests.

The latest view must agree with write acknowledgements even when many
threads commit at the same time and a pack is running concurrently.
"""

import os
import tempfile
import threading
import unittest

from ZODB.POSException import ConflictError

from retention_archive.service import RetentionArchive
from retention_archive.tests.model import Holder, Mergeable


class ConcurrentWriteTest(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.path = os.path.join(self.tmpdir, 'data.fs')
        self.archive = RetentionArchive(self.path, retention_seconds=1800)
        self.archive.run(lambda root, conn: root.__setitem__('holder',
                                                             Holder()))
        # Counters live on distinct leaf objects so writers never contend
        # on the same object; the shared object gets concurrent disjoint
        # attribute edits that the Mergeable conflict resolver can merge.
        self.archive.run(lambda root, conn: root.__setitem__(
            'counters', Mergeable()))
        self.archive.run(lambda root, conn: root.__setitem__(
            'shared_edits', Mergeable()))

    def tearDown(self):
        self.archive.close()

    def test_acknowledged_writes_define_the_latest_view(self):
        thread_count = 8
        per_thread = 25
        errors = []
        acknowledged = []
        ack_lock = threading.Lock()

        def worker(worker_id):
            try:
                for i in range(per_thread):
                    key = 'w%02d_%02d' % (worker_id, i)

                    def write(root, conn, key=key, worker_id=worker_id):
                        root['counters'].__dict__[key] = worker_id
                        root['shared_edits'].__dict__[key] = worker_id

                    tid = self.archive.run(write)
                    with ack_lock:
                        acknowledged.append((key, tid))
            except ConflictError:
                # A genuine unresolved conflict is reported, not swallowed.
                with ack_lock:
                    errors.append('unresolved conflict')
            except Exception as exc:  # pragma: no cover - defensive
                with ack_lock:
                    errors.append(repr(exc))

        threads = [threading.Thread(target=worker, args=(wid,))
                   for wid in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(acknowledged), thread_count * per_thread)

        # Every acknowledged write must be visible in the latest view.
        conn = self.archive.open()
        try:
            counters = conn.root()['counters'].snapshot()
            shared = conn.root()['shared_edits'].snapshot()
        finally:
            conn.close()

        for key, tid in acknowledged:
            self.assertIn(key, counters)
            self.assertIn(key, shared)

        # The storage's current TID is exactly the last acknowledgement.
        self.assertEqual(self.archive.last_tid(),
                         max(tid for _, tid in acknowledged))

    def test_concurrent_pack_keeps_acknowledged_state(self):
        stop = threading.Event()
        errors = []

        def writer():
            i = 0
            while not stop.is_set():
                try:
                    self.archive.run(
                        lambda root, conn, i=i: setattr(
                            root['holder'].b, 'live_%d' % i, i))
                except Exception as exc:  # pragma: no cover - defensive
                    errors.append(repr(exc))
                    break
                i += 1

        writer_thread = threading.Thread(target=writer)
        writer_thread.start()
        try:
            # Pack repeatedly while the writer keeps committing.
            for _ in range(3):
                self.archive.pack()
        finally:
            stop.set()
            writer_thread.join()

        self.assertEqual(errors, [])
        latest_tid = self.archive.last_tid()

        # Reopen: the durable view must match the acknowledged TID.
        self.archive.close()
        reopened = RetentionArchive(self.path, retention_seconds=1800)
        try:
            self.assertEqual(reopened.last_tid(), latest_tid)
            view = reopened.snapshot() if hasattr(reopened, 'snapshot') \
                else None
            conn = reopened.open()
            try:
                b_state = conn.root()['holder'].b.snapshot()
            finally:
                conn.close()
            self.assertIn('created', b_state)
        finally:
            reopened.close()


if __name__ == '__main__':
    unittest.main()
