import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

from huey.constants import EmptyData
from huey.storage import SqliteStorage
from huey.storage import owner_is_alive
from huey.tests.base import BaseTestCase


CHILD = textwrap.dedent('''
    import json
    import os
    import sys
    import time

    sys.path.insert(0, os.getcwd())
    from huey.constants import EmptyData
    from huey.storage import SqliteStorage

    db, action, key = sys.argv[1:4]
    hold = float(sys.argv[4]) if len(sys.argv) > 4 else 0
    store = SqliteStorage('xproc', filename=db)
    result = store.claim_data(key)
    if result is EmptyData:
        print(json.dumps({'claimed': False}))
    else:
        print(json.dumps({
            'claimed': True,
            'token': result.token,
            'owner': result.owner,
            'expires': result.expires,
            'value': result.value.decode('utf8')}))
    sys.stdout.flush()
    if action == 'hold':
        time.sleep(hold)
    store.close()
''')


@unittest.skipIf(os.name == 'nt', 'requires POSIX process semantics')
class TestCrossProcessDelivery(BaseTestCase):
    def setUp(self):
        super(TestCrossProcessDelivery, self).setUp()
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, 'results.db')
        self.script = os.path.join(self.tmp, 'reader.py')
        with open(self.script, 'w') as fh:
            fh.write(CHILD)

    def tearDown(self):
        super(TestCrossProcessDelivery, self).tearDown()
        for suffix in ('', '-wal', '-shm'):
            path = self.db + suffix
            if os.path.exists(path):
                os.unlink(path)

    def run_reader(self, action, key):
        env = dict(os.environ)
        env['PYTHONPATH'] = os.getcwd()
        proc = subprocess.run(
            [sys.executable, self.script, self.db, action, key],
            capture_output=True, text=True, env=env, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.strip())

    def test_unconfirmed_claim_survives_process_exit(self):
        seed = SqliteStorage('xproc', filename=self.db)
        seed.put_data('report', b'payload')
        seed.close()

        first = self.run_reader('claim', 'report')
        self.assertTrue(first['claimed'])
        self.assertFalse(owner_is_alive(first['owner']))

        # A brand-new process can prove the result is still there and that
        # the abandoned claim is the only reason it was not delivered again.
        reopened = SqliteStorage('xproc', filename=self.db)
        try:
            pending = reopened.peek_claim('report')
            self.assertNotEqual(pending, EmptyData)
            self.assertEqual(pending.token, first['token'])
            self.assertEqual(pending.value, b'payload')
            self.assertFalse(pending.is_held())

            second = reopened.claim_data('report')
            self.assertNotEqual(second, EmptyData)
            self.assertTrue(reopened.confirm_data(second))
            self.assertTrue(reopened.peek_data('report') is EmptyData)
        finally:
            reopened.close()

    def test_live_claim_blocks_other_readers(self):
        seed = SqliteStorage('xproc', filename=self.db)
        seed.put_data('report', b'payload')
        seed.put_data('other', b'ok')
        seed.close()

        env = dict(os.environ)
        env['PYTHONPATH'] = os.getcwd()
        holder = subprocess.Popen(
            [sys.executable, self.script, self.db, 'hold', 'report', '30'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=env)
        try:
            first = json.loads(holder.stdout.readline().strip())
            self.assertTrue(first['claimed'])
            self.assertIsNone(holder.poll())

            # While the claim owner runs, another reader cannot be given a
            # duplicate. Unrelated results remain available.
            other = SqliteStorage('xproc', filename=self.db)
            try:
                self.assertTrue(other.consume_data('report') is EmptyData)
                self.assertTrue(other.peek_claim('report') is not EmptyData)
                self.assertEqual(other.consume_data('other'), b'ok')
            finally:
                other.close()
        finally:
            if holder.poll() is None:
                holder.kill()
            holder.wait()

    def test_confirmed_result_has_single_owner(self):
        seed = SqliteStorage('xproc', filename=self.db)
        seed.put_data('report', b'payload')
        seed.close()

        first = self.run_reader('claim', 'report')
        self.assertTrue(first['claimed'])

        reopened = SqliteStorage('xproc', filename=self.db)
        try:
            pending = reopened.peek_claim('report')
            self.assertNotEqual(pending, EmptyData)
            self.assertFalse(pending.is_held())

            # Confirmation removes the value exactly once; a late reader sees
            # nothing even with a non-destructive read.
            self.assertTrue(reopened.confirm_data(pending))
            self.assertFalse(reopened.confirm_data(pending))
            self.assertTrue(reopened.peek_data('report') is EmptyData)
            self.assertTrue(reopened.consume_data('report') is EmptyData)
        finally:
            reopened.close()


class TestResultClaimApi(BaseTestCase):
    def test_result_claim_confirm(self):
        from huey.api import Result

        @self.huey.task()
        def task_a(n):
            return n + 1

        r = task_a(1)
        self.assertEqual(self.huey.execute(self.huey.dequeue()), 2)

        claim = r.claim()
        self.assertNotEqual(claim, EmptyData)
        self.assertEqual(claim.value, 2)
        # A second handle cannot read it while the claim is held.
        self.assertFalse(Result(self.huey, r.task).is_ready())
        self.assertTrue(r.confirm(claim))
        self.assertEqual(self.huey.result_count(), 0)

    def test_result_claim_release(self):
        @self.huey.task()
        def task_a(n):
            return n + 1

        r = task_a(1)
        self.assertEqual(self.huey.execute(self.huey.dequeue()), 2)

        claim = r.claim()
        self.assertNotEqual(claim, EmptyData)
        self.assertTrue(r.release(claim))
        # Released claim is available again to the same reader.
        self.assertEqual(r.get(), 2)

    def test_claim_is_single_use_and_other_tasks_unaffected(self):
        @self.huey.task()
        def task_a(n):
            return n + 1

        r1, r2 = task_a(1), task_a(2)
        self.assertEqual(self.huey.execute(self.huey.dequeue()), 2)
        self.assertEqual(self.huey.execute(self.huey.dequeue()), 3)

        claim = r1.claim()
        self.assertNotEqual(claim, EmptyData)
        self.assertEqual(claim.value, 2)
        self.assertEqual(r1.is_claimed().token, claim.token)

        # Confirming one task's result does not touch the other task's row.
        self.assertTrue(r1.confirm(claim))
        self.assertEqual(r2.get(), 3)
        self.assertEqual(self.huey.result_count(), 0)

    def test_claimed_result_not_visible_to_late_reader(self):
        @self.huey.task()
        def task_a(n):
            return n + 1

        r1 = task_a(1)
        self.assertEqual(self.huey.execute(self.huey.dequeue()), 2)

        claim = r1.claim()
        self.assertNotEqual(claim, EmptyData)

        from huey.api import Result
        late = Result(self.huey, r1.task)
        # Neither the destructive nor the preserve path may hand out the
        # same value while the claim is unconfirmed.
        self.assertTrue(late.get() is None)
        self.assertTrue(late.get(preserve=True) is None)
        self.assertTrue(r1.get(preserve=True) is None)

        self.assertTrue(r1.confirm(claim))
        self.assertTrue(late.get() is None)
        self.assertTrue(late.get(preserve=True) is None)
