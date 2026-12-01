import time

from huey.api import MemoryHuey
from huey.exceptions import TaskException
from huey.signals import SIGNAL_COMPLETE
from huey.signals import SIGNAL_ENQUEUED
from huey.signals import SIGNAL_ERROR
from huey.signals import SIGNAL_EXECUTING
from huey.signals import SIGNAL_RETRYING
from huey.signals import SIGNAL_STATUS
from huey.tests.base import BaseTestCase
from huey.utils import StatusTracker
from huey.utils import TaskStatus


class TestStatusNotifications(BaseTestCase):
    def get_huey(self):
        return MemoryHuey(utc=False, status_notifications=True)

    def setUp(self):
        super(TestStatusNotifications, self).setUp()
        self.signals = []
        self.statuses = []
        self.seen = {}
        self.tracker = StatusTracker(self.huey)

        @self.huey.signal()
        def record_signal(signal, task, *args):
            self.signals.append(signal)
            self.seen[task.id] = task
            if signal == SIGNAL_STATUS:
                self.statuses.append(args[0])

    def tearDown(self):
        self.tracker.close()
        super(TestStatusNotifications, self).tearDown()

    def assertSignals(self, *expected):
        self.assertEqual(self.signals, list(expected))
        self.signals = []

    def pending_ids(self):
        return [task.id for task in self.huey.pending()]

    def test_retry_with_save_and_enqueue_failures(self):
        @self.huey.task(retries=2)
        def task_a(n):
            return n + 1

        @self.huey.task()
        def task_b(n):
            return n * 2

        task = task_a.s(1)
        task.then(task_b.s())
        task_id = task.id
        succ_id = task.on_complete.id
        self.huey.enqueue(task)
        self.assertSignals(SIGNAL_ENQUEUED)

        # Attempt 1: the task runs, but saving the result fails. The attempt
        # is treated as failed and the same task id is retried.
        original_put_result = self.huey.put_result
        def failing_put_result(*args, **kwargs):
            raise IOError('result store unavailable')
        self.huey.put_result = failing_put_result
        try:
            self.assertEqual(self.execute_next(), 2)
        finally:
            self.huey.put_result = original_put_result

        self.assertSignals(SIGNAL_EXECUTING, SIGNAL_ERROR, SIGNAL_RETRYING,
                           SIGNAL_ENQUEUED, SIGNAL_STATUS)
        status = self.statuses[-1]
        self.assertEqual(status.task_id, task_id)
        self.assertEqual(status.attempt, 1)
        self.assertEqual(status.status, TaskStatus.SUCCESS)
        self.assertEqual(status.result_state, TaskStatus.RESULT_ERROR)
        self.assertEqual(status.successor_state, TaskStatus.SUCCESSOR_NONE)
        self.assertFalse(status.ok)
        self.assertIsInstance(status.error, IOError)

        # The result is not readable and the successor was not enqueued.
        self.assertTrue(self.huey.result(task_id) is None)
        self.assertEqual(self.pending_ids(), [task_id])

        # Attempt 2: the result is saved, but enqueueing the successor fails.
        original_enqueue = self.huey.enqueue
        def failing_enqueue(task, *args, **kwargs):
            if task.id == succ_id:
                raise IOError('broker unavailable')
            return original_enqueue(task, *args, **kwargs)
        self.huey.enqueue = failing_enqueue
        try:
            self.assertEqual(self.execute_next(), 2)
        finally:
            self.huey.enqueue = original_enqueue

        self.assertSignals(SIGNAL_EXECUTING, SIGNAL_COMPLETE, SIGNAL_ERROR,
                           SIGNAL_RETRYING, SIGNAL_ENQUEUED, SIGNAL_STATUS)
        status = self.statuses[-1]
        self.assertEqual(status.task_id, task_id)
        self.assertEqual(status.attempt, 2)
        self.assertEqual(status.status, TaskStatus.SUCCESS)
        self.assertEqual(status.result_state, TaskStatus.RESULT_STORED)
        self.assertEqual(status.successor_state, TaskStatus.SUCCESSOR_ERROR)
        self.assertFalse(status.ok)

        # The attempt failure surfaced an error into the result store, and
        # the successor was still not enqueued.
        exc = self.trap_exception(lambda: self.huey.result(task_id))
        self.assertIn('broker unavailable', exc.metadata['error'])
        self.assertEqual(self.pending_ids(), [task_id])

        # Attempt 3: everything succeeds.
        self.assertEqual(self.execute_next(), 2)
        self.assertSignals(SIGNAL_EXECUTING, SIGNAL_COMPLETE, SIGNAL_ENQUEUED,
                           SIGNAL_STATUS)
        status = self.statuses[-1]
        self.assertEqual(status.task_id, task_id)
        self.assertEqual(status.attempt, 3)
        self.assertEqual(status.status, TaskStatus.SUCCESS)
        self.assertEqual(status.result_state, TaskStatus.RESULT_STORED)
        self.assertEqual(status.successor_state,
                         TaskStatus.SUCCESSOR_ENQUEUED)
        self.assertTrue(status.ok)
        self.assertTrue(status.error is None)

        # The result is readable and the successor is really on the queue.
        self.assertEqual(self.huey.result(task_id), 2)
        self.assertEqual(self.pending_ids(), [succ_id])

        # The tracker reflects the latest attempt for the task id.
        self.assertEqual(self.tracker.get(task_id).attempt, 3)
        self.assertTrue(self.tracker.get(task_id).ok)

    def test_stale_status_does_not_overwrite_latest(self):
        @self.huey.task(retries=1)
        def task_a():
            raise ValueError('nope')

        task = task_a.s()
        self.huey.enqueue(task)
        self.execute_next()  # Attempt 1 fails, task is retried.
        self.execute_next()  # Attempt 2 fails, retries exhausted.

        self.assertEqual([s.attempt for s in self.statuses], [1, 2])
        latest = self.tracker.get(task.id)
        self.assertEqual(latest.attempt, 2)
        self.assertEqual(latest.status, TaskStatus.ERROR)
        self.assertEqual(latest.successor_state, TaskStatus.SUCCESSOR_NONE)

        # A late-arriving notification from an older attempt must not
        # overwrite the latest conclusion for the task id.
        stale = self.statuses[0]
        self.tracker.handle_status(SIGNAL_STATUS, task, stale)
        self.assertEqual(self.tracker.get(task.id).attempt, 2)

        # The same task id retried later starts a new, newer attempt.
        self.huey.enqueue(self.seen[task.id])
        self.execute_next()
        self.assertEqual(self.tracker.get(task.id).attempt, 3)

    def test_results_disabled_task(self):
        # Contrast case: a healthy task on a Huey instance that explicitly
        # does not store results.
        huey = MemoryHuey(utc=False, results=False, status_notifications=True)
        tracker = StatusTracker(huey)
        statuses = []

        @huey.signal(SIGNAL_STATUS)
        def record(signal, task, status):
            statuses.append(status)

        @huey.task()
        def task_a(n):
            return n + 1

        @huey.task()
        def task_b(n):
            return n * 2

        task = task_a.s(1)
        task.then(task_b.s())
        succ_id = task.on_complete.id
        huey.enqueue(task)
        huey.execute(huey.dequeue())

        status, = statuses
        self.assertEqual(status.attempt, 1)
        self.assertEqual(status.status, TaskStatus.SUCCESS)
        self.assertEqual(status.result_state, TaskStatus.RESULT_NOT_STORED)
        self.assertEqual(status.successor_state,
                         TaskStatus.SUCCESSOR_ENQUEUED)
        self.assertTrue(status.ok)

        # Nothing to read from the result store, by design.
        self.assertTrue(huey.result(task.id) is None)
        self.assertEqual(huey.result_count(), 0)
        self.assertEqual([t.id for t in huey.pending()], [succ_id])
        self.assertTrue(tracker.get(task.id).ok)
        tracker.close()

    def test_consumer_status_notifications(self):
        state = {'fail': True}

        @self.huey.task(retries=1)
        def flaky(n):
            if state['fail']:
                state['fail'] = False
                raise ValueError('boom')
            return n + 1

        @self.huey.task()
        def successor(n):
            return n * 2

        task = flaky.s(1)
        task.then(successor.s())
        task_id = task.id
        succ_id = task.on_complete.id
        self.huey.enqueue(task)

        with self.consumer_context(workers=1):
            deadline = time.time() + 10
            while time.time() < deadline:
                status = self.tracker.get(succ_id)
                if status is not None and status.ok:
                    break
                time.sleep(0.01)
            else:
                self.fail('timed out waiting for successor to finish')

        # The failing attempt reported no successor enqueue; the retry did.
        first, second = [s for s in self.statuses if s.task_id == task_id]
        self.assertEqual((first.attempt, first.status), (1, TaskStatus.ERROR))
        self.assertEqual(first.successor_state, TaskStatus.SUCCESSOR_NONE)
        self.assertEqual((second.attempt, second.ok), (2, True))
        self.assertEqual(second.successor_state,
                         TaskStatus.SUCCESSOR_ENQUEUED)

        # Results are readable through the normal API and the queue drained.
        self.assertEqual(self.huey.result(task_id), 2)
        self.assertEqual(self.huey.result(succ_id), 4)
        self.assertEqual(self.huey.pending_count(), 0)

        # The status notifications themselves never left the worker: only
        # genuine task results were written to the result store.
        self.assertEqual(self.huey.result_count(), 0)  # Both were popped.
