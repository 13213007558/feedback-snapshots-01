import datetime
import unittest
from unittest import mock

from huey.constants import EmptyData
from huey.exceptions import TaskException
from huey.tests.base import BaseTestCase


class ManualClock(object):
    def __init__(self, value=1000000.0):
        self.value = value

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class TestResultRetention(BaseTestCase):
    def setUp(self):
        super(TestResultRetention, self).setUp()
        self.clock = ManualClock()
        self.patcher = mock.patch('time.time', self.clock)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        super(TestResultRetention, self).tearDown()

    def test_handle_and_storage_between_attempts(self):
        calls = []

        @self.huey.task(retries=2, result_ttl=10)
        def flaky():
            calls.append(1)
            if len(calls) < 3:
                raise ValueError('attempt %d' % len(calls))
            return 'ok-3'

        r = flaky()

        # First attempt fails; error is retained for the attempt's window.
        self.assertTrue(self.execute_next() is None)
        # The direct storage still holds the serialized attempt (retention
        # metadata included) before it is read through the API.
        self.assertTrue(self.huey.storage.peek_data(r.id) is not EmptyData)
        err = self.trap_exception(lambda: self.huey.result(r.id, preserve=True),
                                  TaskException)
        self.assertEqual(err.metadata['error'], "ValueError('attempt 1')")
        # The handle caches and serves the same attempt.
        self.assertEqual(self.trap_exception(r.get).metadata['error'],
                         "ValueError('attempt 1')")

        # Advance past the first attempt's retention.
        self.clock.advance(11)
        # The first attempt has expired in storage...
        self.assertTrue(self.huey.storage.peek_data(r.id) is EmptyData)
        # ...and the handle refuses to replay its cached copy.
        self.assertTrue(r._get(preserve=True) is EmptyData)
        self.assertTrue(r.get(preserve=True) is None)
        self.assertTrue(self.huey.result(r.id, preserve=True) is None)

        # A second attempt fails too; it is stored under a fresh window.
        self.assertTrue(self.execute_next() is None)
        self.assertTrue(self.huey.storage.peek_data(r.id) is not EmptyData)
        self.assertEqual(self.trap_exception(r.get).metadata['error'],
                         "ValueError('attempt 2')")

        # Let the second attempt's window elapse too, then run the final
        # attempt: the handle must read the new success, not the stale error.
        self.clock.advance(11)
        self.assertTrue(r._get(preserve=True) is EmptyData)
        self.assertEqual(self.execute_next(), 'ok-3')
        self.assertEqual(r.get(), 'ok-3')
        self.assertTrue(r.is_ready())

        # After the attempt's own window, the handle is empty again even
        # though it had a local copy of the success value.
        self.clock.advance(11)
        self.assertTrue(r._get(preserve=True) is EmptyData)
        self.assertTrue(r.get(preserve=True) is None)
        self.assertTrue(self.huey.storage.peek_data(r.id) is EmptyData)

    def test_retry_success_readable_after_old_attempt_expiry(self):
        calls = []

        @self.huey.task(retries=1, result_ttl=5)
        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise ValueError('first attempt')
            return 'ok-%d' % len(calls)

        r = flaky()
        self.execute_next()
        self.trap_exception(r.get, TaskException)

        self.clock.advance(6)
        self.assertEqual(self.execute_next(), 'ok-2')
        # The direct storage reports the newest attempt.
        self.assertEqual(self.huey.result(r.id, preserve=True), 'ok-2')
        # The cached error expires with its attempt, so a reset handle (or a
        # subsequent read) observes the newly-approved success.
        r.reset()
        self.assertEqual(r.get(), 'ok-2')

    def test_handle_cached_value_expires(self):
        @self.huey.task(result_ttl=3)
        def task_a():
            return 42

        r = task_a()
        self.assertEqual(self.execute_next(), 42)
        self.assertEqual(r.get(), 42)  # Cached by the handle.
        self.clock.advance(4)
        self.assertTrue(r._get(preserve=True) is EmptyData)
        self.assertTrue(r.is_ready() is False)

    def test_result_entry_ttl_validation(self):
        with self.assertRaises(ValueError):
            self.huey.task(result_ttl=-1)
        with self.assertRaises(ValueError):
            self.huey.task(result_ttl='soon')
        with self.assertRaises(ValueError):
            self.huey.task(result_ttl=True)

        @self.huey.task()
        def task_a():
            return 1

        with self.assertRaises(ValueError):
            task_a.s(result_ttl=-5)
        self.assertEqual(task_a.s(result_ttl=5).result_ttl, 5.0)
        self.assertEqual(task_a.s(result_ttl=datetime.timedelta(
            seconds=2.5)).result_ttl, 2.5)

    def test_task_result_ttl_roundtrip(self):
        @self.huey.task(result_ttl=7)
        def task_a(n):
            return n

        task = task_a.s(3, result_ttl=9)
        message = self.huey._registry.create_message(task)
        restored = self.huey._registry.create_task(message)
        self.assertEqual(restored.result_ttl, 9)

        # The per-task default is used when no override is supplied.
        self.assertEqual(task_a.s(3).result_ttl, 7)

    def test_result_read_override_does_not_consume(self):
        @self.huey.task(result_ttl=10)
        def task_a():
            return 'value'

        r = task_a()
        self.execute_next()
        # Reading through the entry point with an explicit retention accepts
        # the value without deleting it.
        self.assertEqual(self.huey.result(r.id, result_ttl=5), 'value')
        self.assertEqual(self.huey.result(r.id, result_ttl=5), 'value')

        self.clock.advance(6)
        # The entry is older than the caller's window.
        self.assertTrue(self.huey.result(r.id, result_ttl=5) is None)
        # But it is not older than its own retention yet.
        self.assertEqual(self.huey.result(r.id), 'value')

    def test_no_reset_needed_when_error_expired(self):
        calls = []

        @self.huey.task(retries=1, result_ttl=5)
        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise ValueError('first attempt')
            return 'ok'

        r = flaky()
        self.execute_next()
        self.trap_exception(r.get, TaskException)
        # The handle cached the error.
        self.trap_exception(r.get, TaskException)

        # Advance past the cached error's retention, then let the retry run.
        self.clock.advance(6)
        self.assertTrue(r._get(preserve=True) is EmptyData)
        self.assertEqual(self.execute_next(), 'ok')
        # No reset() call: the expired cache was discarded and the new
        # attempt is read in its place.
        self.assertEqual(r.get(), 'ok')

    def test_expired_entry_never_deserialized_by_result_api(self):
        @self.huey.task(result_ttl=1)
        def task_a():
            return 'value'

        r = task_a()
        self.execute_next()
        self.clock.advance(2)
        self.assertTrue(self.huey.result(r.id, preserve=True) is None)
        self.assertTrue(r.get(preserve=True) is None)
        # The memory storage physically removes the expired attempt.
        self.assertTrue(self.huey.storage.peek_data(r.id) is EmptyData)


if __name__ == '__main__':
    unittest.main()
