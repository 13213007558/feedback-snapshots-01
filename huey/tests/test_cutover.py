import datetime
import time

from huey.api import MemoryHuey
from huey.contrib.cutover import (
    IdempotentHuey,
    MigrationReport,
    RedisCutover,
    STATE_CLAIMED,
    STATE_COMPLETED,
    STATE_ERROR,
    STATE_EXPIRED,
    STATE_REVOKED,
    StorageMigrator,
    TaskState,
    CutoverError,
    classify_task,
)
from huey.tests.base import BaseTestCase


class CutoverTestCase(BaseTestCase):
    def get_huey(self):
        return MemoryHuey('cutover-src', utc=False)

    def _pair(self):
        # Two independent brokers; the destination gets the idempotent ledger.
        source = MemoryHuey('app', utc=False)
        destination = IdempotentHuey('app', utc=False)
        return source, destination

    def _register(self, source, destination):
        outputs = []

        @source.task(name='image', expires=3600)
        def image_job(n):
            outputs.append(('image', n))
            return n

        @source.task(name='notify', priority=10)
        def notify(n):
            outputs.append(('notify', n))
            return n

        @destination.task(name='image', expires=3600)
        def image_job_dst(n):
            outputs.append(('image-dst', n))
            return n

        @destination.task(name='notify', priority=10)
        def notify_dst(n):
            outputs.append(('notify-dst', n))
            return n

        return image_job, notify, outputs

    # -- classification ---------------------------------------------------

    def test_classify_healthy(self):
        source, _ = self._pair()
        image_job, _, _ = self._register(source, IdempotentHuey('x', utc=False))
        task = source.dequeue if False else None
        r = image_job(1)
        queued = source.pending()[0]
        state, _ = classify_task(queued, datetime.datetime.now(), source)
        self.assertIsNone(state)

    def test_classify_expired(self):
        source, _ = self._pair()
        image_job, _, _ = self._register(source, IdempotentHuey('x', utc=False))
        image_job(1)
        time.sleep(0.02)
        queued = source.pending()[0]
        # Force an already-resolved expiry in the past.
        queued.expires_resolved = datetime.datetime.now() - datetime.timedelta(1)
        state, reason = classify_task(queued, datetime.datetime.now(), source)
        self.assertEqual(state, STATE_EXPIRED)

    def test_classify_revoked_beats_expired(self):
        source, _ = self._pair()
        image_job, _, _ = self._register(source, IdempotentHuey('x', utc=False))
        r = image_job(1)
        queued = source.pending()[0]
        queued.expires_resolved = datetime.datetime.now() - datetime.timedelta(1)
        source.revoke_by_id(r.id)
        state, _ = classify_task(queued, datetime.datetime.now(), source)
        self.assertEqual(state, STATE_REVOKED)

    # -- migration --------------------------------------------------------

    def test_migration_filters_expired_and_revoked(self):
        source, destination = self._pair()
        image_job, notify, outputs = self._register(source, destination)

        r_exp = image_job(1)
        r_rev = image_job(2)
        r_note = notify(99)
        source.revoke_by_id(r_rev.id)
        # Make image(1) expired while the notification stays healthy. Re-enqueue
        # re-resolves expiry, so set a negative relative expiry that resolves to
        # the past regardless.
        pending = {t.id: t for t in source.pending()}
        pending[r_exp.id].expires = -1
        pending[r_exp.id].expires_resolved = (
            datetime.datetime.now() - datetime.timedelta(seconds=1))
        # Re-serialize the mutated task back onto the source queue.
        source.storage.flush_queue()
        for task in pending.values():
            source.enqueue(task)

        report = StorageMigrator(source, destination).migrate()
        self.assertEqual(report.migrated, 1)
        self.assertEqual(report.expired, 1)
        self.assertEqual(report.revoked, 1)
        self.assertEqual(source.storage.queue_size(), 0)

        self.assertEqual(
            destination.ledger_get(r_exp.id)['state'], STATE_EXPIRED)
        self.assertEqual(
            destination.ledger_get(r_rev.id)['state'], STATE_REVOKED)

        # Only the healthy notification remains executable.
        task = destination.dequeue()
        self.assertEqual(task.name, 'notify')
        self.assertEqual(destination.execute(task), 99)

    def test_migration_preserves_priority_ordering(self):
        source, destination = self._pair()
        image_job, notify, _ = self._register(source, destination)
        # Several low-priority images enqueued before an urgent notification.
        image_job(1)
        image_job(2)
        urgent = notify(7)
        image_job(3)

        StorageMigrator(source, destination).migrate()
        # The high-priority notification must jump ahead of every image job.
        first = destination.dequeue()
        self.assertEqual(first.name, 'notify')
        self.assertEqual(first.priority, 10)
        names = [first.name] + [destination.dequeue().name for _ in range(3)]
        self.assertEqual(names.count('image'), 3)

    def test_migration_carries_revocation_flags(self):
        source, destination = self._pair()
        image_job, notify, _ = self._register(source, destination)
        r = notify(5)
        # A revocation flag present in the source result store must survive the
        # move even though the underlying task is otherwise healthy.
        source.revoke_by_id(r.id)
        StorageMigrator(source, destination).migrate()
        # The flagged task was terminalized as revoked; the raw r:<id> flag was
        # also copied across so the destination broker keeps the recall.
        self.assertIn(r.revoke_id, destination.storage.result_items())
        self.assertEqual(
            destination.ledger_get(r.id)['state'], STATE_REVOKED)

    def test_migration_moves_scheduled_tasks(self):
        source, destination = self._pair()
        image_job, _, _ = self._register(source, destination)
        future = datetime.datetime.now() + datetime.timedelta(hours=1)
        task = image_job.s((8,), eta=future)
        # Place it directly in the schedule store (not the ready queue).
        source.add_schedule(task)
        self.assertEqual(source.storage.schedule_size(), 1)
        report = StorageMigrator(source, destination).migrate()
        self.assertEqual(report.scheduled, 1)
        self.assertEqual(destination.storage.schedule_size(), 1)
        self.assertEqual(source.storage.schedule_size(), 0)

    def test_migration_is_idempotent_when_rerun(self):
        source, destination = self._pair()
        image_job, notify, _ = self._register(source, destination)
        notify(1)
        notify(2)
        migrator = StorageMigrator(source, destination)
        first = migrator.migrate()
        self.assertEqual(first.migrated, 2)
        # A second run finds an empty source queue and duplicates nothing.
        second = StorageMigrator(source, destination).migrate()
        self.assertEqual(second.migrated, 0)
        self.assertEqual(destination.storage.queue_size(), 2)

    # -- idempotency / terminal state ------------------------------------

    def test_task_executes_at_most_once(self):
        destination = IdempotentHuey('idem', utc=False)
        ran = []

        @destination.task(name='work')
        def work(n):
            ran.append(n)
            return n * 2

        work(4)
        task = destination.dequeue()
        self.assertEqual(destination.execute(task), 8)
        # Redelivery of the same message cannot produce output again.
        self.assertIsNone(destination.execute(task))
        self.assertEqual(ran, [4])
        self.assertEqual(
            destination.ledger_get(task.id)['state'], STATE_COMPLETED)

    def test_claim_blocks_duplicate_execution(self):
        destination = IdempotentHuey('claim', utc=False)

        @destination.task(name='work')
        def work():
            return 1

        work()
        task = destination.dequeue()
        self.assertTrue(destination.claim(task))
        self.assertFalse(destination.claim(task))
        self.assertEqual(
            destination.ledger_get(task.id)['state'], STATE_CLAIMED)

    def test_expired_at_execution_gets_terminal_state(self):
        destination = IdempotentHuey('exp', utc=False)

        @destination.task(name='image', expires=3600)
        def image_job():
            return 'should-not-run'

        image_job()
        task = destination.dequeue()
        task.expires_resolved = (
            datetime.datetime.now() - datetime.timedelta(seconds=1))
        self.assertIsNone(destination.execute(task))
        self.assertEqual(
            destination.ledger_get(task.id)['state'], STATE_EXPIRED)

    def test_settle_in_flight_terminalizes_claimed(self):
        destination = IdempotentHuey('settle', utc=False)

        @destination.task(name='work')
        def work():
            return 1

        work()
        task = destination.dequeue()
        self.assertTrue(destination.claim(task))
        destination._tasks_in_flight.add(task)
        settled = destination.settle_in_flight()
        self.assertEqual(settled, [task.id])
        entry = destination.ledger_get(task.id)
        self.assertIn(entry['state'], (STATE_ERROR,))
        self.assertTrue(TaskState(task.id, entry['state'], '').terminal)

    def test_error_is_recorded_as_terminal(self):
        destination = IdempotentHuey('err', utc=False)

        @destination.task(name='boom')
        def boom():
            raise RuntimeError('kaboom')

        boom()
        task = destination.dequeue()
        # The base executor swallows the exception and surfaces it via a signal;
        # the idempotent layer must still mark the id as terminally errored.
        destination.execute(task)
        self.assertEqual(
            destination.ledger_get(task.id)['state'], STATE_ERROR)

    # -- orchestrator -----------------------------------------------------

    def test_cutover_requires_pause_before_migrate(self):
        source, destination = self._pair()
        cutover = RedisCutover(source, destination)
        with self.assertRaises(CutoverError):
            cutover.migrate()

    def test_cutover_requires_migrate_before_switch(self):
        source, destination = self._pair()
        cutover = RedisCutover(source, destination)
        with self.assertRaises(CutoverError):
            cutover.switch_producers()

    def test_cutover_full_cycle_and_verify(self):
        source, destination = self._pair()
        image_job, notify, _ = self._register(source, destination)
        image_job(1)
        urgent = notify(3)

        cutover = RedisCutover(source, destination)
        cutover.pause_producers()
        report = cutover.migrate()
        cutover.switch_producers()
        self.assertIsInstance(report, MigrationReport)
        self.assertTrue(cutover.verify())

    def test_verify_detects_leftover_queue(self):
        source, destination = self._pair()
        image_job, notify, _ = self._register(source, destination)
        notify(1)
        cutover = RedisCutover(source, destination)
        cutover.pause_producers()
        cutover.migrate()
        # Re-inject a stray message to simulate an unknown/leftover id.
        notify(2)
        with self.assertRaises(CutoverError):
            cutover.verify()


# ---------------------------------------------------------------------------
# Redis-backed tests. They use two *independent* fake Redis servers so the real
# PriorityRedisStorage code paths (sorted-set priority, blocking-pop toggling,
# hash counters, result/revocation hash) are exercised without needing a live
# server. They are skipped when neither fakeredis nor a reachable redis exists.
# ---------------------------------------------------------------------------
try:
    import fakeredis
    _HAS_FAKEREDIS = True
except ImportError:  # pragma: no cover
    _HAS_FAKEREDIS = False

import unittest

from huey.contrib.cutover import IdempotentPriorityRedisHuey


@unittest.skipUnless(_HAS_FAKEREDIS, 'requires fakeredis')
class RedisCutoverTestCase(unittest.TestCase):
    def _broker(self, name):
        server = fakeredis.FakeRedis(decode_responses=False)
        huey = IdempotentPriorityRedisHuey(
            name, connection_pool=server.connection_pool)
        return huey, server

    def setUp(self):
        self.old, self.old_server = self._broker('app')
        self.new, self.new_server = self._broker('app')

        @self.old.task(name='image', expires=3600)
        def image_job(n):
            return n

        @self.old.task(name='notify', priority=10)
        def notify(n):
            return n

        @self.new.task(name='image', expires=3600)
        def image_job_dst(n):
            return n

        @self.new.task(name='notify', priority=10)
        def notify_dst(n):
            return n

        self.image_job = image_job
        self.notify = notify

    def _expire(self, result):
        pending = {t.id: t for t in self.old.pending()}
        task = pending[result.id]
        task.expires = -1
        task.expires_resolved = (
            datetime.datetime.now() - datetime.timedelta(seconds=1))
        self.old.storage.flush_queue()
        for t in pending.values():
            self.old.enqueue(t)

    def test_redis_priority_order_preserved(self):
        self.image_job(1)
        self.image_job(2)
        self.notify(9)
        StorageMigrator(self.old, self.new).migrate()
        first = self.new.dequeue()
        self.assertEqual(first.name, 'notify')
        self.assertEqual(first.priority, 10)

    def test_redis_cutover_filters_and_terminalizes(self):
        r_exp = self.image_job(1)
        r_rev = self.image_job(2)
        r_note = self.notify(3)
        self.old.revoke_by_id(r_rev.id)
        self._expire(r_exp)

        cutover = RedisCutover(self.old, self.new)
        cutover.pause_producers()
        report = cutover.migrate()
        cutover.switch_producers()

        self.assertEqual(report.migrated, 1)
        self.assertEqual(report.expired, 1)
        self.assertEqual(report.revoked, 1)
        self.assertEqual(
            self.new.ledger_get(r_exp.id)['state'], STATE_EXPIRED)
        self.assertEqual(
            self.new.ledger_get(r_rev.id)['state'], STATE_REVOKED)
        self.assertTrue(cutover.verify())

    def test_redis_counters_migrated(self):
        self.old.storage.incr('rate:a', 5)
        self.old.storage.incr('rate:b', 2)
        self.notify(1)
        cutover = RedisCutover(self.old, self.new)
        cutover.pause_producers()
        result = cutover.migrate()
        self.assertEqual(result.counters, 2)
        self.assertEqual(
            int(self.new_server.hget(self.new.storage.counter_key,
                                      'rate:a')),
            5)

    def test_redis_idempotent_execution(self):
        self.notify(7)
        StorageMigrator(self.old, self.new).migrate()
        task = self.new.dequeue()
        self.assertEqual(self.new.execute(task), 7)
        # Redelivery of the same id is suppressed by the durable ledger.
        self.assertIsNone(self.new.execute(task))
        self.assertEqual(
            self.new.ledger_get(task.id)['state'], STATE_COMPLETED)

    def test_redis_blocking_flag_restored_after_drain(self):
        self.assertTrue(self.old.storage.blocking)
        self.notify(1)
        StorageMigrator(self.old, self.new).migrate()
        # The migrator flips blocking off temporarily but must restore it.
        self.assertTrue(self.old.storage.blocking)
        self.assertEqual(self.old.storage.queue_size(), 0)
