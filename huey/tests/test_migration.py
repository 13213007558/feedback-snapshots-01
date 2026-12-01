"""
Regression coverage for the serialization-format compatibility migration.

The rollout scenario (see task FB-20261202-WORK-57029):

* Producers switch to the versioned ``VersionedSerializer`` (format v2) first;
  workers are upgraded in batches, so a legacy-profile worker (bare
  ``Serializer``, reads only format v1) coexists with the new worker on the
  same storage.
* The shared ``MemoryStorage`` holds old-format (v1) immediate tasks, due
  scheduled tasks and delayed retries. One retry is re-scheduled by an
  upgraded worker with an ETA past the legacy last-read deadline; the retry
  write migrates it to v2.
* The tests drive real ``Worker.loop()`` / ``Scheduler.loop()`` calls with a
  controllable clock and assert outcomes via actual execution counts and the
  raw storage state, including the recoverable-record ledger.
"""

import datetime
import threading
import time
import unittest

from huey.compat import FORMAT_ENVELOPE
from huey.compat import FORMAT_LEGACY
from huey.compat import REASON_DESERIALIZE_ERROR
from huey.compat import REASON_LEGACY_EXPIRED
from huey.compat import REASON_UNSUPPORTED_VERSION
from huey.compat import MigrationPolicy
from huey.consumer import Scheduler
from huey.consumer import Worker
from huey.exceptions import UnsupportedSerializerVersion
from huey.api import Huey
from huey.serializer import Serializer
from huey.serializer import VersionedSerializer
from huey.serializer import is_envelope
from huey.serializer import pack_envelope
from huey.serializer import peek_envelope_version
from huey.storage import MemoryStorage


# Fixed controlled timeline (naive datetimes, matching Huey(utc=False)).
T0 = datetime.datetime(2026, 6, 1, 12, 0, 0)
DEADLINE = T0 + datetime.timedelta(seconds=1800)   # Legacy v1 last-read deadline.
T_WINDOW = T0 + datetime.timedelta(seconds=1000)  # Still inside compatibility.
T_EXPIRED = T0 + datetime.timedelta(seconds=2000) # Past the legacy deadline.
RETRY_DELAY = 3600                                # Retry ETA crosses the deadline.
T_LATE = T0 + datetime.timedelta(seconds=RETRY_DELAY + 1)


# Module-level task functions so the generated task classes have identical
# registry identifiers on both the new and legacy Huey profiles.
CALLS = []
ATTEMPTS = {}


def migration_echo(label):
    CALLS.append(('echo', label))
    return 'echo:%s' % label


def migration_flaky(label):
    ATTEMPTS[label] = ATTEMPTS.get(label, 0) + 1
    CALLS.append(('attempt', label, ATTEMPTS[label]))
    if ATTEMPTS[label] == 1:
        raise ValueError('transient failure: %s' % label)
    return 'recovered:%s:%d' % (label, ATTEMPTS[label])


def migration_never(label):
    CALLS.append(('never', label))
    return label


def migration_new_only(label):
    CALLS.append(('new-only', label))
    return 'new-ok:%s' % label


class FakeClock(object):
    def __init__(self, value=T0):
        self.value = value

    def __call__(self):
        return self.value

    def set(self, value):
        self.value = value


class ManualScheduler(Scheduler):
    """Scheduler that does not block on its polling interval in tests."""
    def sleep_for_interval(self, start_ts, nseconds):
        return


class MigrationWorld(object):
    """
    One shared MemoryStorage + controllable clock, with a new worker profile
    (VersionedSerializer + full policy) and a legacy worker profile (bare
    Serializer + v1-only reader policy) interleaved against the same store.
    """
    name = 'migration-regression'

    def __init__(self):
        CALLS.clear()
        ATTEMPTS.clear()
        self.clock = FakeClock(T0)
        self.storage = MemoryStorage(self.name)

        self.new_policy = MigrationPolicy(
            current_version=FORMAT_ENVELOPE,
            supported_versions=(FORMAT_LEGACY, FORMAT_ENVELOPE),
            legacy_read_deadlines={FORMAT_LEGACY: DEADLINE},
            clock=self.clock)
        self.old_policy = MigrationPolicy(
            current_version=FORMAT_LEGACY,
            supported_versions=(FORMAT_LEGACY,),
            legacy_read_deadlines={FORMAT_LEGACY: DEADLINE},
            clock=self.clock)

        self.new_huey = Huey(
            name=self.name, storage_class=MemoryStorage,
            serializer=VersionedSerializer(), format_policy=self.new_policy,
            results=True, utc=False)
        self.new_huey.storage = self.storage

        self.old_huey = Huey(
            name=self.name, storage_class=MemoryStorage,
            serializer=Serializer(), format_policy=self.old_policy,
            results=False, utc=False)
        self.old_huey.storage = self.storage

        # Register the same logical tasks under both profiles. The registry
        # keys are the module-qualified function names and match.
        self.new_echo = self.new_huey.task()(migration_echo)
        self.old_echo = self.old_huey.task()(migration_echo)
        self.new_flaky = self.new_huey.task(
            retries=1, retry_delay=RETRY_DELAY)(migration_flaky)
        self.old_flaky = self.old_huey.task(
            retries=1, retry_delay=RETRY_DELAY)(migration_flaky)
        self.new_never = self.new_huey.task()(migration_never)
        self.old_never = self.old_huey.task()(migration_never)
        self.new_only = self.new_huey.task()(migration_new_only)

        self.stop_flag = threading.Event()
        self.new_worker = Worker(self.new_huey, self.stop_flag,
                                 0.0, 0.0, 1.0)
        self.old_worker = Worker(self.old_huey, self.stop_flag,
                                 0.0, 0.0, 1.0)
        self.scheduler = ManualScheduler(self.new_huey, self.stop_flag, 1, False)
        # Keep the scheduler's monotonic bookkeeping far in the future so its
        # loop does not take the "skipping iteration" branch.
        self.scheduler._next_loop = time.monotonic() + 10 ** 6

    def run_new_worker(self, now):
        self.new_worker.loop(now)

    def run_old_worker(self, now):
        self.old_worker.loop(now)

    def run_scheduler(self, now):
        self.scheduler.loop(now)

    def seed_legacy_queue(self, task):
        raw = self.old_huey.serialize_task(task)
        assert not is_envelope(raw)
        self.storage.enqueue(raw)
        return raw

    def seed_legacy_schedule(self, task, eta):
        raw = self.old_huey.serialize_task(task)
        assert not is_envelope(raw)
        self.storage.add_to_schedule(raw, eta)
        return raw


class TestEnvelopeMigrationCodec(unittest.TestCase):
    def test_versioned_serializer_roundtrip_and_legacy_fallback(self):
        versioned = VersionedSerializer()
        for item in (None, 0, 1, 'k', b'a' * 64, ['x', 'y'],
                     {'k': 'v'}, (1, 2, 3)):
            framed = versioned.serialize(item)
            self.assertTrue(is_envelope(framed))
            self.assertEqual(peek_envelope_version(framed), FORMAT_ENVELOPE)
            self.assertEqual(versioned.deserialize_any(framed), item)

            legacy = Serializer().serialize(item)
            self.assertFalse(is_envelope(legacy))
            self.assertEqual(versioned.deserialize_any(legacy), item)

    def test_compressed_envelope_keeps_detectable_magic(self):
        versioned = VersionedSerializer(compression=True)
        item = {'payload': b'abcdefgh' * 200}
        framed = versioned.serialize(item)
        # The magic is the outermost framing, so format detection works even
        # though the inner payload is gzip-compressed.
        self.assertTrue(is_envelope(framed))
        self.assertEqual(versioned.deserialize(framed), item)

    def test_legacy_codec_rejects_new_envelope(self):
        framed = VersionedSerializer().serialize({'task': True})
        # This is exactly what a not-yet-updated worker's bare Serializer does
        # when handed a new-format record.
        with self.assertRaises(Exception):
            Serializer().deserialize(framed)

        future = pack_envelope(99, Serializer().serialize({'x': 1}))
        with self.assertRaises(UnsupportedSerializerVersion):
            VersionedSerializer().deserialize(future)

    def test_policy_readability_matrix(self):
        clock = FakeClock(T0)
        policy = MigrationPolicy(
            supported_versions=(FORMAT_LEGACY, FORMAT_ENVELOPE),
            legacy_read_deadlines={FORMAT_LEGACY: DEADLINE}, clock=clock)

        legacy_raw = Serializer().serialize(('message',))
        envelope_raw = VersionedSerializer().serialize(('message',))

        self.assertEqual(policy.classify(legacy_raw, T0).state,
                         'legacy_readable')
        self.assertTrue(policy.legacy_within_window(T0))
        self.assertEqual(policy.classify(legacy_raw, T_EXPIRED).state,
                         'legacy_expired')
        self.assertFalse(policy.legacy_within_window(T_EXPIRED))
        self.assertEqual(policy.classify(envelope_raw, T_LATE).state,
                         'current')

        legacy_only = MigrationPolicy(
            supported_versions=(FORMAT_LEGACY,), clock=clock)
        self.assertEqual(legacy_only.classify(envelope_raw, T0).state,
                         'unsupported_version')

        report = {entry['version']: entry
                  for entry in policy.reader_report(T_LATE)}
        self.assertFalse(report[FORMAT_LEGACY]['readable'])
        self.assertFalse(report[FORMAT_LEGACY]['within_compatibility_window'])
        self.assertTrue(report[FORMAT_ENVELOPE]['readable'])


class TestMigrationRolloutRegression(unittest.TestCase):
    def setUp(self):
        self.world = MigrationWorld()
        self.w = self.world

    def test_compatible_legacy_tasks_delivered_on_all_lanes(self):
        w = self.w

        # 1) Old-format immediate task (legacy producer -> queue).
        immediate = w.old_echo.s('immediate-old')
        w.seed_legacy_queue(immediate)

        # 2) Old-format due task (legacy producer -> schedule).
        due_eta = T0 - datetime.timedelta(seconds=10)
        due = w.old_echo.s('due-old', eta=due_eta)
        w.seed_legacy_schedule(due, due_eta)

        # 3) Old-format retry: first attempt fails; the retry delay crosses
        #    the legacy last-read deadline.
        crossing = w.old_flaky.s('cross-deadline')
        w.seed_legacy_queue(crossing)

        # The old worker claims and executes the v1 immediate task.
        w.run_old_worker(T0)
        self.assertIn(('echo', 'immediate-old'), CALLS)

        # The new worker claims the failing v1 task. Its re-scheduled retry
        # is written through the new serializer -> migrated to v2.
        w.run_new_worker(T0)
        self.assertEqual(ATTEMPTS['cross-deadline'], 1)
        migrated_retry = [data for data in w.storage.scheduled_items()
                          if is_envelope(data)]
        self.assertEqual(len(migrated_retry), 1)
        self.assertEqual(peek_envelope_version(migrated_retry[0]),
                         FORMAT_ENVELOPE)

        # The scheduler relays the due v1 task; enqueue re-serializes it as
        # v2 (migration at scheduled-task relay), then the new worker runs it.
        w.run_scheduler(T0)
        self.assertTrue(any(is_envelope(data)
                            for data in w.storage.enqueued_items()))
        w.run_new_worker(T0)
        self.assertIn(('echo', 'due-old'), CALLS)

        # Time passes beyond the legacy deadline and the retry ETA. The
        # migrated v2 retry is unaffected by the v1 sunset and succeeds.
        w.clock.set(T_LATE)
        w.run_scheduler(T_LATE)
        w.run_new_worker(T_LATE)

        self.assertEqual(ATTEMPTS['cross-deadline'], 2)
        self.assertIn(('attempt', 'cross-deadline', 2), CALLS)
        self.assertEqual(w.new_huey.result(crossing.id),
                         'recovered:cross-deadline:2')

        # Reconciliation: all three lanes drained, no lost/quarantined records.
        self.assertEqual(w.storage.queue_size(), 0)
        self.assertEqual(w.storage.schedule_size(), 0)
        self.assertEqual(w.new_huey.recoverable_count(), 0)
        self.assertEqual(w.old_huey.recoverable_count(), 0)
        executions = [entry for entry in CALLS if entry[0] in ('echo', 'attempt')]
        self.assertEqual(len(executions), 4)

    def test_expired_legacy_records_remain_in_store(self):
        w = self.w

        expired_queue = w.old_never.s('expired-queue')
        raw_queue = w.seed_legacy_queue(expired_queue)

        expired_schedule_eta = T0 + datetime.timedelta(seconds=1900)
        expired_schedule = w.old_never.s(
            'expired-schedule', eta=expired_schedule_eta)
        raw_schedule = w.seed_legacy_schedule(
            expired_schedule, expired_schedule_eta)

        # A legacy retry that was never migrated and whose ETA now crosses
        # the deadline.
        stale_eta = T0 + datetime.timedelta(seconds=RETRY_DELAY)
        stale_retry = w.old_flaky.s('stale-retry', eta=stale_eta)
        raw_stale = w.seed_legacy_schedule(stale_retry, stale_eta)

        # Advance past the deadline and run the new worker + scheduler once.
        w.clock.set(T_LATE)
        w.run_new_worker(T_LATE)
        w.run_scheduler(T_LATE)

        # No task body executed (the flaky retry never even got an attempt).
        self.assertEqual(CALLS, [])
        self.assertEqual(ATTEMPTS, {})

        # The expired raw records are still in their lanes, byte-for-byte.
        self.assertEqual(w.storage.queue_size(), 1)
        self.assertEqual(w.storage.enqueued_items(), [raw_queue])
        self.assertEqual(w.storage.schedule_size(), 2)
        self.assertEqual(w.storage.scheduled_items(),
                         [raw_schedule, raw_stale])

        status = w.new_huey.migration_status(T_LATE)
        formats = {entry['version']: entry for entry in status['formats']}
        self.assertFalse(formats[FORMAT_LEGACY]['readable'])
        self.assertTrue(formats[FORMAT_ENVELOPE]['readable'])
        # Ops distinction: these are unclaimed lane records classified as
        # expired legacy, not claimed-and-failed recovery entries.
        self.assertEqual(status['unclaimed']['queue_states'],
                         {'legacy_expired': 1})
        self.assertEqual(status['unclaimed']['schedule_states'],
                         {'legacy_expired': 2})
        self.assertEqual(w.new_huey.recoverable_count(), 0)
        retained = [event for event in status['audit']
                    if event['action'] == 'retained_expired']
        self.assertEqual(len(retained), 3)
        self.assertTrue(all(event['reason'] == REASON_LEGACY_EXPIRED
                           for event in retained))

    def test_legacy_worker_unsupported_new_task_is_preserved(self):
        w = self.w

        # New producer writes a v2 envelope task.
        w.new_only('new-format-job')
        raw_new = w.storage.enqueued_items()[0]
        self.assertTrue(is_envelope(raw_new))
        self.assertEqual(peek_envelope_version(raw_new), FORMAT_ENVELOPE)

        # The legacy worker profile only supports v1; the claim gate rejects
        # the v2 record and preserves the exact raw bytes in the ledger.
        w.run_old_worker(T0)
        self.assertEqual(CALLS, [])
        self.assertEqual(w.storage.queue_size(), 0)
        self.assertEqual(w.old_huey.recoverable_count(), 1)
        entry = w.old_huey.recoverable_items()[0]
        self.assertEqual(entry.reason, REASON_UNSUPPORTED_VERSION)
        self.assertEqual(entry.source, 'queue')
        self.assertEqual(entry.format_version, FORMAT_ENVELOPE)
        self.assertEqual(entry.raw, raw_new)

        # Recoverability: replay the preserved raw bytes through the new
        # worker; the task executes exactly once.
        w.old_huey.restore_recovery(entry.id, target='queue')
        self.assertEqual(w.old_huey.recoverable_count(), 0)
        w.run_new_worker(T0)
        self.assertEqual(CALLS, [('new-only', 'new-format-job')])
        self.assertEqual(w.storage.queue_size(), 0)

        # A read failure (undecodable bytes) is likewise preserved.
        corrupt = b'\x00\x01this-is-not-a-valid-huey-record'
        w.storage.enqueue(corrupt)
        w.run_new_worker(T0)
        self.assertEqual(w.new_huey.recoverable_count(), 1)
        bad_entry = w.new_huey.recoverable_items()[0]
        self.assertEqual(bad_entry.reason, REASON_DESERIALIZE_ERROR)
        self.assertEqual(bad_entry.raw, corrupt)
        self.assertEqual(w.storage.queue_size(), 0)

        # A future envelope version is an incompatibility and is preserved.
        future = pack_envelope(9, Serializer().serialize({'x': 1}))
        w.storage.enqueue(future)
        w.run_new_worker(T0)
        reasons = sorted(item.reason for item in w.new_huey.recoverable_items())
        self.assertEqual(reasons,
                         [REASON_DESERIALIZE_ERROR,
                          REASON_UNSUPPORTED_VERSION])

    def test_interleaved_rollout_final_reconciliation(self):
        w = self.w

        # ---- Seed the pre-upgrade library with mixed v1 records ----------
        imm_raw = w.seed_legacy_queue(w.old_echo.s('imm-old'))
        due_eta = T0 - datetime.timedelta(seconds=10)
        due_raw = w.seed_legacy_schedule(
            w.old_echo.s('due-old', eta=due_eta), due_eta)
        crossing = w.old_flaky.s('cross-deadline')
        w.seed_legacy_queue(crossing)
        expired_s_eta = T0 + datetime.timedelta(seconds=1900)
        exp_s_raw = w.seed_legacy_schedule(
            w.old_never.s('expired-schedule', eta=expired_s_eta),
            expired_s_eta)
        stale_eta = T0 + datetime.timedelta(seconds=RETRY_DELAY)
        stale_raw = w.seed_legacy_schedule(
            w.old_flaky.s('stale-retry', eta=stale_eta), stale_eta)

        # ---- Phase 1, T0 (window open): interleaved immediate/due/retry ---
        w.run_old_worker(T0)   # old worker delivers v1 immediate task.
        w.run_new_worker(T0)   # new worker runs v1 retry attempt 1; the
                               #   crossing retry is migrated to v2.
        w.run_scheduler(T0)    # relays the due v1 task (migration on relay).
        w.run_new_worker(T0)   # new worker executes the relayed due task.

        self.assertEqual(CALLS, [
            ('echo', 'imm-old'),
            ('attempt', 'cross-deadline', 1),
            ('echo', 'due-old'),
        ])
        self.assertEqual(len([d for d in w.storage.scheduled_items()
                              if is_envelope(d)]), 1)

        # ---- Phase 2, T_WINDOW: new producer ships v2; legacy worker and
        #      a corrupt record both hit incompatibility/read failures and
        #      the records are preserved; the v2 record is then replayed.
        w.clock.set(T_WINDOW)
        w.new_only('new-v2-job')
        raw_new_v2 = w.storage.enqueued_items()[0]
        w.run_old_worker(T_WINDOW)
        self.assertEqual(w.old_huey.recoverable_count(), 1)
        v2_entry = w.old_huey.recoverable_items()[0]
        self.assertEqual(v2_entry.raw, raw_new_v2)
        self.assertEqual(v2_entry.reason, REASON_UNSUPPORTED_VERSION)

        corrupt = b'corrupt-payload-with-no-framing'
        w.storage.enqueue(corrupt)
        w.run_new_worker(T_WINDOW)
        # The shared ledger also contains the legacy profile's preserved v2
        # entry (the new codec can decode the bare-pickled ledger record);
        # the corrupt record is the deserialize_error entry with raw bytes.
        ledger = w.new_huey.recoverable_items()
        corrupt_entries = [entry for entry in ledger
                          if entry.reason == REASON_DESERIALIZE_ERROR]
        self.assertEqual(len(corrupt_entries), 1)
        self.assertEqual(corrupt_entries[0].raw, corrupt)

        w.old_huey.restore_recovery(v2_entry.id, target='queue')
        w.run_new_worker(T_WINDOW)
        self.assertIn(('new-only', 'new-v2-job'), CALLS)

        # ---- Phase 3, T_EXPIRED: an expired v1 queue record is retained --
        w.clock.set(T_EXPIRED)
        exp_q_raw = w.seed_legacy_queue(w.old_never.s('expired-queue'))
        w.run_new_worker(T_EXPIRED)  # claimed, classified expired, restored.

        # ---- Phase 4, T_LATE: scheduler moves due records; the migrated v2
        #      retry runs to success; expired v1 schedule records stay put.
        w.clock.set(T_LATE)
        w.run_scheduler(T_LATE)
        # The queue head is the retained expired-queue record (restored with a
        # new sequence number); one pass retains it, the next claims the
        # relayed v2 retry.
        w.run_new_worker(T_LATE)
        w.run_new_worker(T_LATE)

        # ---- Final reconciliation against execution counts --------------
        self.assertEqual(ATTEMPTS, {'cross-deadline': 2})
        self.assertNotIn('stale-retry', ATTEMPTS)
        self.assertEqual([entry for entry in CALLS if entry[0] == 'never'],
                         [])
        self.assertEqual(CALLS, [
            ('echo', 'imm-old'),
            ('attempt', 'cross-deadline', 1),
            ('echo', 'due-old'),
            ('new-only', 'new-v2-job'),
            ('attempt', 'cross-deadline', 2),
        ])
        self.assertEqual(w.new_huey.result(crossing.id),
                         'recovered:cross-deadline:2')

        # Storage state: only the three expired legacy records remain, with
        # their original bytes; the corrupt record lives in the recovery
        # ledger; the v2 incompatibility entry was restored and replayed.
        self.assertEqual(w.storage.queue_size(), 1)
        self.assertEqual(w.storage.enqueued_items(), [exp_q_raw])
        self.assertEqual(w.storage.schedule_size(), 2)
        self.assertEqual(w.storage.scheduled_items(), [exp_s_raw, stale_raw])

        new_status = w.new_huey.migration_status(T_LATE)
        self.assertEqual(new_status['unclaimed']['queue_states'],
                         {'legacy_expired': 1})
        self.assertEqual(new_status['unclaimed']['schedule_states'],
                         {'legacy_expired': 2})
        self.assertEqual(new_status['recoverable_count'], 1)
        self.assertEqual(new_status['recoverable'][0]['raw'], corrupt)
        self.assertEqual(w.old_huey.recoverable_count(), 0)

        retained = [event for event in new_status['audit']
                    if event['action'] == 'retained_expired']
        self.assertEqual(len(retained), 4)
        old_actions = [(event['action'], event['reason'])
                       for event in w.old_huey._migration_audit]
        self.assertIn(('preserved', REASON_UNSUPPORTED_VERSION), old_actions)
        self.assertIn(('restored', REASON_UNSUPPORTED_VERSION), old_actions)


if __name__ == '__main__':
    unittest.main()
