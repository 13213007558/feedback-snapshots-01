import threading
from time import sleep
from unittest import mock

import pytest
from redis import Redis

from rq import Queue, SimpleWorker, Worker
from rq.exceptions import NoSuchGroupError
from rq.group import Group, GroupCutover, GroupMemberState
from rq.job import Job, JobStatus
from rq.results import Result
from rq.serializers import JSONSerializer
from rq.utils import as_text
from tests import RQTestCase
from tests.fixtures import say_hello


class TestGroup(RQTestCase):
    job_1_data = Queue.prepare_data(say_hello, job_id='job1')
    job_2_data = Queue.prepare_data(say_hello, job_id='job2')

    def test_get_jobs_uses_group_serializer(self):
        """Group.get_jobs() fetches jobs with the serializer configured on the Group.

        Regression test for https://github.com/rq/rq/issues/2594: get_jobs()
        used to call Job.fetch_many() without a serializer, so jobs enqueued
        with JSONSerializer failed to deserialize on read.
        """
        queue = Queue(connection=self.connection, serializer=JSONSerializer)
        group = Group.create(connection=self.connection, serializer=JSONSerializer)
        job_data = Queue.prepare_data(say_hello, args=('Mo',))
        jobs = group.enqueue_many(queue, [job_data])

        fetched = group.get_jobs()
        self.assertEqual(len(fetched), 1)
        self.assertEqual(fetched[0].id, jobs[0].id)
        self.assertEqual(fetched[0].func_name, 'tests.fixtures.say_hello')

    def test_create_group(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        group.enqueue_many(q, [self.job_1_data, self.job_2_data])
        assert isinstance(group, Group)
        assert len(group.get_jobs()) == 2
        q.empty()

    def test_group_cleanup_with_no_jobs(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        assert len(group.get_jobs()) == 0
        group.cleanup()
        assert len(group.get_jobs()) == 0
        q.empty()

    def test_group_repr(self):
        group = Group.create(name='foo', connection=self.connection)
        assert group.__repr__() == 'Group(id=foo)'

    def test_group_jobs(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        jobs = group.enqueue_many(q, [self.job_1_data, self.job_2_data])
        self.assertCountEqual(group.get_jobs(), jobs)
        q.empty()

    def test_fetch_group(self):
        q = Queue(connection=self.connection)
        enqueued_group = Group.create(connection=self.connection)
        enqueued_group.enqueue_many(q, [self.job_1_data, self.job_2_data])
        fetched_group = Group.fetch(enqueued_group.name, self.connection)
        self.assertCountEqual(enqueued_group.get_jobs(), fetched_group.get_jobs())
        assert len(fetched_group.get_jobs()) == 2
        q.empty()

    def test_add_jobs(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        group.enqueue_many(q, [self.job_1_data, self.job_2_data])
        job2 = group.enqueue_many(q, [self.job_1_data, self.job_2_data])[0]
        assert job2 in group.get_jobs()
        self.assertEqual(job2.group_id, group.name)
        q.empty()

    def test_jobs_added_to_group_key(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        jobs = group.enqueue_many(q, [self.job_1_data, self.job_2_data])
        job_ids = [job.id for job in group.get_jobs()]
        jobs = list({as_text(job) for job in self.connection.smembers(group.key)})
        self.assertCountEqual(jobs, job_ids)
        q.empty()

    def test_group_id_added_to_jobs(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        jobs = group.enqueue_many(q, [self.job_1_data])
        assert jobs[0].group_id == group.name
        fetched_job = Job.fetch(jobs[0].id, connection=self.connection)
        assert fetched_job.group_id == group.name

    def test_deleted_jobs_removed_from_group(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        group.enqueue_many(q, [self.job_1_data, self.job_2_data])
        job = group.get_jobs()[0]
        job.delete()
        group.cleanup()
        redis_jobs = list({as_text(job) for job in self.connection.smembers(group.key)})
        assert job.id not in redis_jobs
        assert job not in group.get_jobs()

    def test_cleanup_checks_alive_jobs_with_one_exists_call(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        group.enqueue_many(q, [self.job_1_data, self.job_2_data])
        with mock.patch.object(self.connection, 'exists', wraps=self.connection.exists) as exists:
            group.cleanup()
        exists.assert_called_once()
        self.assertEqual(len(exists.call_args.args), 2)
        self.assertEqual(len(group.get_jobs()), 2)

    def test_group_added_to_registry(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        group.enqueue_many(q, [self.job_1_data])
        redis_groups = {as_text(group) for group in self.connection.smembers('rq:groups')}
        assert group.name in redis_groups
        q.empty()

    @pytest.mark.slow
    def test_expired_jobs_removed_from_group(self):
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)
        short_lived_job = Queue.prepare_data(say_hello, result_ttl=1)
        group = Group.create(connection=self.connection)
        group.enqueue_many(q, [short_lived_job, self.job_1_data])
        w.work(burst=True, max_jobs=1)
        sleep(2)
        self.connection.delete(Group.REDIS_GROUP_CLEANING_KEY)
        w.run_maintenance_tasks()
        group.cleanup()
        assert len(group.get_jobs()) == 1
        assert self.job_1_data.job_id in [job.id for job in group.get_jobs()]
        q.empty()

    @pytest.mark.slow
    def test_empty_group_removed_from_group_list(self):
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)
        short_lived_job = Queue.prepare_data(say_hello, result_ttl=1)
        group = Group.create(connection=self.connection)
        group.enqueue_many(q, [short_lived_job])
        w.work(burst=True, max_jobs=1)
        sleep(2)
        self.connection.delete(Group.REDIS_GROUP_CLEANING_KEY)
        w.run_maintenance_tasks()
        redis_groups = {as_text(group) for group in self.connection.smembers('rq:groups')}
        assert group.name not in redis_groups

    @pytest.mark.slow
    def test_fetch_expired_group_raises_error(self):
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)
        short_lived_job = Queue.prepare_data(say_hello, result_ttl=1)
        group = Group.create(connection=self.connection)
        group.enqueue_many(q, [short_lived_job])
        w.work(burst=True, max_jobs=1)
        sleep(2)
        self.connection.delete(Group.REDIS_GROUP_CLEANING_KEY)
        w.run_maintenance_tasks()
        self.assertRaises(NoSuchGroupError, Group.fetch, group.name, group.connection)
        q.empty()

    def test_get_group_key(self):
        group = Group(name='foo', connection=self.connection)
        self.assertEqual(Group.get_key(group.name), 'rq:group:foo')

    def test_all_returns_all_groups(self):
        q = Queue(connection=self.connection)
        group1 = Group.create(name='group1', connection=self.connection)
        Group.create(name='group2', connection=self.connection)
        group1.enqueue_many(q, [self.job_1_data, self.job_2_data])
        all_groups = Group.all(self.connection)
        assert len(all_groups) == 1
        assert 'group1' in [group.name for group in all_groups]
        assert 'group2' not in [group.name for group in all_groups]

    def test_all_deletes_missing_groups(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        jobs = group.enqueue_many(q, [self.job_1_data])
        jobs[0].delete()
        assert not self.connection.exists(Group.get_key(group.name))
        assert Group.all(connection=self.connection) == []

    def test_group_lock_expires_before_next_maintenance(self):
        q = Queue(connection=self.connection)
        worker = Worker([q], connection=self.connection, maintenance_interval=30)
        worker.clean_group_registries()
        ttl = self.connection.ttl(Group.REDIS_GROUP_CLEANING_KEY)
        self.assertTrue(0 < ttl < worker.maintenance_interval)

    def test_group_lock_with_float_maintenance_interval(self):
        q = Queue(connection=self.connection)
        worker = Worker([q], connection=self.connection, maintenance_interval=30.0)
        worker.clean_group_registries()
        self.assertEqual(self.connection.ttl(Group.REDIS_GROUP_CLEANING_KEY), 29)

    def test_group_lock_with_zero_maintenance_interval(self):
        q = Queue(connection=self.connection)
        worker = Worker([q], connection=self.connection, maintenance_interval=0)
        worker.clean_group_registries()
        self.assertTrue(0 < self.connection.pttl(Group.REDIS_GROUP_CLEANING_KEY) <= 1000)

    def test_clean_group_registries_locks_across_workers(self):
        q = Queue(connection=self.connection)
        worker = Worker([q], connection=self.connection)

        def expired_group():
            group = Group.create(connection=self.connection)
            jobs = group.enqueue_many(q, [Queue.prepare_data(say_hello)])
            self.connection.delete(jobs[0].key)
            return group

        first = expired_group()
        worker.clean_group_registries()
        self.assertFalse(self.connection.sismember(Group.REDIS_GROUP_KEY, first.name))
        self.assertTrue(self.connection.exists(Group.REDIS_GROUP_CLEANING_KEY))

        second = expired_group()
        worker.clean_group_registries()
        self.assertTrue(self.connection.sismember(Group.REDIS_GROUP_KEY, second.name))

        self.connection.delete(Group.REDIS_GROUP_CLEANING_KEY)
        worker.clean_group_registries()
        self.assertFalse(self.connection.sismember(Group.REDIS_GROUP_KEY, second.name))
        q.empty()

    def test_only_one_worker_cleans_groups_per_window(self):
        q = Queue(connection=self.connection)
        workers = [Worker([q], connection=self.connection) for _ in range(20)]

        with mock.patch.object(Group, 'clean_registries') as clean:
            threads = [threading.Thread(target=w.clean_group_registries) for w in workers]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(clean.call_count, 1)

            self.connection.delete(Group.REDIS_GROUP_CLEANING_KEY)
            workers[0].clean_group_registries()
            self.assertEqual(clean.call_count, 2)

    def test_group_cleaning_key_expires(self):
        q = Queue(connection=self.connection)
        Worker([q], connection=self.connection).clean_group_registries()
        ttl = self.connection.ttl(Group.REDIS_GROUP_CLEANING_KEY)
        self.assertTrue(0 < ttl <= 899)
        q.empty()


class TestGroupLocalLedger(RQTestCase):
    """Group-scoped local numbers, verifiable enumeration and cutover sync."""

    def _second_connection(self):
        kwargs = dict(self.connection.connection_pool.connection_kwargs)
        kwargs['db'] = int(kwargs.get('db') or 0) + 1
        connection = Redis(**kwargs)
        connection.flushdb()
        self.addCleanup(connection.flushdb)
        self.addCleanup(connection.close)
        return connection

    def test_enqueue_without_local_numbers_allocates_group_sequence(self):
        q = Queue(connection=self.connection)
        group = Group.create(connection=self.connection)
        jobs = group.enqueue_many(q, [Queue.prepare_data(say_hello), Queue.prepare_data(say_hello)])
        self.assertEqual(len(jobs), 2)
        ledger = self.connection.hgetall(group.members_key)
        self.assertEqual(len(ledger), 2)
        self.assertEqual(int(self.connection.get(group.seq_key)), 2)
        audit = group.audit()
        self.assertEqual(audit.total, 2)
        self.assertEqual(audit.counts, {GroupMemberState.QUEUED.value: 2})
        q.empty()

    def test_same_local_number_in_different_groups_is_separate_member(self):
        q = Queue(connection=self.connection)
        group_a = Group.create(name='ledger-alpha', connection=self.connection)
        group_b = Group.create(name='ledger-beta', connection=self.connection)
        jobs_a = group_a.enqueue_many(
            q,
            [Queue.prepare_data(say_hello), Queue.prepare_data(say_hello)],
            local_numbers=['7', '8'],
            entry='entry-0',
        )
        jobs_b = group_b.enqueue_many(
            q,
            [Queue.prepare_data(say_hello), Queue.prepare_data(say_hello)],
            local_numbers=['7', '8'],
            entry='entry-1',
        )

        member_a = group_a.inspect_local('7')
        member_b = group_b.inspect_local('7')
        self.assertEqual(member_a.local_no, '7')
        self.assertEqual(member_b.local_no, '7')
        self.assertNotEqual(member_a.job_id, member_b.job_id)
        self.assertEqual(member_a.job_id, jobs_a[0].id)
        self.assertEqual(member_b.job_id, jobs_b[0].id)
        self.assertEqual(member_a.entry, 'entry-0')
        self.assertEqual(member_b.entry, 'entry-1')

        audit_a = group_a.audit()
        audit_b = group_b.audit()
        self.assertEqual(sum(m.local_no == '7' for m in audit_a.members), 1)
        self.assertEqual(sum(m.local_no == '7' for m in audit_b.members), 1)
        self.assertCountEqual([m.local_no for m in audit_a.members], ['7', '8'])
        self.assertCountEqual([m.local_no for m in audit_b.members], ['7', '8'])
        self.assertTrue(self.connection.hexists(group_a.members_key, '7'))
        self.assertTrue(self.connection.hexists(group_b.members_key, '7'))
        q.empty()

    def test_three_entries_share_group_with_distinct_local_bands(self):
        q = Queue(connection=self.connection)
        group = Group.create(name='three-entries', connection=self.connection)
        for entry in range(3):
            locals_ = [entry * 100 + index for index in range(1, 6)]
            group.enqueue_many(
                q,
                [Queue.prepare_data(say_hello) for _ in locals_],
                local_numbers=locals_,
                entry=f'entry-{entry}',
            )
        audit = group.audit()
        self.assertEqual(audit.total, 15)
        self.assertEqual(audit.counts.get(JobStatus.QUEUED.value), 15)
        entries = {member.entry for member in audit.members}
        self.assertEqual(entries, {'entry-0', 'entry-1', 'entry-2'})
        self.assertEqual(len({member.local_no for member in audit.members}), 15)
        q.empty()

    def test_audit_distinguishes_cleaned_result_dangling_and_never_existed(self):
        q = Queue(connection=self.connection)
        group = Group.create(name='state-kinds', connection=self.connection)
        clean_job, dangling_job, live_job = group.enqueue_many(
            q,
            [Queue.prepare_data(say_hello), Queue.prepare_data(say_hello), Queue.prepare_data(say_hello)],
            local_numbers=['cleaned', 'dangling', 'live'],
        )

        clean_job.set_status(JobStatus.FINISHED)
        Result.create(clean_job, Result.Type.SUCCESSFUL, ttl=500, return_value='done')
        Result.delete_all(clean_job)

        self.connection.delete(dangling_job.key)

        by_local = {member.local_no: member for member in group.audit().members}
        self.assertEqual(by_local['cleaned'].state, JobStatus.FINISHED.value)
        self.assertEqual(by_local['cleaned'].result_state, 'cleaned')
        self.assertEqual(by_local['dangling'].state, GroupMemberState.DANGLING.value)
        self.assertEqual(by_local['dangling'].result_state, 'none')
        self.assertEqual(by_local['live'].state, JobStatus.QUEUED.value)
        self.assertEqual(by_local['live'].result_state, 'none')

        never = group.inspect_local('never-submitted')
        self.assertEqual(never.state, GroupMemberState.NEVER_EXISTED.value)
        self.assertIsNone(never.job_id)

        problems = group.audit().problems()
        self.assertTrue(any(problem.startswith('dangling members:') for problem in problems))
        q.empty()

    def test_withdrawn_member_remains_as_tombstone(self):
        q = Queue(connection=self.connection)
        group = Group.create(name='withdraw-tombstone', connection=self.connection)
        first, second = group.enqueue_many(
            q,
            [Queue.prepare_data(say_hello), Queue.prepare_data(say_hello)],
            local_numbers=['withdraw-me', 'keep-me'],
        )

        first.delete()

        audit = group.audit()
        by_local = {member.local_no: member for member in audit.members}
        self.assertEqual(by_local['withdraw-me'].state, GroupMemberState.WITHDRAWN.value)
        self.assertTrue(by_local['withdraw-me'].withdrawn)
        self.assertEqual(by_local['keep-me'].state, JobStatus.QUEUED.value)
        self.assertNotIn(first.id, {as_text(job_id) for job_id in self.connection.smembers(group.key)})
        self.assertEqual([job.id for job in group.get_jobs()], [second.id])
        self.assertEqual(group.inspect_local('withdraw-me').state, GroupMemberState.WITHDRAWN.value)
        q.empty()

    def test_cutover_sync_copies_ledger_jobs_and_results_idempotently(self):
        new_connection = self._second_connection()
        old_queue = Queue(connection=self.connection)
        group = Group.create(name='cutover-group', connection=self.connection)
        finished_job, other_job = group.enqueue_many(
            old_queue,
            [Queue.prepare_data(say_hello), Queue.prepare_data(say_hello)],
            local_numbers=['local-1', 'local-2'],
            entry='entry-0',
        )
        finished_job.set_status(JobStatus.FINISHED)
        Result.create(finished_job, Result.Type.SUCCESSFUL, ttl=500, return_value=42)

        cutover = GroupCutover('cutover-group', self.connection, new_connection)
        report = cutover.sync(cutover.old, cutover.new)
        self.assertEqual(report.ledger_members, 2)
        self.assertEqual(report.jobs_copied, 2)
        self.assertEqual(report.results_copied, 1)
        self.assertEqual(cutover.compare(), {'old_only': [], 'new_only': [], 'mismatched': []})

        new_audit = cutover.new.audit()
        self.assertCountEqual([member.local_no for member in new_audit.members], ['local-1', 'local-2'])
        fetched = Job.fetch(finished_job.id, connection=new_connection)
        self.assertEqual(fetched.group_id, 'cutover-group')
        self.assertTrue(new_connection.exists(Result.get_key(finished_job.id)))
        self.assertEqual(cutover.new.inspect_local('local-1').result_state, 'available')

        # Withdrawal on the old side propagates as a tombstone on the new side.
        other_job.delete()
        report_after_withdrawal = cutover.sync(cutover.old, cutover.new)
        self.assertEqual(report_after_withdrawal.tombstones_propagated, 1)
        new_by_local = {member.local_no: member for member in cutover.new.audit().members}
        self.assertEqual(new_by_local['local-2'].state, GroupMemberState.WITHDRAWN.value)
        self.assertNotIn(other_job.id, {as_text(job_id) for job_id in new_connection.smembers(cutover.new.key)})

        # Re-sync is idempotent and keeps both ledgers aligned.
        second_report = cutover.sync(cutover.old, cutover.new)
        self.assertEqual(second_report.ledger_fields_written, 2)
        self.assertEqual(cutover.compare()['mismatched'], [])
        q_empty = Queue(connection=new_connection)
        q_empty.empty()
        old_queue.empty()

    def test_snapshot_is_json_serializable_evidence(self):
        q = Queue(connection=self.connection)
        group = Group.create(name='snapshot-group', connection=self.connection)
        group.enqueue_many(q, [Queue.prepare_data(say_hello)], local_numbers=['snap-1'])
        snapshot = group.snapshot()
        import json

        encoded = json.dumps(snapshot, ensure_ascii=False)
        restored = json.loads(encoded)
        self.assertEqual(restored['group'], 'snapshot-group')
        self.assertEqual(restored['members'][0]['local_no'], 'snap-1')
        self.assertEqual(restored['counts'], {JobStatus.QUEUED.value: 1})
        q.empty()
