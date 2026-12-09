import time
from multiprocessing import Process

from redis import Redis

from rq import Queue, SimpleWorker, Worker
from rq.connections import get_connection_kwargs
from rq.job import Dependency, Job, JobStatus
from rq.utils import current_timestamp
from tests import RQTestCase
from tests.fixtures import check_dependencies_are_met, div_by_zero, kill_horse, long_running_job, say_hello


class TestDependencies(RQTestCase):
    def test_allow_failure_is_persisted(self):
        """Ensure that job.allow_dependency_failures is properly set
        when providing Dependency object to depends_on."""
        dep_job = Job.create(func=say_hello, connection=self.connection)

        # default to False, maintaining current behavior
        job = Job.create(func=say_hello, connection=self.connection, depends_on=Dependency([dep_job]))
        job.save()
        Job.fetch(job.id, connection=self.connection)
        self.assertFalse(job.allow_dependency_failures)

        job = Job.create(
            func=say_hello, connection=self.connection, depends_on=Dependency([dep_job], allow_failure=True)
        )
        job.save()
        job = Job.fetch(job.id, connection=self.connection)
        self.assertTrue(job.allow_dependency_failures)

        jobs = Job.fetch_many([job.id], connection=self.connection)
        self.assertTrue(jobs[0].allow_dependency_failures)

    def test_deferred_task_not_enqueued_when_dependencies_are_not_finished(self):
        job_a = Job.create(say_hello, connection=self.connection)
        job_b = Job.create(say_hello, connection=self.connection)
        job_c = Job.create(say_hello, connection=self.connection, depends_on=[job_a, job_b])
        job_a.save()
        job_b.save()
        job_c.save()

        queue = Queue('default', connection=self.connection)
        queue.enqueue_job(job_c)
        self.assertEqual(JobStatus.DEFERRED, job_c.get_status())
        self.assertEqual(0, queue.count)

        queue.enqueue_job(job_a)
        worker = SimpleWorker([queue], connection=queue.connection)
        worker.work(burst=True)
        self.assertEqual(JobStatus.FINISHED, job_a.get_status())

        # Child job is started but should not!!!
        self.assertEqual(JobStatus.DEFERRED, job_c.get_status(refresh=True))

    def test_job_dependency(self):
        """Enqueue dependent jobs only when appropriate"""
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)

        # enqueue dependent job when parent successfully finishes
        parent_job = q.enqueue(say_hello)
        job = q.enqueue_call(say_hello, depends_on=parent_job)
        w.work(burst=True)
        job = Job.fetch(job.id, connection=self.connection)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)
        q.empty()

        # don't enqueue dependent job when parent fails
        parent_job = q.enqueue(div_by_zero)
        job = q.enqueue_call(say_hello, depends_on=parent_job)
        w.work(burst=True)
        job = Job.fetch(job.id, connection=self.connection)
        self.assertNotEqual(job.get_status(), JobStatus.FINISHED)
        q.empty()

        # don't enqueue dependent job when Dependency.allow_failure=False (the default)
        parent_job = q.enqueue(div_by_zero)
        dependency = Dependency(jobs=parent_job)
        job = q.enqueue_call(say_hello, depends_on=dependency)
        w.work(burst=True)
        job = Job.fetch(job.id, connection=self.connection)
        self.assertNotEqual(job.get_status(), JobStatus.FINISHED)

        # enqueue dependent job when Dependency.allow_failure=True
        parent_job = q.enqueue(div_by_zero)
        dependency = Dependency(jobs=parent_job, allow_failure=True)
        job = q.enqueue_call(say_hello, depends_on=dependency)

        job = Job.fetch(job.id, connection=self.connection)
        self.assertTrue(job.allow_dependency_failures)

        w.work(burst=True)
        job = Job.fetch(job.id, connection=self.connection)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)

        # When a failing job has multiple dependents, only enqueue those
        # with allow_failure=True
        parent_job = q.enqueue(div_by_zero)
        job_allow_failure = q.enqueue(say_hello, depends_on=Dependency(jobs=parent_job, allow_failure=True))
        job = q.enqueue(say_hello, depends_on=Dependency(jobs=parent_job, allow_failure=False))
        w.work(burst=True, max_jobs=1)
        self.assertEqual(parent_job.get_status(), JobStatus.FAILED)
        self.assertEqual(job_allow_failure.get_status(), JobStatus.QUEUED)
        self.assertEqual(job.get_status(), JobStatus.DEFERRED)
        q.empty()

        # only enqueue dependent job when all dependencies have finished/failed
        first_parent_job = q.enqueue(div_by_zero)
        second_parent_job = q.enqueue(say_hello)
        dependencies = Dependency(jobs=[first_parent_job, second_parent_job], allow_failure=True)
        job = q.enqueue_call(say_hello, depends_on=dependencies)
        w.work(burst=True, max_jobs=1)
        self.assertEqual(first_parent_job.get_status(), JobStatus.FAILED)
        self.assertEqual(second_parent_job.get_status(), JobStatus.QUEUED)
        self.assertEqual(job.get_status(), JobStatus.DEFERRED)

        # When second job finishes, dependent job should be queued
        w.work(burst=True, max_jobs=1)
        self.assertEqual(second_parent_job.get_status(), JobStatus.FINISHED)
        self.assertEqual(job.get_status(), JobStatus.QUEUED)
        w.work(burst=True)
        job = Job.fetch(job.id, connection=self.connection)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)

        # Test dependent is enqueued at front
        q.empty()
        parent_job = q.enqueue(say_hello)
        q.enqueue(say_hello, job_id='fake_job_id_1', depends_on=Dependency(jobs=[parent_job]))
        q.enqueue(say_hello, job_id='fake_job_id_2', depends_on=Dependency(jobs=[parent_job], enqueue_at_front=True))
        w.work(burst=True, max_jobs=1)

        self.assertEqual(q.job_ids, ['fake_job_id_2', 'fake_job_id_1'])

    def test_multiple_jobs_with_dependencies(self):
        """Enqueue dependent jobs only when appropriate"""
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)

        # Multiple jobs are enqueued with correct status
        parent_job = q.enqueue(say_hello)
        job_no_deps = Queue.prepare_data(say_hello)
        job_with_deps = Queue.prepare_data(say_hello, depends_on=parent_job)
        jobs = q.enqueue_many([job_no_deps, job_with_deps])
        self.assertEqual(jobs[0].get_status(), JobStatus.QUEUED)
        self.assertEqual(jobs[1].get_status(), JobStatus.DEFERRED)
        w.work(burst=True, max_jobs=1)
        self.assertEqual(jobs[1].get_status(), JobStatus.QUEUED)

        job_with_met_deps = Queue.prepare_data(say_hello, depends_on=parent_job)
        jobs = q.enqueue_many([job_with_met_deps])
        self.assertEqual(jobs[0].get_status(), JobStatus.QUEUED)
        q.empty()

    def test_enqueue_many_at_front_with_met_dependencies(self):
        """enqueue_many() honors at_front for jobs whose dependencies are already met, as enqueue() does"""
        q = Queue(connection=self.connection)
        parent_job = q.enqueue(say_hello)
        SimpleWorker([q], connection=q.connection).work(burst=True)
        q.enqueue(say_hello, job_id='waiting')
        q.enqueue_many(
            [
                Queue.prepare_data(say_hello, job_id='front', depends_on=parent_job, at_front=True),
                Queue.prepare_data(say_hello, job_id='back', depends_on=parent_job),
            ]
        )
        self.assertEqual(q.job_ids, ['front', 'waiting', 'back'])

    def test_enqueue_many_deferred_job_ttl(self):
        """enqueue_many() makes deferred jobs expire after their ttl, as enqueue() does"""
        q = Queue(connection=self.connection)
        parent_job = q.enqueue(say_hello)
        jobs = q.enqueue_many(
            [
                Queue.prepare_data(say_hello, depends_on=parent_job, ttl=100),
                Queue.prepare_data(say_hello, depends_on=parent_job),
            ]
        )
        self.assertEqual(jobs[0].get_status(), JobStatus.DEFERRED)
        self.assertTrue(0 < self.connection.ttl(jobs[0].key) <= 100)
        self.assertTrue(0 < self.connection.ttl(jobs[0].dependencies_key) <= 100)
        # A job without ttl doesn't expire
        self.assertEqual(self.connection.ttl(jobs[1].key), -1)

    def test_dependency_list_in_depends_on(self):
        """Enqueue with Dependency list in depends_on"""
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)

        # enqueue dependent job when parent successfully finishes
        parent_job1 = q.enqueue(say_hello)
        parent_job2 = q.enqueue(say_hello)
        job = q.enqueue_call(say_hello, depends_on=[Dependency([parent_job1]), Dependency([parent_job2])])
        w.work(burst=True)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)

    def test_enqueue_job_dependency(self):
        """Enqueue via Queue.enqueue_job() with dependency"""
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)

        # enqueue dependent job when parent successfully finishes
        parent_job = Job.create(say_hello, connection=self.connection)
        parent_job.save()
        job = Job.create(say_hello, connection=self.connection, depends_on=parent_job)
        q.enqueue_job(job)
        w.work(burst=True)
        self.assertEqual(job.get_status(), JobStatus.DEFERRED)
        q.enqueue_job(parent_job)
        w.work(burst=True)
        self.assertEqual(parent_job.get_status(), JobStatus.FINISHED)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)

    def test_enqueue_job_dependency_score(self):
        """Ensures that deferred jobs are scored by creation time, not TTL."""
        q = Queue(connection=self.connection)
        parent_job = Job.create(say_hello, connection=self.connection)
        parent_job.save()

        timestamp = current_timestamp()
        job = Job.create(say_hello, connection=self.connection, depends_on=parent_job, ttl=5)
        q.enqueue_job(job)
        score = self.connection.zscore(q.deferred_job_registry.key, job.id)
        self.assertGreater(score, timestamp - 2)
        self.assertLess(score, timestamp + 2)

    def test_dependencies_are_met_if_parent_is_canceled(self):
        """When parent job is canceled, it should be treated as failed"""
        queue = Queue(connection=self.connection)
        job = queue.enqueue(say_hello)
        job.set_status(JobStatus.CANCELED)
        dependent_job = queue.enqueue(say_hello, depends_on=job)
        # dependencies_are_met() should return False, whether or not
        # parent_job is provided
        self.assertFalse(dependent_job.dependencies_are_met(job))
        self.assertFalse(dependent_job.dependencies_are_met())

    def test_cannot_enqueue_job_if_dependency_is_missing(self):
        """A dependency whose hash is missing from this Redis blocks enqueueing.

        During an online cutover the same-id dependency may still be running on the
        other Redis, so the missing key must not be treated as a satisfied dependency.
        """
        queue = Queue(connection=self.connection)

        dependency_job = queue.enqueue(say_hello, result_ttl=0)

        w = Worker([queue], connection=self.connection)
        w.work(burst=True)

        # The worker deleted the dependency hash on success (result_ttl=0); a new
        # dependent against the same id must remain deferred rather than run.
        dependent = queue.enqueue(say_hello, depends_on=dependency_job)
        self.assertEqual(dependent.get_status(), JobStatus.DEFERRED)
        self.assertEqual(queue.count, 0)

    def test_dependencies_are_not_met_if_dependency_is_missing(self):
        queue = Queue(connection=self.connection)

        dependency_job = queue.enqueue(say_hello, result_ttl=0)
        dependent_job = queue.enqueue(say_hello, depends_on=dependency_job)
        self.assertEqual(dependent_job.get_status(), JobStatus.DEFERRED)

        # Run the collector, which succeeds and is immediately deleted because result_ttl=0.
        w = Worker([queue], connection=self.connection)
        w.work(burst=True, max_jobs=1)

        self.assertFalse(self.connection.exists(dependency_job.key))
        self.assertFalse(dependent_job.dependencies_are_met())
        self.assertEqual(dependent_job.get_status(), JobStatus.DEFERRED)

    def test_dependencies_are_met_at_execution_time(self):
        queue = Queue(connection=self.connection)
        queue.empty()
        queue.enqueue(say_hello, job_id='A')
        queue.enqueue(say_hello, job_id='B')
        job_c = queue.enqueue(check_dependencies_are_met, job_id='C', depends_on=['A', 'B'])

        job_c.dependencies_are_met()
        w = SimpleWorker([queue], connection=self.connection)
        w.work(burst=True)
        assert job_c.return_value(refresh=True)

    def test_allow_failures_when_work_horse_killed(self):
        """Ensure that allow_failure is respected when a worker is killed"""
        queue = Queue(connection=self.connection)
        job = queue.enqueue(long_running_job, 10, horse_pid_key='horse_pid_key')
        job2 = queue.enqueue(say_hello, depends_on=Dependency(jobs=job, allow_failure=True))

        # Wait 1 second before killing the horse to simulate horse terminating unexpectedly
        p = Process(target=kill_horse, args=('horse_pid_key', get_connection_kwargs(self.connection), 1))
        p.start()

        worker = Worker([queue], connection=self.connection)
        worker.work(burst=True)

        self.assertEqual(job.get_status(), JobStatus.FAILED)
        self.assertEqual(job2.get_status(), JobStatus.FINISHED)

    def test_allow_failure_when_dependency_has_already_failed(self):
        """A job that allows its dependencies to fail is enqueued if they have already failed"""
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)
        parent_job = q.enqueue(div_by_zero)
        w.work(burst=True)
        self.assertEqual(parent_job.get_status(), JobStatus.FAILED)

        job = q.enqueue(say_hello, depends_on=Dependency(jobs=parent_job, allow_failure=True))
        self.assertEqual(job.get_status(), JobStatus.QUEUED)
        self.assertEqual(q.job_ids, [job.id])

        # Without allow_failure, the job is still deferred
        deferred_job = q.enqueue(say_hello, depends_on=Dependency(jobs=parent_job))
        self.assertEqual(deferred_job.get_status(), JobStatus.DEFERRED)

        # The job still waits for a dependency that hasn't finished yet
        other_parent_job = q.enqueue(say_hello)
        job_2 = q.enqueue(say_hello, depends_on=Dependency(jobs=[parent_job, other_parent_job], allow_failure=True))
        self.assertEqual(job_2.get_status(), JobStatus.DEFERRED)

        w.work(burst=True)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)
        self.assertEqual(job_2.get_status(), JobStatus.FINISHED)
        self.assertEqual(deferred_job.get_status(), JobStatus.DEFERRED)

    def test_dependency_accepts_single_job(self):
        """Test that Dependency constructor accepts a single Job instance"""
        q = Queue(connection=self.connection)
        w = SimpleWorker([q], connection=q.connection)

        # Test with single Job instance
        parent_job = q.enqueue(say_hello)
        dependency = Dependency(parent_job)  # Single job, not in a list
        job = q.enqueue_call(say_hello, depends_on=dependency)

        w.work(burst=True)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)
        q.empty()

        # Test with single Job instance and allow_failure=True
        parent_job = q.enqueue(div_by_zero)
        dependency = Dependency(parent_job, allow_failure=True)  # Single job with allow_failure
        job = q.enqueue_call(say_hello, depends_on=dependency)

        w.work(burst=True)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)
        q.empty()

        # Test with single job ID string
        parent_job = q.enqueue(say_hello)
        dependency = Dependency(parent_job.id)  # Single job ID string
        job = q.enqueue_call(say_hello, depends_on=dependency)

        w.work(burst=True)
        self.assertEqual(job.get_status(), JobStatus.FINISHED)

    def test_stopped_job_does_not_enqueue_dependents(self):
        """When a job is stopped (STOPPED status), its dependents should NOT be enqueued.

        This tests the fix for the bug where dependencies_are_met() didn't check
        for STOPPED status, causing dependents to be incorrectly enqueued.
        """
        q = Queue(connection=self.connection)

        parent_job = q.enqueue(say_hello)
        dependent_job = q.enqueue(say_hello, depends_on=parent_job)

        self.assertEqual(dependent_job.get_status(), JobStatus.DEFERRED)

        # Simulate parent job being stopped
        parent_job.set_status(JobStatus.STOPPED)

        # dependencies_are_met should return False when parent is STOPPED
        self.assertFalse(dependent_job.dependencies_are_met(parent_job))
        self.assertFalse(dependent_job.dependencies_are_met())

        # Verify enqueue_dependents does not enqueue the dependent
        q.enqueue_dependents(parent_job)
        self.assertEqual(dependent_job.get_status(), JobStatus.DEFERRED)


class TestDependencyCutover(RQTestCase):
    """Two-Redis online cutover / rollback scenarios.

    The old and new Redis are simulated with two logical databases on the same
    Redis server: jobs with identical ids exist independently on each side.
    """

    def _make_second_connection(self):
        kwargs = get_connection_kwargs(self.connection)
        kwargs['db'] = 3
        connection = Redis(**kwargs)
        self.addCleanup(connection.flushdb)
        self.addCleanup(connection.close)
        connection.flushdb()
        return connection

    def test_rollup_not_released_by_missing_same_id_dependency_on_new_redis(self):
        """The new Redis receives the rollup before its same-id collectors are migrated.

        The collectors are still running on the old Redis, so their hashes are missing
        from the new Redis. The rollup must stay deferred instead of treating the missing
        keys as satisfied dependencies.
        """
        old_connection = self.connection
        new_connection = self._make_second_connection()

        collector_ids = ['collector-1', 'collector-2', 'collector-3']
        for collector_id in collector_ids:
            job = Job.create(say_hello, id=collector_id, connection=old_connection)
            job.save()
            job.set_status(JobStatus.STARTED)

        new_queue = Queue(connection=new_connection)
        rollup = new_queue.enqueue(say_hello, job_id='rollup', depends_on=collector_ids)

        self.assertEqual(rollup.get_status(), JobStatus.DEFERRED)
        self.assertEqual(new_queue.count, 0)
        self.assertIn(rollup.id, new_queue.deferred_job_registry.get_job_ids(cleanup=False))
        self.assertFalse(rollup.dependencies_are_met())

    def test_rollup_released_after_collectors_finish_and_migrate(self):
        """Once every collector finishes on the new Redis, the rollup becomes claimable."""
        old_connection = self.connection
        new_connection = self._make_second_connection()

        collector_ids = ['collector-1', 'collector-2']
        for collector_id in collector_ids:
            old_job = Job.create(say_hello, id=collector_id, connection=old_connection)
            old_job.save()
            old_job.set_status(JobStatus.STARTED)

        new_queue = Queue(connection=new_connection)
        rollup = new_queue.enqueue(say_hello, job_id='rollup', depends_on=collector_ids)
        self.assertEqual(rollup.get_status(), JobStatus.DEFERRED)

        # Migration completes: the collectors now exist as FINISHED on the new Redis.
        migrated_collectors = []
        for collector_id in collector_ids:
            migrated = Job.create(say_hello, id=collector_id, connection=new_connection)
            migrated._status = JobStatus.FINISHED
            migrated.save()
            migrated_collectors.append(migrated)

        self.assertTrue(rollup.dependencies_are_met())
        # The migrated collectors' completion push releases the waiting rollup.
        for migrated in migrated_collectors:
            new_queue.enqueue_dependents(migrated)
        self.assertEqual(rollup.get_status(), JobStatus.QUEUED)
        self.assertIn('rollup', new_queue.job_ids)

    def test_partial_migration_keeps_rollup_deferred(self):
        """A mix of finished and not-yet-migrated same-id collectors stays unmet."""
        new_connection = self._make_second_connection()

        migrated = Job.create(say_hello, id='collector-done', connection=new_connection)
        migrated._status = JobStatus.FINISHED
        migrated.save()

        new_queue = Queue(connection=new_connection)
        rollup = new_queue.enqueue(
            say_hello, job_id='rollup', depends_on=['collector-done', 'collector-pending']
        )

        self.assertEqual(rollup.get_status(), JobStatus.DEFERRED)
        self.assertFalse(rollup.dependencies_are_met())

    def test_rollback_keeps_rollup_deferred_on_old_redis(self):
        """After rolling back to the old Redis, unfinished same-id collectors there hold
        the rollup even though the new Redis already saw (and would have released) it."""
        old_connection = self.connection
        new_connection = self._make_second_connection()

        collector_id = 'collector-1'
        old_collector = Job.create(say_hello, id=collector_id, connection=old_connection)
        old_collector.save()
        old_collector.set_status(JobStatus.STARTED)

        new_queue = Queue(connection=new_connection)
        new_rollup = new_queue.enqueue(say_hello, job_id='rollup', depends_on=[collector_id])
        self.assertEqual(new_rollup.get_status(), JobStatus.DEFERRED)

        # Rollback: the same rollup is registered against the old Redis while the
        # collector is still running there.
        old_queue = Queue(connection=old_connection)
        rolled_back_rollup = old_queue.enqueue(say_hello, job_id='rollup', depends_on=[collector_id])
        self.assertEqual(rolled_back_rollup.get_status(), JobStatus.DEFERRED)
        self.assertFalse(rolled_back_rollup.dependencies_are_met())

        old_collector.set_status(JobStatus.FINISHED)
        self.assertTrue(rolled_back_rollup.dependencies_are_met())

    def test_failed_dependency_rules_unchanged_during_cutover(self):
        """A FAILED collector still follows the original allow_dependency_failures rule."""
        new_connection = self._make_second_connection()

        failed_collector = Job.create(say_hello, id='collector-failed', connection=new_connection)
        failed_collector._status = JobStatus.FAILED
        failed_collector.save()

        strict_rollup = Queue(connection=new_connection).enqueue(
            say_hello, job_id='strict-rollup', depends_on=['collector-failed']
        )
        self.assertFalse(strict_rollup.dependencies_are_met())

        tolerant_rollup = Queue(connection=new_connection).enqueue(
            say_hello,
            job_id='tolerant-rollup',
            depends_on=Dependency(jobs=['collector-failed'], allow_failure=True),
        )
        self.assertTrue(tolerant_rollup.dependencies_are_met())

    def test_rollup_claimable_within_400ms_after_all_dependencies_finish(self):
        """Once every collector is FINISHED, the rollup moves onto the queue quickly."""
        queue = Queue(connection=self.connection)
        collector_ids = ['collector-1', 'collector-2', 'collector-3']

        collectors = []
        for collector_id in collector_ids:
            collector = queue.enqueue(say_hello, job_id=collector_id)
            collector.set_status(JobStatus.STARTED)
            collectors.append(collector)

        rollup = queue.enqueue(say_hello, job_id='rollup', depends_on=collector_ids)
        self.assertEqual(rollup.get_status(), JobStatus.DEFERRED)

        for collector in collectors:
            collector.set_status(JobStatus.FINISHED)

        start = time.monotonic()
        # The parent-completion push path is how a deferred rollup is released.
        for collector in collectors:
            queue.enqueue_dependents(collector)
        elapsed_ms = (time.monotonic() - start) * 1000

        self.assertEqual(rollup.get_status(), JobStatus.QUEUED)
        self.assertIn('rollup', queue.job_ids)
        self.assertLess(elapsed_ms, 400)

    def test_dependent_push_path_claimable_within_400ms(self):
        """The parent-completion push path releases a waiting dependent within 400ms."""
        queue = Queue(connection=self.connection)
        parent = queue.enqueue(say_hello, job_id='parent')
        parent.set_status(JobStatus.STARTED)
        dependent = queue.enqueue(say_hello, job_id='dependent', depends_on=['parent'])
        self.assertEqual(dependent.get_status(), JobStatus.DEFERRED)

        parent.set_status(JobStatus.FINISHED)

        start = time.monotonic()
        queue.enqueue_dependents(parent)
        elapsed_ms = (time.monotonic() - start) * 1000

        self.assertEqual(dependent.get_status(), JobStatus.QUEUED)
        self.assertIn('dependent', queue.job_ids)
        self.assertLess(elapsed_ms, 400)
