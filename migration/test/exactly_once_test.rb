# frozen_string_literal: true

require_relative 'test_helper'

# Acceptance: the same business job, now present in both packages, ends with
# exactly one effective execution even though all representations start being
# processed after the smooth reload. A different legitimate job with different
# parameters completes on its own and is never mistaken for a duplicate.
class ExactlyOnceTest < Migration::TestCase
  def test_one_logical_job_executes_once_despite_four_representations
    p = payload('BillingJob', [{ amount: 10 }])
    gateway.enqueue(p, mode: :dual)

    worker.drain_all

    assert_equal 1, worker.stats.executions
    assert_equal [p['job_id']], worker.stats.executed_keys
    assert_equal 1, total_runs

    run = stores.flat_map { |s| s.exec('SELECT * FROM public.que_job_runs').to_a }.first
    assert_equal p['job_id'], run['idempotency_key']
  end

  def test_two_jobs_with_different_arguments_both_complete
    a = payload('BillingJob', [{ amount: 10 }])
    b = payload('BillingJob', [{ amount: 20 }])
    gateway.enqueue(a, mode: :dual)
    gateway.enqueue(b, mode: :dual)

    worker.drain_all

    assert_equal 2, worker.stats.executions
    assert_equal [a['job_id'], b['job_id']].sort, worker.stats.executed_keys.sort
    assert_equal 2, total_runs
    stores.each { |s| assert_equal 0, pending_count(s) }
  end

  def test_different_arguments_are_not_collapsed_by_class_based_dedup
    # The historical bug: deduping on job class alone would treat these as the
    # same job. The digest includes the full argument set, so they differ.
    a = payload('BillingJob', [{ account: 1, amount: 10 }])
    b = payload('BillingJob', [{ account: 2, amount: 10 }])
    da = Migration::Packaging.args_digest(a)
    db = Migration::Packaging.args_digest(b)

    refute_equal da, db

    gateway.enqueue(a, mode: :dual)
    gateway.enqueue(b, mode: :dual)
    worker.drain_all

    executed = executor.invocations.map { |i| i['job_id'] }
    assert_equal [a['job_id'], b['job_id']].sort, executed.sort
  end

  def test_both_packages_are_readable_and_resolve_to_same_logical_job
    p = payload('BillingJob', [{ amount: 10 }, 'tag'])
    gateway.enqueue(p, mode: :dual)

    store = stores.first
    rows = physical_rows(store).each_with_object({}) { |r, h| h[r['packaging']] = r }

    from_legacy = Migration::Packaging.logical_job(rows.fetch('legacy'))
    from_new = Migration::Packaging.logical_job(rows.fetch('new'))

    assert_equal 'BillingJob', from_legacy['job_class']
    assert_equal 'BillingJob', from_new['job_class']
    assert_equal p['job_id'], from_legacy['job_id']
    assert_equal p['job_id'], from_new['job_id']
    assert_equal from_legacy['arguments'], from_new['arguments']
    assert_equal p['job_id'], Migration::Packaging.idempotency_key(rows.fetch('legacy'))
    assert_equal p['job_id'], Migration::Packaging.idempotency_key(rows.fetch('new'))
  end

  def test_duplicate_representations_are_marked_finished_never_deleted
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)
    worker.drain_all

    all_rows = stores.flat_map { |store| physical_rows(store) }

    # All four physical representations are retained, never deleted.
    assert_equal 4, all_rows.size
    assert(all_rows.all? { |r| r['finished_at'] || r['expired_at'] }, 'all rows resolved')

    # Exactly one representation across BOTH stores is the finished execution.
    # Which store wins depends on drain/claim ordering, so assert globally.
    finished = all_rows.count { |r| r['finished_at'] }
    assert_equal 1, finished
    assert_equal 3, all_rows.count { |r| r['expired_at'] }
  end

  def test_executor_runs_real_arguments_from_either_package
    seen = Queue.new
    executor.register('EchoJob') { |args| seen << args; :ok }

    p = payload('EchoJob', [{ echo: 42 }])
    gateway.enqueue(p, mode: :dual)
    worker.drain_all

    assert_equal 1, seen.size
    assert_equal [{ 'echo' => 42 }], seen.pop
  end

  def test_draining_is_idempotent_on_repeat_passes
    p = payload('BillingJob', [1])
    gateway.enqueue(p, mode: :dual)
    worker.drain_all
    worker.drain_all
    worker.drain_all

    assert_equal 1, worker.stats.executions
    assert_equal 1, total_runs
  end
end
