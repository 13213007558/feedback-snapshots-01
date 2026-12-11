# frozen_string_literal: true

require_relative 'test_helper'

# Acceptance: three production worker processes drain the two stores at the
# same time without double-processing. Each store's poll uses FOR UPDATE SKIP
# LOCKED and the ledger claim is a compare-and-swap, so concurrent workers
# never execute the same logical job twice even under a sustained write load.
class ConcurrencyTest < Migration::TestCase
  WORKERS = 3
  JOBS = 60

  def test_three_workers_drain_without_duplicate_execution
    JOBS.times { |i| gateway.enqueue(payload('LoadJob', [{ seq: i }]), mode: :dual) }

    workers =
      Array.new(WORKERS) do
        Migration::Worker.new(
          stores: stores,
          fencer: fencer,
          executor: executor,
          idle_sleep: 0.01,
        )
      end

    threads = workers.map { |w| Thread.new { w.drain_all } }
    threads.each(&:join)

    total_executions = workers.sum { |w| w.stats.executions }

    assert_equal JOBS, total_executions
    assert_equal JOBS, total_runs

    stores.each { |s| assert_equal 0, pending_count(s) }

    keys = executor.invocations.map { |i| i['job_id'] }
    assert_equal JOBS, keys.uniq.size
    assert_equal JOBS, keys.size

    # Every one of the four physical rows per logical job is resolved
    # (finished or expired), none deleted and none still pending.
    all_rows = stores.flat_map { |s| physical_rows(s) }
    assert_equal JOBS * 4, all_rows.size
    assert(all_rows.all? { |r| r['finished_at'] || r['expired_at'] })
    assert_equal JOBS, all_rows.count { |r| r['finished_at'] }, 'one finished execution per logical job'
  end

  def test_concurrent_enqueues_all_get_explicit_receipts
    producers = 4
    per_producer = 25
    threads =
      Array.new(producers) do |producer|
        Thread.new do
          Thread.current.report_on_exception = false
          per_producer.times.map do |i|
            gateway.enqueue(payload('BurstJob', [{ p: producer, i: i }]), mode: :dual)
          end
        end
      end

    receipts = threads.flat_map(&:value)
    assert_equal producers * per_producer, receipts.size
    assert(receipts.all?(&:accepted?))
    assert_equal producers * per_producer, receipts.map(&:idempotency_key).uniq.size

    worker.drain_all
    assert_equal producers * per_producer, worker.stats.executions
  end
end
