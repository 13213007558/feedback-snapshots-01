# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))

require 'minitest/autorun'
require 'json'
require 'securerandom'
require 'timeout'
require 'migration'

module Migration
  module TestSupport
    @@schema_ready = {}

    def stores
      @stores ||= Migration.stores
    end

    def gateway
      @gateway ||= Migration::Gateway.new(stores: stores)
    end

    def fencer
      gateway.fencer
    end

    def executor
      @executor ||= Migration::Executor.new
    end

    def worker
      @worker ||= Migration::Worker.new(stores: stores, fencer: fencer, executor: executor)
    end

    def reset!
      @gateway = @executor = @worker = nil
      @@schema_ready ||= {}
      stores.each do |store|
        # Provision the v8 schema once per process, then reset only the data
        # between tests. Re-running all seven Que migrations per test was the
        # dominant cost in the suite.
        unless @@schema_ready[store.name]
          Migration::Schema.provision!(store, target_version: 8)
          @@schema_ready[store.name] = true
        end

        # Reset child tables first to respect foreign keys, then the jobs
        # table. A teardown may still hold a row lock for a moment, so lift the
        # statement timeout for the reset instead of having a 5s lock wait
        # cancel the cleanup. Plain DELETE also avoids the ACCESS EXCLUSIVE
        # lock a multi-table TRUNCATE would take.
        store.exec("SET statement_timeout TO 0")

        reset_tables = %w[
          public.que_job_cancellations
          public.que_job_runs
          public.que_job_ledger
          public.que_jobs
          public.que_lockers
          public.que_values
        ]

        reset_tables.each { |table| store.exec("DELETE FROM #{table}") }

        store.exec(
          "SELECT setval(pg_get_serial_sequence('public.que_jobs', 'id'), 1, false)"
        )
        store.exec("SET statement_timeout TO '#{Migration::Store::STATEMENT_TIMEOUT_MS}'")
      end
    end

    def payload(job_class, args = [], job_id = SecureRandom.uuid, kwargs = {})
      {
        'job_class' => job_class,
        'job_id' => job_id,
        'provider_job_id' => nil,
        'queue_name' => 'default',
        'priority' => nil,
        'arguments' => args,
        'kwargs' => kwargs,
        'executions' => 0,
        'exception_executions' => {},
        'locale' => 'en',
        'timezone' => nil,
        'enqueued_at' => Time.now.utc.iso8601,
        'scheduled_at' => nil,
      }
    end

    def count_sql(store, sql, params = [])
      store.exec(sql, params).first['n'].to_i
    end

    def pending_count(store)
      count_sql(store, 'SELECT count(*) AS n FROM public.que_jobs WHERE finished_at IS NULL AND expired_at IS NULL')
    end

    def physical_rows(store)
      store.exec(
        'SELECT id, job_class, args, kwargs, data, idempotency_key, packaging, args_digest, fence_epoch, finished_at, expired_at FROM public.que_jobs ORDER BY id'
      ).to_a
    end

    def total_runs
      stores.sum { |s| count_sql(s, 'SELECT count(*) AS n FROM public.que_job_runs') }
    end

    def eventually(timeout: 10)
      deadline = Time.now + timeout
      loop do
        result = yield
        return result if result
        raise 'eventually timed out' if Time.now > deadline
        sleep 0.05
      end
    end
  end
end

class Migration::TestCase < Minitest::Test
  include Migration::TestSupport

  def setup
    reset!
  end

  def teardown
    # Each Gateway owns persistent per-store worker threads (and their
    # connections). Shut them down so they don't accumulate across tests and
    # hold locks that block the next test's data reset.
    @gateway&.shutdown
  end
end
