# frozen_string_literal: true

# Standalone boot for the dual-Postgres verification: loads the working tree's
# Solid Queue sources against the lab fixtures without Bundler or the Rails app.
require "active_record"
require "active_job"
require "active_support/all"
require "rails"
require "zeitwerk"
require "pg"
require "concurrent"
require "json"

REPO_ROOT = File.expand_path("../..", __dir__)
$LOAD_PATH.unshift(File.join(REPO_ROOT, "lib")) unless $LOAD_PATH.include?(File.join(REPO_ROOT, "lib"))
require "solid_queue"
require_relative File.join(REPO_ROOT, "lib/active_job/queue_adapters/solid_queue_adapter")

LOADER = Zeitwerk::Loader.new
LOADER.push_dir(File.join(REPO_ROOT, "app", "models"))
LOADER.push_dir(File.join(REPO_ROOT, "app", "jobs"))
LOADER.setup
LOADER.eager_load

ActiveJob::Base.include(ActiveJob::ConcurrencyControls)
ActiveJob::Base.include(ActiveJob::BatchId)
ActiveJob::Base.queue_adapter = ActiveJob::QueueAdapters::SolidQueueAdapter.new

module Verify
  module DB
    module_function

    def config(side)
      {
        adapter: "postgresql",
        host: ENV.fetch("LAB_#{side.upcase}_HOST"),
        port: ENV.fetch("LAB_#{side.upcase}_PORT", "5432").to_i,
        database: ENV.fetch("LAB_DB", "lab"),
        username: ENV.fetch("LAB_USER", "lab"),
        password: ENV.fetch("LAB_PASSWORD", "lab"),
        pool: 16,
        prepared_statements: false
      }
    end

    def connect!(side)
      ActiveRecord::Base.establish_connection(config(side))
      ActiveRecord::Base.connection
    end

    def schema_statements
      sql = File.read(File.join(__dir__, "..", "schema_pg.sql"))
      sql.split(/;\s*\n/).map(&:strip).reject(&:empty?)
    end

    def load_schema!
      connection = ActiveRecord::Base.connection
      connection.execute("SELECT pg_advisory_lock(77821005)")
      connection.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
      schema_statements.each { |statement| connection.execute(statement) }
      connection.execute("SELECT pg_advisory_unlock(77821005)")
      true
    end

    def wipe!
      ActiveRecord::Base.connection.execute(<<~SQL)
        TRUNCATE TABLE
          solid_queue_failure_disposition_attempts,
          solid_queue_failure_dispositions,
          solid_queue_batch_executions,
          solid_queue_batches,
          solid_queue_ready_executions,
          solid_queue_claimed_executions,
          solid_queue_blocked_executions,
          solid_queue_failed_executions,
          solid_queue_scheduled_executions,
          solid_queue_recurring_executions,
          solid_queue_recurring_tasks,
          solid_queue_semaphores,
          solid_queue_pauses,
          solid_queue_processes,
          solid_queue_jobs
        RESTART IDENTITY CASCADE
      SQL
    end

    def terminal?
      !ActiveRecord::Base.connection.select_value("SELECT 1").nil?
    end
  end

  # Business work: records every real execution so duplicate starts are
  # observable by the final verifier regardless of which database ran them.
  class ArtifactJob < ActiveJob::Base
    queue_as :business

    def perform(reference)
      ActiveRecord::Base.connection.execute(
        "INSERT INTO verification_artifacts (reference, active_job_id, pid, ran_at) " \
        "VALUES (#{ActiveRecord::Base.connection.quote(reference)}, " \
        "#{ActiveRecord::Base.connection.quote(job_id)}, #{Process.pid}, now())"
      )
      sleep ENV.fetch("VERIFY_JOB_MS", "2").to_i / 1000.0
    end
  end

  # Fails on demand so the harness can create genuine failed executions.
  class FailingJob < ActiveJob::Base
    queue_as :business

    def perform(reference, failure_key: nil)
      raise "intentional failure for #{reference}"
    end
  end

  # A retried job that fails again must close its intent as failed.
  class AlwaysFailJob < ActiveJob::Base
    queue_as :business

    def perform(reference)
      raise "always failing #{reference}"
    end
  end

  module Runner
    module_function

    def register_worker!(name = "verify-worker")
      SolidQueue::Process.register(
        kind: "Worker", pid: Process.pid,
        name: "#{name}-#{Process.pid}-#{SecureRandom.hex(4)}"
      )
    end

    def drain!(process, queues: %w[business default background], max_rounds: 400, settle: 0.01)
      performed = 0
      max_rounds.times do
        claimed = []
        queues.each { |queue| claimed.concat(SolidQueue::ReadyExecution.claim(queue, 128, process.id)) }
        break if claimed.empty?
        claimed.each do |execution|
          begin
            execution.perform
          rescue StandardError
            nil
          end
          performed += 1
        end
        sleep settle
      end
      performed
    end

    def adapter
      ActiveJob::QueueAdapters::SolidQueueAdapter.new
    end

    def artifact_count(reference)
      ActiveRecord::Base.connection.select_value(
        "SELECT COUNT(*) FROM verification_artifacts WHERE reference = " \
        "#{ActiveRecord::Base.connection.quote(reference)}"
      ).to_i
    end

    # Simplified view of the admin retry page: it lists failures with their
    # durable reference and retries the one the user picked.
    def retry_page(failed_executions)
      failed_executions.select(&:persisted?).map do |execution|
        {
          id: execution.id,
          reference: execution.failure_key,
          uid: execution.failure_uid,
          retried: !SolidQueue::FailedExecution.retry_by_reference(execution.failure_key).nil?
        }
      end
    end

    def emit(tag, payload)
      puts "#{tag} #{JSON.generate(payload)}"
    end
  end
end

module Verify
  # Builds hand-crafted failure rows so both physical stores can be made to
  # carry the same local id while meaning different work items.
  module Fixture
    module_function

    def failed_job!(active_job_id:, failed_execution_id:, exception:, job_class: Verify::ArtifactJob, persist: true, failure_uid: nil)
      job = SolidQueue::Job.create!(
        queue_name: "business",
        class_name: job_class.name,
        active_job_id: active_job_id,
        arguments: {
          "job_class" => job_class.name,
          "arguments" => [ active_job_id ],
          "executions" => 1,
          "exception_executions" => {}
        },
        scheduled_at: Time.current
      )
      # A failed job is not ready: it failed after its automatic retries were
      # exhausted, so drop the row the create callback dispatched.
      SolidQueue::ReadyExecution.where(job_id: job.id).delete_all

      execution = SolidQueue::FailedExecution.new(job_id: job.id, exception: exception)
      execution.failure_uid = failure_uid if failure_uid && execution.has_attribute?(:failure_uid)
      execution.id = failed_execution_id if failed_execution_id
      execution.save! if persist
      execution
    end
  end
end
