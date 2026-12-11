# frozen_string_literal: true

require 'digest'
require 'json'

module Migration
  # The two physical representations of one ActiveJob during the Que packaging
  # migration.
  #
  # legacy - the pre-migration form. The que_jobs row is always the generic
  #          ActiveJob::QueueAdapters::QueAdapter::JobWrapper class and carries
  #          the whole ActiveJob payload as a single positional argument:
  #          args = [ {job_class:, job_id:, arguments:, ...} ].
  #
  # new    - the migrated form. The row's job_class is the real ActiveJob
  #          class, the ActiveJob metadata lives in data, and the job's own
  #          arguments/kwargs occupy the args/kwargs columns directly.
  module Packaging
    LEGACY = 'legacy'
    NEW = 'new'
    WRAPPER_CLASS = 'ActiveJob::QueueAdapters::QueAdapter::JobWrapper'

    module_function

    # Deterministic digest of the logical identity of an enqueue. It includes
    # the real job class and the full argument set, so two enqueues of the same
    # job with different parameters never collapse into the same digest. The
    # ActiveJob job_id is still the actual idempotency key (it is unique per
    # enqueue); the digest is a guard and an observability aid.
    def args_digest(payload)
      canonical =
        JSON.generate(
          'job_class' => payload.fetch('job_class'),
          'arguments' => payload.fetch('arguments', []),
          'kwargs'    => payload.fetch('kwargs', {}),
        )
      Digest::SHA256.hexdigest(canonical)
    end

    # Build the que_jobs column values for one representation of a payload.
    def build_row(payload, packaging:, queue:, priority:, run_at:)
      key = payload.fetch('job_id')
      digest = args_digest(payload)

      case packaging
      when LEGACY
        {
          queue: queue,
          priority: priority,
          run_at: run_at,
          job_class: WRAPPER_CLASS,
          args: [payload],
          kwargs: {},
          data: {},
          idempotency_key: key,
          packaging: LEGACY,
          args_digest: digest,
        }
      when NEW
        {
          queue: queue,
          priority: priority,
          run_at: run_at,
          job_class: payload.fetch('job_class'),
          args: payload.fetch('arguments', []),
          kwargs: payload.fetch('kwargs', {}),
          data: {
            'active_job' => payload.slice(
              'job_id', 'provider_job_id', 'executions', 'exception_executions',
              'locale', 'timezone', 'enqueued_at', 'scheduled_at', 'queue_name'
            ),
          },
          idempotency_key: key,
          packaging: NEW,
          args_digest: digest,
        }
      else
        raise ArgumentError, "unknown packaging: #{packaging.inspect}"
      end
    end

    # Recover the logical idempotency key from either physical representation,
    # so workers and cancellation can correlate old and new rows.
    def idempotency_key(row)
      return row['idempotency_key'] if row['idempotency_key']

      case row['packaging']
      when NEW
        row.dig('data', 'active_job', 'job_id')
      else
        Array(row['args']).first&.fetch('job_id', nil)
      end
    end

    # Recover the real ActiveJob class and its own arguments from either form.
    def logical_job(row)
      case row['packaging']
      when NEW
        {
          'job_class' => row['job_class'],
          'job_id' => idempotency_key(row),
          'arguments' => row['args'],
          'kwargs' => row['kwargs'],
        }
      else
        payload = Array(row['args']).first
        {
          'job_class' => payload.fetch('job_class'),
          'job_id' => idempotency_key(row),
          'arguments' => payload.fetch('arguments', []),
          'kwargs' => payload.fetch('kwargs', row['kwargs'] || {}),
        }
      end
    end
  end
end
