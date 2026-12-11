# frozen_string_literal: true

require "securerandom"

module Faktory
  module Deadline
    ##
    # Worker middleware that enforces the absolute result deadline before the
    # job body runs.
    #
    # It performs three things, all against the shared ledger:
    #
    # 1. reads the deadline from the payload (never from local defaults);
    # 2. refuses to start an artifact whose deadline has passed, so a broker
    #    cutover or a newer worker group cannot re-time it;
    # 3. claims the artifact identity once, which lets a slow job that started
    #    before its deadline keep running (and commit) afterwards, and keeps a
    #    duplicate copy on the other broker from producing a second result.
    #
    # A skipped job succeeds without a result: retrying it cannot move the
    # business deadline, and the ledger keeps the expired/skipped outcome
    # visible for auditing.
    class Worker
      def initialize(ledger: Deadline.ledger)
        @ledger = ledger
      end

      def call(job_instance, payload)
        deadline_at = Deadline.from_payload(payload)
        return yield if deadline_at.nil?

        key = Deadline.artifact_key(payload)
        context = Context.new(key: key, deadline_at: deadline_at, ledger: @ledger)

        if job_instance.respond_to?(:result_deadline=)
          job_instance.result_deadline = context
        elsif job_instance.instance_variable_defined?(:@result_deadline)
          job_instance.instance_variable_set(:@result_deadline, context)
        end

        if @ledger.record(key).nil?
          if context.expired?
            # An old producer may have pushed without the client middleware.
            # The payload deadline is still absolute, so it cannot be re-timed;
            # the artifact is simply past its window.
            Deadline.log_skip(context, "deadline passed before the job started")
            return nil
          end
          # Import the producer's fixed instant for this component. If the
          # ledger already knows the artifact, its original deadline wins.
          @ledger.admit(key, context.deadline_at)
        end

        decision = context.claim!
        if decision.expired?
          Deadline.log_skip(context, "deadline passed before the job started")
          return nil
        end
        if decision.already_running?
          Deadline.log_skip(context, "another live worker owns this artifact")
          return nil
        end
        if decision.kept?
          Deadline.log_skip(context, "the result is already committed")
          return nil
        end

        previous = Thread.current[:faktory_deadline_context]
        Thread.current[:faktory_deadline_context] = context
        begin
          yield
        rescue Exception
          # Let the application's normal retry re-claim the artifact while the
          # absolute deadline is still valid; do not leave a dead claim behind.
          context.release
          raise
        ensure
          Thread.current[:faktory_deadline_context] = previous
        end
      end
    end

    ##
    # Client middleware that stamps the artifact's fixed deadline onto the
    # payload before it is pushed to either broker.
    #
    # The deadline is admitted before the first push. Re-stamping an artifact
    # that is already admitted uses the *stored* deadline, so a dual-write to
    # the second broker carries the same absolute instant even if the caller
    # supplies a different (or relative) value.
    class Client
      def initialize(ledger: Deadline.ledger)
        @ledger = ledger
      end

      def call(payload, _pool)
        key = payload.dig("custom", "result_key") || payload["result_key"]
        deadline = payload["deadline_at"] || payload.dig("custom", "deadline_at")

        if key && deadline
          record = @ledger.record(key)
          if record
            fixed = record["deadline_at"]
          else
            decision = @ledger.admit(key, deadline)
            raise Expired.new(key, Deadline.epoch(deadline)) if decision.expired?

            fixed = decision.record["deadline_at"]
          end
          payload["deadline_at"] = fixed
          payload["custom"] ||= {}
          payload["custom"]["deadline_at"] = fixed
          payload["custom"]["result_key"] ||= key
        end

        yield
      end
    end

    # Record why a claim was skipped. Kept in the record so the operation is
    # auditable without producing a business result.
    def self.log_skip(context, reason)
      Faktory.logger.info(
        "deadline: skipping #{context.key} (#{reason}, deadline #{context.deadline_at})"
      )
      nil
    end
  end
end
