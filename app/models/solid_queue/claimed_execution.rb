# frozen_string_literal: true

module SolidQueue
  class ClaimedExecution < Execution
    belongs_to :process

    # A claim is orphaned when the exact process incarnation that took it is
    # gone. A registration with a token owns only claims carrying that token;
    # a registration without one (recorded before tokens existed) still owns
    # claims by id. Claims with no token under a token-carrying registration
    # were not taken by it: they're leftovers from another incarnation.
    scope :orphaned, -> {
      if token_tracking? && SolidQueue::Process.incarnation_tracking?
        where(<<~SQL.squish)
          NOT EXISTS (
            SELECT 1 FROM #{SolidQueue::Process.table_name} processes
            WHERE processes.id = #{table_name}.process_id
              AND (processes.token IS NULL
                OR (processes.token IS NOT NULL AND processes.token = #{table_name}.process_token))
          )
        SQL
      else
        where.missing(:process)
      end
    }

    class Result < Struct.new(:success, :error)
      def success?
        success
      end
    end

    # Raised when a job has already run (or failed) but we couldn't update its
    # claim/finished state because of a transient error. The claim is still held
    # by a living worker, so it won't be recovered as orphaned unless the worker
    # is stopped and replaced.
    class FinalizationError < Processes::UnrecoverableError
      def initialize(claimed_execution, cause:)
        super("Failed to finalize claimed execution #{claimed_execution.id} (job #{claimed_execution.job_id}): #{cause.class}: #{cause.message}")
        set_backtrace(cause.backtrace) if cause.backtrace
      end
    end

    class << self
      def claiming(job_ids, process_or_id, token: nil, &block)
        process_id, token = process_identity(process_or_id, token)
        token_tracking = token_tracking?

        job_data = Array(job_ids).collect do |job_id|
          { job_id: job_id, process_id: process_id }.tap do |data|
            data[:process_token] = token if token_tracking
          end
        end

        owned = -> {
          relation = where(job_id: job_ids, process_id: process_id)
          token_tracking ? relation.where(process_token: token) : relation
        }

        SolidQueue.instrument(:claim, process_id: process_id, process_token: token, job_ids: job_ids) do |payload|
          insert_all!(job_data)
          owned.call.load.tap do |claimed|
            block.call(claimed)

            payload[:size] = claimed.size
            payload[:claimed_job_ids] = claimed.map(&:job_id)
          end
        end
      end

      # The token column ships in an optional migration in 1.x, like the batch
      # tables, so claims work as before until it's added.
      def token_tracking?
        unless defined?(@token_tracking)
          @token_tracking = table_exists? && column_names.include?("process_token")
        end

        @token_tracking
      end

      # A claim that was never this queue's to recover: its process id is
      # registered right now, but under a different incarnation (or with no
      # token at all), so this claim was not taken by the process that holds
      # that id. It's a leftover from another incarnation, typically copied
      # over with the queue table, and its job is someone else's to run.
      def foreign?(process_token, process_id)
        return false if process_id.nil?
        return false unless token_tracking? && SolidQueue::Process.incarnation_tracking?

        current_token = SolidQueue::Process.where(id: process_id).pick(:token)
        current_token.present? && current_token != process_token
      end

      def recover_orphaned
        orphaned.includes(:job).find_each do |execution|
          if execution.foreign?
            execution.clear_foreign_claim
          else
            execution.failed_with(Processes::ProcessMissingError.new)
          end
        end
      end

      def release_all
        SolidQueue.instrument(:release_many_claimed) do |payload|
          includes(:job).tap do |executions|
            executions.each(&:release)

            payload[:size] = executions.size
          end
        end
      end

      def fail_all_with(error)
        includes(:job).tap do |executions|
          return if executions.empty?

          SolidQueue.instrument(:fail_many_claimed) do |payload|
            executions.each do |execution|
              execution.failed_with(error)
            end

            payload[:process_ids] = executions.map(&:process_id).uniq
            payload[:job_ids] = executions.map(&:job_id).uniq
            payload[:size] = executions.size
            payload[:error] = error
          end
        end
      end

      def discard_all_in_batches(*)
        raise SolidQueue::Execution::UndiscardableError, "Can't discard jobs in progress"
      end

      def discard_all_from_jobs(*)
        raise SolidQueue::Execution::UndiscardableError, "Can't discard jobs in progress"
      end

      private
        def process_identity(process_or_id, token)
          if process_or_id.respond_to?(:id)
            [ process_or_id.id, token || process_or_id.token ]
          else
            [ process_or_id, token || current_token_for(process_or_id) ]
          end
        end

        # Claiming by id still binds the claim to the registration that holds
        # that id now, so recovery can tell it apart from a later incarnation.
        def current_token_for(process_id)
          return unless process_id && token_tracking? && SolidQueue::Process.incarnation_tracking?

          SolidQueue::Process.where(id: process_id).pick(:token)
        end
    end

    def perform
      # A claim can outlive the job it points at: its rows may have been copied
      # over from another database, or a pruning pass may have failed the job
      # while its executor kept going. A job that already completed must not
      # run a second time; its stale claim is dropped if it's still ours.
      if job.finished?
        drop_claim_if_owned
        return
      end

      # The claim may have been pruned, or replaced by a claim a later process
      # incarnation took for the same job. Running it now would duplicate work
      # that already happened or is happening elsewhere, so give it up instead
      # of executing it. A claim this executor still holds is performed even if
      # the process registration itself is gone: a process that lost its
      # eligibility to take new work can still finish what it took.
      unless claim_owned?
        drop_claim_if_owned
        return
      end

      result = execute

      if result.success?
        finalizing { finished }
      else
        finalizing { failed_with(result.error) }
        raise result.error
      end
    end

    def process_token
      has_attribute?(:process_token) ? self[:process_token] : nil
    end

    def foreign?
      self.class.foreign?(process_token, process_id)
    end

    # A claim copied over from another incarnation points at a job that isn't
    # this queue's to run or fail. Drop it, and only it: the job and any newer
    # claim for it are left alone.
    def clear_foreign_claim
      self.class.unscoped.where(id: id, process_id: process_id, process_token: process_token).delete_all
    end

    def release
      SolidQueue.instrument(:release_claimed, job_id: job.id, process_id: process_id, process_token: process_token) do
        if job.finished?
          drop_claim_if_owned
        else
          unless_already_finalized do
            job.dispatch_bypassing_concurrency_limits
            destroy!
          end
        end
      end
    end

    def discard
      raise UndiscardableError, "Can't discard a job in progress"
    end

    def failed_with(error)
      if job.finished?
        drop_claim_if_owned
      else
        finalize { job.failed_with(error) }
      end
    end

    private
      # A failure here means the job already ran but we couldn't record the
      # outcome, and the claim is still held by this living worker, where no
      # recovery can reach it: it's a process problem, not a job problem
      def finalizing
        yield
      rescue => error
        raise FinalizationError.new(self, cause: error) if still_claimed?

        raise
      end

      def execute
        raise Job::ClassMissingError.for(job) if job.job_class.nil?

        ActiveJob::Base.execute(job.arguments.merge("provider_job_id" => job.id))
        Result.new(true, nil)
      rescue Exception => e
        Result.new(false, e)
      end

      def finished
        finalize do
          # A job that already finished is done: a second copy of its claim
          # (for example, one carried over with the queue table) must not redo
          # its completion side effects.
          job.finished! unless job.finished?
        end
      end

      # Removing the claim is all a stale copy is good for. It points at a job
      # that already ran somewhere else, so it's not released, failed, or
      # finalized, only discarded — and only if it is this executor's to drop.
      def drop_claim_if_owned
        return unless claim_owned?

        self.class.unscoped.where(id: id, process_id: process_id).where(process_token: process_token).delete_all
      rescue ActiveRecord::StatementInvalid
        # A database that doesn't have the token column can't be asked to
        # match it; fall back to the id alone.
        self.class.unscoped.where(id: id, process_id: process_id).delete_all
      end

      def finalize
        finalized = unless_already_finalized do
          yield
          destroy!
          true
        end

        # Unblock the next job outside the finalize transaction so a failure while
        # releasing the concurrency lock or dispatching the next job can't roll back
        # a job that already finished or failed. Only the actor that owned and
        # finalized the claim gets here, so the lock is released exactly once.
        job.unblock_next_blocked_job if finalized
      end

      def unless_already_finalized
        transaction do
          return false unless claim_still_held?

          yield
        end
      end

      # Whether the claim is still the exact one this execution took. Read
      # without a lock: the finalize step takes the lock and re-checks before
      # writing anything.
      def claim_owned?
        claim_row_matches?(self.class.unscoped.find_by(id: id))
      end

      # Only the exact claim this execution took may be finalized. The row can
      # have been replaced by a claim of the same job taken by a later process
      # incarnation, or recreated after this one was pruned; finalizing it would
      # then complete (or fail) a job this executor no longer owns.
      def claim_still_held?
        claim_row_matches?(self.class.unscoped.lock.find_by(id: id))
      end

      # The row must be the same claim, and its token must match this
      # execution's. A row carrying another token, or no token at all when this
      # execution has one, belongs to a different incarnation.
      def claim_row_matches?(claim)
        return false if claim.nil?
        return false unless claim.job_id == job_id
        return true unless self.class.token_tracking?

        claim.process_token == process_token
      end

      def still_claimed?
        claim_still_held?
      rescue
        # If we can't check because the DB is unavailable, assume the claim is
        # still held so the worker can be stopped and replaced.
        true
      end
  end
end
