require 'ostruct'

# An in-memory backend suitable only for testing. Tries to behave as if it were an ORM.
module Delayed
  module Backend
    module Test
      class Job
        attr_accessor :id
        attr_accessor :priority
        attr_accessor :attempts
        attr_accessor :handler
        attr_accessor :last_error
        attr_accessor :run_at
        attr_accessor :locked_at
        attr_accessor :locked_by
        attr_accessor :failed_at
        attr_accessor :queue
        attr_accessor :claim_token

        include Delayed::Backend::Base

        cattr_accessor :id
        self.id = 0

        def initialize(hash = {})
          self.attempts = 0
          self.priority = 0
          self.id = (self.class.id += 1)
          hash.each { |k, v| send(:"#{k}=", v) }
        end

        def self.all
          @jobs ||= []
        end

        # Every reservation (claim) ever taken, including the worker and token
        # involved. Survives job destruction so a finished claim stays auditable.
        def self.claim_history
          @claim_history ||= []
        end

        # Results reported by a claim that was no longer current when it
        # reported. Kept separate so a superseded claim's result is queryable
        # without mutating the live claim.
        def self.stale_claim_reports
          @stale_claim_reports ||= []
        end

        def self.reset_claim_audit!
          claim_history.clear
          stale_claim_reports.clear
        end

        def self.count
          all.size
        end

        def self.delete_all
          all.clear
        end

        def self.create(attrs = {})
          new(attrs).tap do |o|
            o.save
          end
        end

        def self.create!(*args)
          create(*args)
        end

        def self.clear_locks!(worker_name)
          all.select { |j| j.locked_by == worker_name }.each do |j|
            j.locked_by = nil
            j.locked_at = nil
            j.claim_token = nil
          end
        end

        # Find a few candidate jobs to run (in case some immediately get locked by others).
        def self.find_available(worker_name, limit = 5, max_run_time = Worker.max_run_time) # rubocop:disable CyclomaticComplexity, PerceivedComplexity
          jobs = all.select do |j|
            j.run_at <= db_time_now &&
              (j.locked_at.nil? || j.locked_at < db_time_now - max_run_time || j.locked_by == worker_name) &&
              !j.failed?
          end
          jobs.select! { |j| j.priority <= Worker.max_priority } if Worker.max_priority
          jobs.select! { |j| j.priority >= Worker.min_priority } if Worker.min_priority
          jobs.select! { |j| Worker.queues.include?(j.queue) } if Worker.queues.any?
          jobs.sort_by! { |j| [j.priority, j.run_at] }[0..limit - 1]
        end

        # Lock this job for this worker.
        # Returns true if we have the lock, false otherwise.
        def lock_exclusively!(_max_run_time, worker)
          now = self.class.db_time_now
          if locked_by != worker
            # We don't own this job so we will update the locked_by name and the locked_at
            self.locked_at = now
            self.locked_by = worker
          end

          # Every successful reservation is a fresh claim, even when the same
          # worker re-locks an expired job, so the fencing token always changes.
          establish_claim!
          self.class.claim_history << {
            :job_id => id,
            :worker => worker,
            :token => claim_token,
            :at => now,
            :outcome => :claimed
          }

          true
        end

        # Rejected results are retained against the claim that produced them
        # rather than being applied to the live claim.
        def record_stale_claim!(presented_token, reason, details = {})
          super
          self.class.stale_claim_reports << details.merge(
            :job_id => id,
            :presented_token => presented_token,
            :current_token => claim_token,
            :reason => reason,
            :at => self.class.db_time_now
          )
        end

        def mark_claim_outcome!(token, outcome, details = {})
          return if token.nil?

          entry = self.class.claim_history.reverse.detect do |claim|
            claim[:token] == token && claim[:job_id] == id
          end
          return unless entry

          entry[:outcome] = outcome
          entry[:details] = details unless details.empty?
        end

        def self.db_time_now
          Time.current
        end

        def destroy
          self.class.all.delete(self)
        end

        def save
          self.run_at ||= Time.current

          self.class.all << self unless self.class.all.include?(self)
          true
        end

        def save!
          save
        end

        def reload
          reset
          self
        end
      end
    end
  end
end
