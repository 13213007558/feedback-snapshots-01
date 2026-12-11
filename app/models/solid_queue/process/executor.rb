# frozen_string_literal: true

module SolidQueue
  class Process
    module Executor
      extend ActiveSupport::Concern

      included do
        has_many :claimed_executions

        after_destroy :release_owned_claimed_executions
      end

      # Claims this exact registration made. A registration that carries a
      # token also ignores claims without one: those were recorded by another
      # incarnation (say, copied over with the queue table) and are not its
      # business. A registration without a token owns claims by id, which keeps
      # processes and claims from before tokens existed working.
      def owned_claimed_executions
        if claimed_executions.klass.token_tracking?
          claims = claimed_executions
          claim_token.present? ? claims.where(process_token: claim_token) : claims
        else
          claimed_executions
        end
      end

      def fail_all_claimed_executions_with(error)
        if claims_executions?
          owned_claimed_executions.fail_all_with(error)
        end
      end

      def release_all_claimed_executions
        if claims_executions?
          owned_claimed_executions.release_all
        end
      end

      private
        def claims_executions?
          kind == "Worker"
        end

        # Claims recorded before tokens existed have none, so a process without
        # a token still owns every claim made under its id.
        def claim_token
          token
        end

        def release_owned_claimed_executions
          release_all_claimed_executions
        end
    end
  end
end
