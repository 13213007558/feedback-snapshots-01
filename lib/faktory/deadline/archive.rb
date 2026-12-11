# frozen_string_literal: true

require "securerandom"

module Faktory
  module Deadline
    ##
    # Ties a deadline to a Faktory job class without changing the class.
    #
    #   archive = Faktory::Deadline::Archive.new(ledger: Faktory::Deadline.ledger)
    #   archive.push(PageJob, ["catalog-1"], key: "catalog-1:page-1",
    #                deadline: Time.now + 30, clients: [old, new])
    #
    # Both copies get the same artifact key and the same absolute instant.
    # Pushing an artifact whose window has passed raises {Expired}; pushing a
    # duplicate of a live artifact returns the existing plan so a retry cannot
    # mint a second result.
    class Archive
      attr_reader :ledger

      def initialize(ledger: Deadline.ledger)
        @ledger = ledger
      end

      # Build the plan for one artifact. The deadline is fixed once.
      def plan(key, deadline: nil, at: nil)
        Plan.new(key: key, deadline_at: deadline || at, ledger: @ledger)
      end

      # Push one artifact copy through a normal Job class to one or more
      # brokers. +clients+ may be a single client or an array; every client
      # receives an identical payload.
      def push(job_class, args, key:, deadline: nil, at: nil, queue: nil, clients: [])
        plan = plan(key, deadline: deadline, at: at)
        opts = {}
        opts[:queue] = queue if queue

        results = Array(clients).map do |client|
          payload = {
            "jid" => SecureRandom.hex(12),
            "jobtype" => job_class.to_s,
            "args" => args,
            "queue" => queue || "default",
            "custom" => {}
          }
          copy = plan.stamp(payload)
          if client.respond_to?(:push)
            client.push(copy)
          else
            client.with { |c| c.push(copy) }
          end
        end
        [plan, results]
      end
    end
  end
end
