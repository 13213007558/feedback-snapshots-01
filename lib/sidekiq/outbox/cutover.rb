# frozen_string_literal: true

module Sidekiq
  module Outbox
    # Orchestrates a zero-loss Redis cutover with two live endpoints and a
    # database that keeps accepting commits throughout.
    #
    # Sequence (see examples/outbox/cutover_runbook.md):
    #   1. register both :old and :new pools, keep active endpoint on :old;
    #   2. wait for the old endpoint's relay to drain its pinned backlog;
    #   3. switch!(:new) - new outbox rows now target the new endpoint;
    #   4. start the new relay, run both relays until the table is empty;
    #   5. decommission the old endpoint once every row is DELIVERED.
    #
    # Every committed business number always has exactly one outbox row and
    # the row records the endpoint that holds the job, so a job can never land
    # in neither Redis.
    class Cutover
      def initialize(registry, entry_class: Entry)
        @registry = registry
        @entry_class = entry_class
      end

      def switch!(name)
        @registry.switch(name)
      end

      # Rows still pinned to the old endpoint (created before the switch).
      def backlog_for(endpoint)
        @entry_class.where(status: Entry::PENDING, endpoint: endpoint.to_s).count
      end

      def undelivered_count
        @entry_class.where(status: [Entry::PENDING, Entry::FAILED]).count
      end

      # True when every promised job has been delivered somewhere.
      def drained?
        undelivered_count.zero?
      end

      # Where did a specific promised job go? Returns nil for a business
      # number whose transaction rolled back (no row exists).
      def locate(jid)
        row = @entry_class.find_by(jid: jid)
        return nil unless row

        {
          jid: row.jid,
          status: row.status == Entry::DELIVERED ? "delivered" : row.status == Entry::FAILED ? "failed" : "pending",
          endpoint: row.endpoint,
          queue: row.queue,
          delivered_at: row.delivered_at
        }
      end
    end
  end
end
