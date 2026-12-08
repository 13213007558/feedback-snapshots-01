# frozen_string_literal: true

# Shared scenario code for the Sidekiq dual-Redis cutover pressure test.
# Required by both the orchestrator (pressure.rb, for the filter chain and
# data model) and the real Sidekiq worker processes (worker.rb).

require "sidekiq"
require "json"

module CutoverLab
  JOB_CLASS = "CutoverLab::IdempotentUploadJob"

  # Existing upload rule: roughly one in eight rows is rejected by the client
  # middleware. Forcing positions lets the scenario place gaps at exact spots
  # (position 0 of the timeout batch, batch boundaries, etc.).
  FILTER_MODULO = 8
  FILTER_REMAINDER = 3

  def self.filtered_position?(position, force: [])
    force.include?(position.to_i) || (position.to_i % FILTER_MODULO == FILTER_REMAINDER)
  end

  def self.build_item(run_id, wave, batch_id, position, filtered:, force_reason: nil)
    {
      "run_id" => run_id,
      "wave" => wave,
      "batch_id" => batch_id,
      "position" => position,
      "item_id" => "#{batch_id}:#{position}",
      "valid" => !filtered,
      "reason" => force_reason || (filtered ? (position.even? ? "duplicate_row" : "invalid_row") : nil)
    }
  end

  # The application's existing client-side filtering rule. Rows that fail
  # validation are stopped in the middleware and never reach a Redis queue.
  class UploadFilterMiddleware
    def call(_worker_class, message, _queue, _pool)
      business = message["args"]&.first
      if business.is_a?(Hash) && business["valid"] == false
        return nil
      end
      if business.is_a?(Hash) && business["item_id"].nil?
        return nil
      end

      yield
    end
  end

  # Business worker. The execution ledger is a Redis hash field per JID with
  # HSETNX, so even if a timed-out batch is delivered twice (same JID, same
  # backend) the business effect happens exactly once.
  class IdempotentUploadJob
    include Sidekiq::Job

    sidekiq_options(
      queue: ENV.fetch("T15_QUEUE", "t15cut"),
      retry: 0,
      backtrace: false,
      tags: ["cutover-pressure"]
    )

    def perform(business)
      # The envelope JID (set by Sidekiq::Processor from the queue payload) is
      # the job's own ID and the idempotency key. A timed-out batch is resent
      # with the identical payloads/JIDs, so the HSETNX ledger suppresses the
      # duplicate business effect.
      jid = self.jid
      raise ArgumentError, "cutover job missing its own envelope JID" if jid.nil?

      namespace = ENV.fetch("T15_NS", "t15")
      backend = ENV.fetch("T15_BACKEND", "unknown")
      record = JSON.generate(
        jid: jid,
        item_id: business["item_id"],
        batch_id: business["batch_id"],
        position: business["position"],
        wave: business["wave"],
        backend: backend,
        pid: Process.pid,
        thread: Thread.current.name || Thread.current.object_id.to_s(16),
        processed_at: Time.now.utc.iso8601(3)
      )

      Sidekiq.redis do |conn|
        won = conn.hsetnx("#{namespace}:ledger", jid, record)
        if won == 1
          conn.incr("#{namespace}:executed")
          conn.hincrby("#{namespace}:executed_by_backend", backend, 1)
        else
          conn.incr("#{namespace}:duplicate_deliveries")
          conn.hincrby("#{namespace}:duplicate_by_jid", jid, 1)
        end
        conn.sadd("#{namespace}:workers", "#{backend}:#{Process.pid}")
      end
    end
  end
end
