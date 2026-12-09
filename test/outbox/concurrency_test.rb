# frozen_string_literal: true

require_relative "outbox_helper"

# Several relay processes sharing one database must split the work without
# double-delivering. SQLite serializes writers, which is enough to exercise the
# atomic conditional UPDATE; on PostgreSQL the same statement uses row locks.
class OutboxConcurrencyTest < Minitest::Test
  include OutboxTestSetup

  def test_parallel_workers_claim_disjoint_sets
    20.times { Sidekiq::Outbox::Entry.create_for_job!(payload_for) }

    claimed_ids = Array.new(4) do |worker|
      Sidekiq::Outbox::Entry.claim(5, worker_id: "worker-#{worker}").map(&:id)
    end

    assert_equal 20, claimed_ids.flatten.size
    assert_equal 20, claimed_ids.flatten.uniq.size, "no row leased by two workers"
    assert_empty Sidekiq::Outbox::Entry.pending
  end

  def test_parallel_relays_deliver_every_job_once
    12.times { |index| Sidekiq::Outbox::Entry.create_for_job!(payload_for("PlainJob", [index]), target: "old") }

    threads = 3.times.map do
      Thread.new do
        relay = Sidekiq::Outbox::Relay.new(registry: @registry, pusher: @pusher,
                                           batch_size: 4, poll_interval: 0.01)
        5.times { relay.run_once }
      end
    end
    threads.each(&:join)

    assert_equal 12, Sidekiq::Outbox::Entry.where(status: Sidekiq::Outbox::Entry::DELIVERED).count
    jids = @old_redis.queued_jids("default")
    assert_equal 12, jids.size
    assert_equal 12, jids.uniq.size, "Redis dedupe plus disjoint leases prevent duplicates"
  end

  def test_lease_recovery_after_worker_death
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    Sidekiq::Outbox::Entry.claim(1, worker_id: "dead-worker")
    # The worker crashes before updating status. Its lease goes stale and the
    # row becomes due again.
    entry.update!(claimed_at: Time.now - Sidekiq::Outbox::Entry::LEASE_SECONDS - 5,
                  available_at: Time.now - Sidekiq::Outbox::Entry::LEASE_SECONDS - 5)

    recovered = Sidekiq::Outbox::Entry.claim(1, worker_id: "replacement")
    assert_equal [entry.id], recovered.map(&:id)
    # The replacement relay delivers the row it just leased, exactly as a
    # sweep does claim-then-deliver in one pass.
    @relay.deliver(recovered.first)
    assert_equal Sidekiq::Outbox::Entry::DELIVERED, entry.reload.status
    assert_equal 1, @old_redis.queue_depth("default")
  end
end
