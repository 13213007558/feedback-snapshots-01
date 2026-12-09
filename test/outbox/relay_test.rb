# frozen_string_literal: true

require_relative "outbox_helper"

class OutboxRelayTest < Minitest::Test
  include OutboxTestSetup

  def test_delivers_pending_rows_and_marks_them
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    delivered = @relay.run_once
    assert_equal 1, delivered
    entry.reload
    assert_equal Sidekiq::Outbox::Entry::DELIVERED, entry.status
    assert_equal "old", entry.endpoint
    assert_equal 1, @old_redis.queue_depth("default")
  end

  def test_unhealthy_endpoint_is_skipped_without_touching_its_rows
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    @old_redis.fail!(100)

    @relay.run_once
    entry.reload
    assert_equal Sidekiq::Outbox::Entry::PENDING, entry.status
    assert_equal 0, entry.attempts, "the row is simply not claimed while the target is down"
    assert_nil entry.claimed_by
    assert_equal 0, @old_redis.queue_depth("default")

    @old_redis.fail!(0)
    @relay.run_once
    assert_equal Sidekiq::Outbox::Entry::DELIVERED, entry.reload.status
    assert_equal 1, @old_redis.queue_depth("default"),
      "a temporarily unavailable target must not lose the committed job"
  end

  def test_delivery_error_marks_backoff_when_row_was_claimed
    # A target can pass PING but fail the actual push (e.g. failover mid-call).
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    claimed = Sidekiq::Outbox::Entry.claim(1)
    assert_equal [entry.id], claimed.map(&:id)

    @old_redis.fail!(100)
    outcome = @relay.deliver(entry)
    assert_equal :retry, outcome
    entry.reload
    assert_equal Sidekiq::Outbox::Entry::PENDING, entry.status
    assert_equal 1, entry.attempts
    assert entry.available_at > Time.now - 1
  end

  def test_repeated_delivery_failures_eventually_park_row_as_failed
    relay = Sidekiq::Outbox::Relay.new(registry: @registry, pusher: @pusher,
                                       max_attempts: 3, poll_interval: 0.01)
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    @old_redis.fail!(100)

    3.times do
      Sidekiq::Outbox::Entry.claim(1)
      relay.deliver(entry.reload)
    end

    assert_equal Sidekiq::Outbox::Entry::FAILED, entry.reload.status
    assert_equal 0, @old_redis.queue_depth("default")

    @old_redis.fail!(0)
    Sidekiq::Outbox::Entry.requeue([entry.id])
    relay.run_once
    assert_equal Sidekiq::Outbox::Entry::DELIVERED, entry.reload.status
    assert_equal 1, @old_redis.queue_depth("default")
  end

  def test_crash_between_redis_push_and_db_commit_does_not_duplicate
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    # First delivery succeeds in Redis but the process dies before the status
    # update: emulate by pushing through the pusher while leaving the row pending.
    @pusher.push(entry.decoded_payload, pool: FakePool.new(@old_redis))
    assert_equal Sidekiq::Outbox::Entry::PENDING, entry.reload.status

    # The lease expires, another sweep claims the row; Redis dedupe suppresses
    # the duplicate copy but the row still reaches DELIVERED.
    entry.update!(claimed_at: Time.now - Sidekiq::Outbox::Entry::LEASE_SECONDS - 1)
    @relay.run_once
    assert_equal Sidekiq::Outbox::Entry::DELIVERED, entry.reload.status
    assert_equal 1, @old_redis.queue_depth("default")
  end

  def test_backoff_grows_exponentially_up_to_cap
    relay = Sidekiq::Outbox::Relay.new(registry: @registry, pusher: @pusher)
    assert_in_delta 1, relay.send(:backoff_for, 1), 0.01
    assert_in_delta 2, relay.send(:backoff_for, 2), 0.01
    assert_in_delta 300, relay.send(:backoff_for, 99), 0.01
  end

  def test_relay_run_loop_stops_cleanly
    relay = Sidekiq::Outbox::Relay.new(registry: @registry, pusher: @pusher, poll_interval: 0.02)
    thread = Thread.new { relay.run }
    sleep 0.05
    relay.stop
    thread.join(2)
    refute thread.alive?
  end

  def test_sweep_survives_total_outage_and_keeps_all_promises
    5.times { Sidekiq::Outbox::Entry.create_for_job!(payload_for) }
    @old_redis.fail!(100)
    @relay.run_once
    assert_equal 5, Sidekiq::Outbox::Entry.where(status: Sidekiq::Outbox::Entry::PENDING).count
    assert_equal 0, @old_redis.queue_depth("default")
    assert Sidekiq::Outbox::Entry.all.all? { |entry| entry.attempts.zero? }
  end

  def test_other_endpoint_keeps_draining_when_one_endpoint_is_down
    old_entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for("HardJob", ["old"]), target: "old")
    new_entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for("HardJob", ["new"]), target: "new")
    @old_redis.fail!(100)

    delivered = @relay.run_once
    assert_equal 1, delivered
    assert_equal 0, @old_redis.queue_depth("default")
    assert_equal 1, @new_redis.queue_depth("default")
    assert_equal Sidekiq::Outbox::Entry::PENDING, old_entry.reload.status
    assert_equal Sidekiq::Outbox::Entry::DELIVERED, new_entry.reload.status
  end
end

class OutboxScheduledRelayTest < Minitest::Test
  include OutboxTestSetup

  def test_scheduled_job_delivered_to_schedule_set_when_due
    future = Time.now.to_f + 600
    payload = payload_for.merge("at" => future)
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload, available_at: Time.now)
    @relay.run_once
    assert_equal Sidekiq::Outbox::Entry::DELIVERED, entry.reload.status
    assert_equal 1, @old_redis.schedules.fetch("schedule", {}).size
    assert_equal 0, @old_redis.queue_depth("default")
  end

  def test_scheduled_job_not_claimed_before_its_time
    future = Time.now.to_f + 600
    payload = payload_for.merge("at" => future)
    Sidekiq::Outbox::Entry.create_for_job!(payload, available_at: Time.now + 600)
    assert_equal 0, @relay.run_once
    assert_equal 0, @old_redis.schedules.fetch("schedule", {}).size
  end
end
