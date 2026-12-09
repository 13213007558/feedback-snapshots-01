# frozen_string_literal: true

require_relative "outbox_helper"

class RedisPusherTest < Minitest::Test
  include OutboxTestSetup

  def test_pushes_job_to_queue_and_sets_dedupe_key
    payload = payload_for
    enqueued = @pusher.push(payload, pool: FakePool.new(@old_redis))
    assert enqueued
    assert_equal [payload["jid"]], @old_redis.queued_jids("default")
    assert_includes @old_redis.queues, "default"
    assert @old_redis.dedup.key?("sidekiq:outbox:dedup:#{payload["jid"]}")
  end

  def test_second_push_with_same_jid_is_deduped
    payload = payload_for
    assert @pusher.push(payload, pool: FakePool.new(@old_redis))
    again = @pusher.push(payload, pool: FakePool.new(@old_redis))
    refute again, "a retried delivery must not enqueue a second copy"
    assert_equal 1, @old_redis.queue_depth("default")
  end

  def test_dedupe_holds_across_different_pusher_instances
    payload = payload_for
    Sidekiq::Outbox::RedisPusher.new.push(payload, pool: FakePool.new(@old_redis))
    refute Sidekiq::Outbox::RedisPusher.new.push(payload, pool: FakePool.new(@old_redis))
    assert_equal 1, @old_redis.queue_depth("default")
  end

  def test_scheduled_job_lands_in_schedule_zset
    payload = payload_for.merge("at" => Time.now.to_f + 600)
    assert @pusher.push(payload, pool: FakePool.new(@old_redis))
    assert_equal 1, @old_redis.schedules.fetch("schedule", {}).size
    assert_equal 0, @old_redis.queue_depth("default")
  end

  def test_dedupe_ttl_is_configured
    pusher = Sidekiq::Outbox::RedisPusher.new(ttl_seconds: 123)
    pusher.push(payload_for, pool: FakePool.new(@old_redis))
    assert_equal 123, @old_redis.ttls.values.last
  end

  def test_recovers_from_noscript_after_script_cache_flush
    payload = payload_for
    conn = @old_redis
    pool = FakePool.new(conn)
    @pusher.push(payload, pool: pool)
    conn.scripts.clear
    second = payload_for
    result = @pusher.push(second, pool: pool)
    assert result, "NOSCRIPT must trigger a script reload, not a failure"
    assert_equal 2, conn.queue_depth("default")
  end
end
