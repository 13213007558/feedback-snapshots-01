# frozen_string_literal: true

require_relative "outbox_helper"

class DemoJob
  include Sidekiq::Job
  sidekiq_options "queue" => "critical", "retry" => 3

  def perform(*)
  end
end

class PlainJob
  include Sidekiq::Job

  def perform(*)
  end
end

class OutboxClientTest < Minitest::Test
  include OutboxTestSetup

  def client
    Sidekiq::Outbox::OutboxClient.new(pool: FakePool.new(@old_redis),
                                      config: Sidekiq.default_configuration)
  end

  def test_push_writes_pending_row_without_touching_redis
    jid = client.push("class" => PlainJob, "args" => [42], "queue" => "default")
    assert_match(/\A[0-9a-f]{24}\z/, jid)
    entry = Sidekiq::Outbox::Entry.find_by!(jid: jid)
    assert_equal "PlainJob", entry.job_class
    assert_equal "default", entry.queue
    assert_equal Sidekiq::Outbox::Entry::PENDING, entry.status
    payload = entry.decoded_payload
    assert_equal [42], payload["args"]
    assert_equal 0, @old_redis.queue_depth("default"),
      "the request path must never call Redis"
  end

  def test_push_inside_committed_transaction
    ActiveRecord::Base.transaction do
      client.push("class" => PlainJob, "args" => ["ok"], "queue" => "default")
    end
    assert_equal 1, Sidekiq::Outbox::Entry.count
  end

  def test_push_inside_rolled_back_transaction_creates_nothing
    assert_raises(RuntimeError) do
      ActiveRecord::Base.transaction do
        client.push("class" => PlainJob, "args" => ["nope"], "queue" => "default")
        raise RuntimeError, "rollback"
      end
    end
    assert_equal 0, Sidekiq::Outbox::Entry.count
  end

  def test_normalization_applies_job_class_options
    jid = client.push("class" => DemoJob, "args" => [1], "queue" => "critical")
    payload = Sidekiq::Outbox::Entry.find_by!(jid: jid).decoded_payload
    assert_equal 3, payload["retry"]
    assert_equal "critical", payload["queue"]
  end

  def test_explicit_jid_is_preserved
    jid = SecureRandom.hex(12)
    returned = client.push("class" => PlainJob, "args" => [], "queue" => "default", "jid" => jid)
    assert_equal jid, returned
    assert Sidekiq::Outbox::Entry.exists?(jid: jid)
  end

  def test_scheduled_push_defers_availability
    future = Time.now.to_f + 300
    jid = client.push("class" => PlainJob, "args" => [], "queue" => "default", "at" => future)
    entry = Sidekiq::Outbox::Entry.find_by!(jid: jid)
    assert entry.available_at > Time.now + 200
    assert_equal future, entry.decoded_payload["at"]
    assert_empty Sidekiq::Outbox::Entry.claim(10)
  end

  def test_push_bulk_creates_one_row_per_job
    jids = client.push_bulk("class" => PlainJob, "args" => [[1], [2], [3]], "queue" => "default")
    assert_equal 3, jids.size
    assert_equal 3, Sidekiq::Outbox::Entry.count
    assert_equal 3, Sidekiq::Outbox::Entry.distinct.count(:jid)
    assert_equal 0, @old_redis.queue_depth("default")
  end

  def test_push_bulk_rolls_back_with_the_transaction
    assert_raises(RuntimeError) do
      ActiveRecord::Base.transaction do
        client.push_bulk("class" => PlainJob, "args" => [[1], [2]], "queue" => "default")
        raise RuntimeError, "rollback bulk"
      end
    end
    assert_equal 0, Sidekiq::Outbox::Entry.count
  end

  def test_endpoint_pin_is_stored_and_consumed
    jid = client.push("class" => PlainJob, "args" => [], "queue" => "default",
                      Sidekiq::Outbox::OutboxClient::ENDPOINT_KEY => "old")
    assert_equal "old", Sidekiq::Outbox::Entry.find_by!(jid: jid).endpoint
  end

  def test_enable_makes_perform_async_use_outbox
    Sidekiq::Outbox.enable!
    begin
      jid = PlainJob.perform_async(99)
      entry = Sidekiq::Outbox::Entry.find_by!(jid: jid)
      assert_equal "PlainJob", entry.job_class
      assert_equal [99], entry.decoded_payload["args"]
    ensure
      Sidekiq.default_job_options.delete("client_class")
      Sidekiq::Outbox.instance_variable_set(:@enabled, false)
    end
  end
end
