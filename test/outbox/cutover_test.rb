# frozen_string_literal: true

require_relative "outbox_helper"

class CutoverTest < Minitest::Test
  include OutboxTestSetup

  def setup
    super
    @client = Sidekiq::Outbox::OutboxClient.new(pool: FakePool.new(@old_redis),
                                                config: Sidekiq.default_configuration)
    @cutover = Sidekiq::Outbox::Cutover.new(@registry)
  end

  def enqueue(jid, endpoint = "old")
    @client.push("class" => "PlainJob", "args" => [jid], "queue" => "default",
                 "jid" => jid, Sidekiq::Outbox::OutboxClient::ENDPOINT_KEY => endpoint)
  end

  def test_full_cutover_every_committed_job_lands_exactly_once
    # Phase 1: old endpoint active, database keeps committing.
    old_jids = 5.times.map { |index| SecureRandom.hex(12).tap { |jid| enqueue(jid, "old") } }
    @relay.run_once
    assert_equal 5, @old_redis.queue_depth("default")
    assert_equal 0, @new_redis.queue_depth("default")

    # Phase 2: flip the registry while writers keep committing.
    @cutover.switch!(:new)
    new_jids = 4.times.map { |index| SecureRandom.hex(12).tap { |jid| enqueue(jid, "new") } }

    # Phase 3: old endpoint has a sustained outage. New-endpoint jobs keep
    # flowing while any old-pinned backlog survives and is never retargeted.
    extra_old_jid = SecureRandom.hex(12)
    # Bypass the registry switch to pin a row to the old endpoint mid-outage.
    @client.push("class" => "PlainJob", "args" => [], "queue" => "default",
                 "jid" => extra_old_jid, Sidekiq::Outbox::OutboxClient::ENDPOINT_KEY => "old")
    @old_redis.fail!(100)
    @relay.run_once
    assert_equal 5, @old_redis.queue_depth("default"), "old rows never retargeted to new"
    assert_equal 4, @new_redis.queue_depth("default"), "healthy endpoint drains despite the outage"
    assert_equal 1, Sidekiq::Outbox::Entry.where(status: Sidekiq::Outbox::Entry::PENDING).count
    assert_equal extra_old_jid, Sidekiq::Outbox::Entry.pending.first.jid

    # Endpoint recovers: the relay drains the last row, each JID exactly once.
    @old_redis.fail!(0)
    Sidekiq::Outbox::Entry.where(status: Sidekiq::Outbox::Entry::PENDING)
      .update_all(available_at: Time.now)
    @relay.run_once

    assert_equal 6, @old_redis.queue_depth("default")
    assert @cutover.drained?
    all_jids = @old_redis.queued_jids("default") + @new_redis.queued_jids("default")
    assert_equal (old_jids + new_jids + [extra_old_jid]).sort, all_jids.sort
    assert_equal 10, all_jids.uniq.size, "no job duplicated or missing across both Redis"
  end

  def test_every_business_number_has_a_real_locatable_destination
    jid = SecureRandom.hex(12)
    enqueue(jid, "old")
    @relay.run_once
    location = @cutover.locate(jid)
    assert_equal "delivered", location[:status]
    assert_equal "old", location[:endpoint]
  end

  def test_rolled_back_business_number_has_no_job_anywhere
    jid = SecureRandom.hex(12)
    assert_raises(RuntimeError) do
      ActiveRecord::Base.transaction do
        enqueue(jid, "old")
        raise RuntimeError, "rollback business tx"
      end
    end
    @relay.run_once
    assert_nil @cutover.locate(jid)
    assert_equal 0, @old_redis.queue_depth("default")
    assert_equal 0, @new_redis.queue_depth("default")
  end

  def test_long_transaction_commit_during_outage_still_delivers
    # The classic failure: a long transaction's after_commit callback fires
    # while the old Redis is gone. With the outbox the commit only touches the
    # database; delivery happens later through the relay.
    long_jid = SecureRandom.hex(12)
    @old_redis.fail!(100)
    ActiveRecord::Base.transaction do
      # ... substantial business work, represented by the enqueue ...
      enqueue(long_jid, "old")
    end

    assert_equal 1, Sidekiq::Outbox::Entry.count
    @relay.run_once
    assert_equal Sidekiq::Outbox::Entry::PENDING,
                 Sidekiq::Outbox::Entry.find_by(jid: long_jid).status
    @old_redis.fail!(0)
    Sidekiq::Outbox::Entry.update_all(available_at: Time.now)
    @relay.run_once
    assert_equal [long_jid], @old_redis.queued_jids("default")
  end

  def test_jobs_sometimes_old_sometimes_new_but_never_neither
    jids = []
    10.times do |index|
      target = index.even? ? "old" : "new"
      jid = SecureRandom.hex(12)
      enqueue(jid, target)
      jids << [jid, target]
    end
    @relay.run_once
    @relay.run_once
    jids.each do |jid, target|
      location = @cutover.locate(jid)
      assert_equal "delivered", location[:status]
      assert_equal target, location[:endpoint]
    end
    assert_equal 5, @old_redis.queue_depth("default")
    assert_equal 5, @new_redis.queue_depth("default")
  end

  def test_registry_guards_against_unknown_target
    assert_raises(ArgumentError) { @registry.switch(:phantom) }
  end

  def test_switch_tells_new_rows_where_to_go
    @registry.switch(:new)
    assert_equal :new, @registry.active_endpoint
    jid = SecureRandom.hex(12)
    # Rows without an explicit pin follow the active endpoint at relay time.
    @client.push("class" => "PlainJob", "args" => [], "queue" => "default", "jid" => jid)
    @relay.run_once
    assert_equal [jid], @new_redis.queued_jids("default")
    assert_equal "new", Sidekiq::Outbox::Entry.find_by(jid: jid).endpoint
  end
end
