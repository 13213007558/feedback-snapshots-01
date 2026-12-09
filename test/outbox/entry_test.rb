# frozen_string_literal: true

require_relative "outbox_helper"

class OutboxEntryTest < Minitest::Test
  include OutboxTestSetup

  def test_inserted_rows_are_pending_and_queryable_by_jid
    payload = payload_for
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload)
    assert_equal Sidekiq::Outbox::Entry::PENDING, entry.status
    found = Sidekiq::Outbox::Entry.find_by(jid: payload["jid"])
    assert_equal payload, found.decoded_payload
    assert_equal "HardJob", found.job_class
  end

  def test_row_commits_with_business_transaction
    ActiveRecord::Base.transaction do
      Sidekiq::Outbox::Entry.create_for_job!(payload_for("HardJob", ["committed"]))
    end
    assert_equal 1, Sidekiq::Outbox::Entry.count
  end

  def test_rolled_back_transaction_leaves_no_job
    assert_raises(RuntimeError) do
      ActiveRecord::Base.transaction do
        Sidekiq::Outbox::Entry.create_for_job!(payload_for("HardJob", ["rolled-back"]))
        raise RuntimeError, "boom, roll everything back"
      end
    end
    assert_equal 0, Sidekiq::Outbox::Entry.count,
      "a rolled-back business number must not produce an outbox row or a job"
  end

  def test_nested_transaction_rollback_removes_row
    assert_raises(RuntimeError) do
      ActiveRecord::Base.transaction do
        Sidekiq::Outbox::Entry.create_for_job!(payload_for)
        ActiveRecord::Base.transaction(requires_new: false) do
          raise RuntimeError, "inner failure"
        end
      end
    end
    assert_equal 0, Sidekiq::Outbox::Entry.count
  end

  def test_unique_jid_constraint
    payload = payload_for
    Sidekiq::Outbox::Entry.create_for_job!(payload)
    duplicate = Sidekiq::Outbox::Entry.new(
      jid: payload["jid"], job_class: "X", queue: "default",
      payload: "{}", status: 0, available_at: Time.now
    )
    assert_raises(ActiveRecord::RecordNotUnique) { duplicate.save!(validate: false) }
  end

  def test_status_transitions
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    entry.mark_delivered!("old")
    assert_equal Sidekiq::Outbox::Entry::DELIVERED, entry.reload.status
    assert_equal "old", entry.endpoint
    refute_nil entry.delivered_at

    pending = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    pending.mark_retry!(RedisClient::Error.new("down"), 30)
    assert_equal Sidekiq::Outbox::Entry::PENDING, pending.reload.status
    assert_equal 1, pending.attempts
    assert pending.available_at > Time.now
    assert_includes pending.last_error, "down"

    pending.mark_failed!(RuntimeError.new("permanent"))
    assert_equal Sidekiq::Outbox::Entry::FAILED, pending.reload.status
  end

  def test_requeue_failed_rows
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    entry.mark_failed!(RuntimeError.new("x"))
    changed = Sidekiq::Outbox::Entry.requeue([entry.id])
    assert_equal 1, changed
    assert_equal Sidekiq::Outbox::Entry::PENDING, entry.reload.status
  end

  def test_cleanup_removes_only_old_delivered_rows
    old = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    old.update!(status: Sidekiq::Outbox::Entry::DELIVERED, delivered_at: Time.now - 600)
    fresh = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    fresh.update!(status: Sidekiq::Outbox::Entry::DELIVERED, delivered_at: Time.now)
    Sidekiq::Outbox::Entry.cleanup!(older_than: 300)
    remaining = Sidekiq::Outbox::Entry.pluck(:id)
    refute_includes remaining, old.id
    assert_includes remaining, fresh.id
  end

  def test_claim_only_returns_due_rows_and_honors_limit
    entries = 3.times.map { Sidekiq::Outbox::Entry.create_for_job!(payload_for) }
    future = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    future.update!(available_at: Time.now + 60)

    claimed = Sidekiq::Outbox::Entry.claim(2, worker_id: "worker-a")
    assert_equal 2, claimed.size
    # Leased rows are excluded from the due set; only the unclaimed one remains.
    assert_equal 1, Sidekiq::Outbox::Entry.pending.count
    second = Sidekiq::Outbox::Entry.claim(10, worker_id: "worker-b")
    assert_equal [entries.third.id], second.map(&:id)
    assert_equal 4, Sidekiq::Outbox::Entry.where(status: Sidekiq::Outbox::Entry::PENDING).count
    assert_empty Sidekiq::Outbox::Entry.pending
  end

  def test_expired_lease_is_reclaimable
    entry = Sidekiq::Outbox::Entry.create_for_job!(payload_for)
    Sidekiq::Outbox::Entry.claim(1)
    assert_empty Sidekiq::Outbox::Entry.claim(1)
    entry.update!(claimed_at: Time.now - Sidekiq::Outbox::Entry::LEASE_SECONDS - 1)
    reclaimed = Sidekiq::Outbox::Entry.claim(1)
    assert_equal [entry.id], reclaimed.map(&:id)
  end
end
