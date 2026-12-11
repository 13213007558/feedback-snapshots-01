# frozen_string_literal: true

require "helper"
require "faktory/reservation"
require "faktory/fetch"

class ReservationRegistryTest < Minitest::Test
  OLD = "old:7419"
  NEW = "new:7419"

  def setup
    Faktory.reservation_registry.clear
    @registry = Faktory.reservation_registry
  end

  def test_same_jid_on_two_brokers_kept_distinct
    old_token = @registry.reserve("jid-1", OLD)
    new_token = @registry.reserve("jid-1", NEW)

    refute_equal old_token, new_token
    assert_equal 2, @registry.size
    assert @registry.validate(OLD, "jid-1", old_token)
    assert @registry.validate(NEW, "jid-1", new_token)
  end

  def test_receipt_misrouted_to_other_broker_is_rejected
    old_token = @registry.reserve("jid-1", OLD)
    @registry.reserve("jid-1", NEW)

    # The old worker's late receipt must not complete the new broker's job.
    assert_nil @registry.validate(NEW, "jid-1", old_token)
  end

  def test_unknown_or_blank_token_is_rejected
    @registry.reserve("jid-1", OLD)

    assert_nil @registry.validate(OLD, "jid-1", nil)
    assert_nil @registry.validate(OLD, "jid-1", "bogus")
    assert_nil @registry.validate(OLD, "missing", "whatever")
  end

  def test_refetch_invalidates_stale_token_but_keeps_fresh_lease
    stale = @registry.reserve("jid-1", OLD)
    fresh = @registry.reserve("jid-1", OLD)

    assert_nil @registry.validate(OLD, "jid-1", stale)
    assert @registry.validate(OLD, "jid-1", fresh)
  end

  def test_release_removes_only_the_targeted_reservation
    old_token = @registry.reserve("jid-1", OLD)
    new_token = @registry.reserve("jid-1", NEW)

    @registry.release(OLD, "jid-1")

    assert_nil @registry.validate(OLD, "jid-1", old_token)
    assert @registry.validate(NEW, "jid-1", new_token)
  end
end

class UnitOfWorkFenceTest < Minitest::Test
  class StubClient
    attr_reader :acks, :fails

    def initialize
      @acks = []
      @fails = []
    end

    def ack(jid)
      @acks << jid
      true
    end

    def fail(jid, ex)
      @fails << [jid, ex]
      true
    end
  end

  OLD = "old:7419"
  NEW = "new:7419"

  def setup
    Faktory.reservation_registry.clear
  end

  def build_uow(client, jid, broker)
    token = Faktory.reservation_registry.reserve(jid, broker)
    Faktory::UnitOfWork.new({"jid" => jid}, broker, token, client)
  end

  def test_valid_receipt_is_acked_on_origin_client_and_released
    client = StubClient.new
    uow = build_uow(client, "jid-1", OLD)

    assert_equal true, uow.acknowledge
    assert_equal ["jid-1"], client.acks
    assert_nil Faktory.reservation_registry.lookup(OLD, "jid-1")
  end

  def test_stale_receipt_after_refetch_is_not_sent
    client = StubClient.new
    uow = build_uow(client, "jid-1", OLD)
    # Lease expires and the job is re-fetched, minting a new token.
    Faktory.reservation_registry.reserve("jid-1", OLD)

    assert_equal :stale_reservation, uow.acknowledge
    assert_empty client.acks
  end

  def test_receipt_targeting_other_broker_is_not_sent
    old_client = StubClient.new
    new_client = StubClient.new
    old_uow = build_uow(old_client, "jid-1", OLD)
    build_uow(new_client, "jid-1", NEW)

    # Simulate the old worker's receipt being routed at the new broker by
    # validating against NEW while carrying the OLD reservation token.
    assert_nil Faktory.reservation_registry.validate(NEW, "jid-1", old_uow.token)
    # The old unit still completes normally on its own broker.
    assert_equal true, old_uow.acknowledge
    assert_equal ["jid-1"], old_client.acks
    assert_empty new_client.acks
  end

  def test_fail_uses_same_fence
    client = StubClient.new
    uow = build_uow(client, "jid-1", OLD)

    assert_equal true, uow.fail(RuntimeError.new("boom"))
    assert_equal [["jid-1", RuntimeError]], client.fails.map { |j, e| [j, e.class] }
  end
end
