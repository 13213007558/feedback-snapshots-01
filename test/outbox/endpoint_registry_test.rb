# frozen_string_literal: true

require_relative "outbox_helper"

class EndpointRegistryTest < Minitest::Test
  include OutboxTestSetup

  def test_registers_named_pools_and_tracks_active_target
    assert_equal :old, @registry.active_endpoint
    assert_same @old_redis, pool_client(@registry.pool_for(:old))
    assert_equal [:old, :new].sort, @registry.endpoint_names.sort
  end

  def test_switch_changes_active_and_validates_targets
    @registry.switch(:new)
    assert_equal :new, @registry.active_endpoint
    assert_same @new_redis, pool_client(@registry.active_pool)
    assert_raises(ArgumentError) { @registry.switch(:nope) }
  end

  def test_resolve_honors_pinned_endpoint_over_active_switch
    @registry.switch(:new)
    # A row pinned to old before the switch still resolves to the old pool.
    assert_same @old_redis, pool_client(@registry.resolve("old"))
    assert_same @new_redis, pool_client(@registry.resolve(nil))
    assert_same @new_redis, pool_client(@registry.resolve(""))
  end

  def test_shutdown_closes_pools
    closed = []
    pool = Object.new
    pool.define_singleton_method(:shutdown) { |&block| block.call(self) }
    pool.define_singleton_method(:close) { closed << true }
    registry = Sidekiq::Outbox::EndpointRegistry.new
    registry.register(:tmp, pool: pool)
    registry.shutdown
    assert_equal [true], closed
    assert_empty registry.endpoint_names
  end

  private

  def pool_client(pool)
    client = nil
    pool.with { |connection| client = connection }
    client
  end
end
