# frozen_string_literal: true

require_relative "../spec_helper"
require "timecop"

describe "scoped retention cleanup" do
  let(:store) { ActiveSupport::Cache::MemoryStore.new }
  let(:cache) { Rack::Attack.cache }
  let(:inner_app) { lambda { |_env| [200, {}, ["Hello World"]] } }
  let(:region_a) { Rack::Attack.new(inner_app) }
  let(:region_b) { Rack::Attack.new(inner_app) }

  before do
    cache.store = store

    Rack::Attack.blocklist("allow2ban pentesters") do |request|
      Rack::Attack::Allow2Ban.filter(request.ip, maxretry: 2, findtime: 30, bantime: 60) do
        request.path.include?("scarce-resource")
      end
    end
  end

  def request(middleware, path, ip)
    middleware.call(Rack::MockRequest.env_for(path, "REMOTE_ADDR" => ip)).first
  end

  def entry(key)
    store.send(:read_entry, key)
  end

  it "deletes only expired state that stayed expired, preserving state formed after the plan" do
    Timecop.freeze(Time.at(0)) do
      # Two regions sharing one cache backend jointly trip allow2ban for the same IP
      assert_equal 200, request(region_a, "/scarce-resource", "1.2.3.4")
      assert_equal 200, request(region_b, "/scarce-resource", "1.2.3.4")
      assert_equal 403, request(region_a, "/scarce-resource", "1.2.3.4")
    end

    epoch = cache.last_epoch_time / 30
    count_key = "#{cache.prefix}:#{epoch}:allow2ban:count:1.2.3.4"
    ban_key = "#{cache.prefix}:allow2ban:ban:1.2.3.4"
    scope = ["#{epoch}:allow2ban:count:1.2.3.4", "allow2ban:ban:1.2.3.4"]

    deletes = []
    store.define_singleton_method(:delete_entry) do |key, **options|
      deletes << key
      super(key, **options)
    end

    Timecop.freeze(Time.at(61)) do
      # Region A's old state has expired but is still stored
      assert_predicate entry(count_key), :expired?
      assert_predicate entry(ban_key), :expired?

      # The cleanup plan is taken before any new request arrives
      plan = cache.plan_cleanup(scope)
      assert_equal [count_key, ban_key], plan.candidates.keys.sort

      # Another worker refreshes one of the scoped items by re-banning the IP
      assert_equal 200, request(region_b, "/scarce-resource", "1.2.3.4")
      assert_equal 200, request(region_b, "/scarce-resource", "1.2.3.4")

      # A normal request from a benign client arrives before cleanup runs
      assert_equal 200, request(region_a, "/", "5.6.7.8")

      # Only record delete actions performed by the cleanup itself
      deletes.clear

      result = cache.execute_cleanup(plan)
      assert_equal [count_key], result.deleted
      assert_equal [ban_key], result.preserved

      # Actual cache actions: only the stale count record was deleted
      assert_equal [count_key], deletes
      assert_nil entry(count_key)
      refute_predicate entry(ban_key), :expired?

      # Request disposition: the ban formed after the plan still holds
      assert_equal 403, request(region_a, "/scarce-resource", "1.2.3.4")
      assert_equal 200, request(region_a, "/", "5.6.7.8")

      # Repeated cleanup is a no-op and still preserves the refreshed state
      again = cache.execute_cleanup(plan)
      assert_empty again.deleted
      assert_equal [ban_key], again.preserved
      assert_equal [count_key], deletes
      assert_equal 403, request(region_b, "/scarce-resource", "1.2.3.4")
    end
  end

  it "does not plan deletion of currently valid state" do
    Timecop.freeze(Time.at(0)) do
      assert_equal 200, request(region_a, "/scarce-resource", "1.2.3.4")
      assert_equal 200, request(region_b, "/scarce-resource", "1.2.3.4")

      epoch = cache.last_epoch_time / 30
      scope = ["#{epoch}:allow2ban:count:1.2.3.4", "allow2ban:ban:1.2.3.4"]

      plan = cache.plan_cleanup(scope)
      assert_empty plan.candidates

      result = cache.execute_cleanup(plan)
      assert_empty result.deleted
      assert_empty result.preserved
      refute_nil entry("#{cache.prefix}:allow2ban:ban:1.2.3.4")
    end
  end

  it "gives a clear result for cache adapters that cannot prove state is unchanged" do
    legacy_store = Class.new do
      def read(key); end

      def write(key, value, options = {}); end

      def increment(key, amount, options = {}); end

      def delete(key); end
    end.new

    cache.store = legacy_store

    error = assert_raises(Rack::Attack::IncompatibleStoreError) do
      cache.plan_cleanup(["allow2ban:ban:1.2.3.4"])
    end
    assert_match(/cannot prove cached state is unchanged/, error.message)

    assert_raises(Rack::Attack::IncompatibleStoreError) do
      cache.execute_cleanup(Rack::Attack::Cache::CleanupPlan.new({}))
    end
  end
end
