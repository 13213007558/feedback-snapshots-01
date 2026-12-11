# frozen_string_literal: false
require 'test/unit'
require 'drb/drb'

module DRbTests
  # These tests cover the lifecycle of objects that the server exposes through
  # weak references while reads are in flight:
  #
  # * an already accepted read must keep the object it resolved alive for the
  #   whole invocation, even if the application retires that object (for
  #   example by replacing a same-named service) and a GC cycle runs;
  # * new reads only see the current object, and replacing an object under the
  #   same name never invalidates a reference that is still being used;
  # * once the invocation finishes the extra reference is released, so the
  #   retired object becomes unresolvable after a collection cycle as before.
  class TestInflightObjectPinning < Test::Unit::TestCase
    def setup
      @space = DRb::DRB_OBJECT_SPACE
    end

    # Export an object and return only its integer reference, so the weak map
    # is the sole remaining link once this method returns.
    def weak_only_reference
      obj = Object.new
      @space.to_id(obj)
    end

    def test_unpinned_retired_object_is_collected
      ref = weak_only_reference
      GC.start
      assert_raise(RangeError) { @space.to_obj(ref) }
    end

    def test_pinned_object_survives_collection_during_invocation
      obj = Object.new
      ref = @space.to_id(obj)

      @space.pin([obj]) do
        obj = nil
        GC.start
        assert_nothing_raised { assert_equal(ref, @space.to_obj(ref).__id__) }
      end
    end

    def test_pin_is_released_after_invocation_completes
      obj = Object.new
      ref = @space.to_id(obj)

      @space.pin([obj]) { }
      obj = nil
      GC.start
      assert_raise(RangeError) { @space.to_obj(ref) }
    end

    def test_pin_ignores_values_not_held_by_object_space
      ran = false
      @space.pin([123, "value", :sym, nil, [1, 2], {a: 1}]) { ran = true }
      assert(ran)
    end

    def test_pin_propagates_block_result_and_exceptions
      assert_equal(:done, @space.pin([Object.new]) { :done })
      assert_raise(RuntimeError) do
        @space.pin([Object.new]) { raise "boom" }
      end
    end

    def test_concurrent_invocations_release_their_own_pins
      first = Object.new
      first_ref = @space.to_id(first)
      entered = Thread::Queue.new
      leave = Thread::Queue.new

      outer = Thread.new do
        @space.pin([first]) do
          entered << true
          leave.pop
        end
      end
      entered.pop

      # A nested invocation finishes and releases its own pin while the outer
      # invocation is still active.  Only the integer id escapes this helper,
      # so once it returns nothing strongly references the nested object.
      second_ref = pin_in_nested_invocation
      GC.start
      assert_raise(RangeError) { @space.to_obj(second_ref) }

      # The outer invocation still protects its own object.
      assert_equal(first_ref, @space.to_obj(first_ref).__id__)

      leave << true
      outer.join
    end

    def pin_in_nested_invocation
      obj = Object.new
      ref = @space.to_id(obj)
      @space.pin([obj]) { }
      ref
    end

    class ReplaceableService
      include DRb::DRbUndumped

      def initialize(name)
        @name = name
      end

      attr_reader :name

      def slow_read(delay)
        GC.start
        sleep delay
        "result-from-#{@name}"
      end
    end

    class Registry
      include DRb::DRbUndumped

      def initialize
        @map = {}
      end

      def publish(key, name)
        @map[key] = ReplaceableService.new(name)
      end

      def replace(key, name)
        @map[key] = ReplaceableService.new(name)
      end

      def [](key)
        @map[key]
      end

      def collect
        GC.start
        :collected
      end
    end

    def test_accepted_read_completes_after_same_named_replacement
      registry = Registry.new
      registry.publish("svc", "OLD")
      DRb.start_service("druby://localhost:0", registry)
      remote = DRbObject.new_with_uri(DRb.uri)

      old_service = remote["svc"]
      in_flight = Thread.new { old_service.slow_read(0.3) }
      sleep 0.05

      remote.replace("svc", "NEW")
      remote.collect

      assert_equal("result-from-OLD", in_flight.value)
      assert_equal("NEW", remote["svc"].name)
    rescue Errno::EACCES, Errno::EPERM
      omit "local socket binding is not permitted in this environment"
    ensure
      DRb.stop_service rescue nil
      DRb::DRbConn.stop_pool rescue nil
    end
  end
end
