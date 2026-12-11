require_relative '../lib/helper'
require 'drb/drb'

class TestDRbFrontGeneration < Test::Unit::TestCase
  class Service
    include DRb::DRbUndumped

    def initialize(value)
      @value = value
    end

    attr_reader :value

    def status
      "status-#{@value}"
    end

    def detail
      "detail-#{@value}"
    end

    attr_accessor :helper

    # Yields to the client, then reports which front this invocation is
    # still running against.
    def version_after_callback
      yield
      [@value, DRb.front.equal?(self)]
    end
  end

  # A non-front object served by the same server.
  class Helper
    include DRb::DRbUndumped

    def initialize(server)
      @server = server
    end

    def version_after_callback
      yield
      DRb.front.value
    end
  end

  def setup
    @front = Service.new('v1')
    @server = DRb::DRbServer.new('druby://127.0.0.1:0', @front)
  end

  def teardown
    @server.stop_service if @server.alive?
    DRb::DRbConn.stop_pool
  end

  def test_front_handout_names_the_generation_it_was_lent_from
    ref = @server.to_id(@front)
    assert(DRb::DRbFrontRef.ref?(ref))
    assert_same(@front, @server.to_obj(ref))

    generation = @server.replace_front(Service.new('v2'))
    assert_equal(1, generation)

    # The handed-out reference keeps resolving the object it was lent
    # from, even though the URI now serves a different front.
    assert_same(@front, @server.to_obj(ref))
    assert_equal('status-v1', @server.to_obj(ref).status)
    assert_equal('detail-v1', @server.to_obj(ref).detail)

    # A reference with no object id follows the newly published front.
    assert_equal('status-v2', @server.to_obj(nil).status)
  end

  def test_revoked_generation_is_not_reachable_for_new_lookups
    ref = @server.to_id(@front)
    @server.replace_front(Service.new('v2'))

    assert_equal([0], @server.revoke_front)
    assert_equal([1], @server.front_generations)
    assert(!@server.front_generation?(0))

    assert_raise(DRb::DRbFrontRevoked) { @server.to_obj(ref) }
    assert_equal('status-v2', @server.to_obj(nil).status)
  end

  def test_revoked_object_is_not_re_exported_with_a_live_generation
    old = @front
    @server.replace_front(Service.new('v2'))
    @server.revoke_front

    # The object is still alive here, so it must not acquire the current
    # generation just because it is handed out again.
    ref = @server.to_id(old)
    assert(DRb::DRbFrontRef.ref?(ref))
    assert_equal(0, DRb::DRbFrontRef.generation(ref))
    assert_raise(DRb::DRbFrontRevoked) { @server.to_obj(ref) }
  end

  def test_replacing_and_revoking_keeps_generation_table_bounded
    20.times { |i| @server.replace_front(Service.new("v#{i}")) }
    @server.revoke_front
    assert_equal([20], @server.front_generations)
  end

  def test_legacy_nil_reference_matches_current_front
    uri = @server.uri
    legacy = DRbObject.new_with(uri, nil)
    current = DRbObject.new_with(uri, @server.to_id(@front))

    assert_nil(legacy.__drbref)
    assert_equal(legacy, current)
    assert_equal(current, legacy)
    assert_equal(legacy.hash, current.hash)
  end

  def test_invocation_on_non_front_object_pins_front_version
    omit('fork is not available') unless Process.respond_to?(:fork)

    ready_r, ready_w = IO.pipe
    stop_r, stop_w = IO.pipe

    pid = fork do
      ready_r.close
      stop_w.close
      front = Service.new('v1')
      server = DRb::DRbServer.new('druby://127.0.0.1:0', front)
      helper = Helper.new(server)
      front.helper = helper
      control = DRb::DRbServer.new('druby://127.0.0.1:0', Class.new do
        define_method(:initialize) { |s| @s = s }
        define_method(:publish) { |v| @s.replace_front(Service.new(v)) }
      end.new(server))
      ready_w.puts("#{server.uri} #{control.uri}")
      ready_w.close
      stop_r.read
      server.stop_service
      control.stop_service
    end

    ready_w.close
    stop_r.close
    uris = ready_r.gets.to_s.split
    omit('forked server did not start') unless uris.size == 2
    service_uri, control_uri = uris

    DRb.start_service('druby://127.0.0.1:0')
    begin
      proxy = DRbObject.new_with_uri(service_uri)
      control = DRbObject.new_with_uri(control_uri)
      helper = proxy.helper

      observed = helper.version_after_callback do
        control.publish('v2')
      end

      # The helper is not the front object, but the invocation still
      # reports the front version that was published when it started.
      assert_equal('v1', observed)
      assert_equal('status-v2', proxy.status)
    ensure
      DRb.stop_service
      DRb::DRbConn.stop_pool
      stop_w.close
      Process.wait(pid)
    end
  end

  def test_single_invocation_sees_one_front_version
    omit('fork is not available') unless Process.respond_to?(:fork)

    ready_r, ready_w = IO.pipe
    stop_r, stop_w = IO.pipe
    pid = fork do
      ready_r.close
      stop_w.close
      server = DRb::DRbServer.new('druby://127.0.0.1:0', Service.new('v1'))
      control = DRb::DRbServer.new('druby://127.0.0.1:0', Class.new do
        define_method(:initialize) { |s| @s = s }
        define_method(:publish) { |v| @s.replace_front(Service.new(v)) }
      end.new(server))
      ready_w.puts("#{server.uri} #{control.uri}")
      ready_w.close
      stop_r.read
      server.stop_service
      control.stop_service
    end

    ready_w.close
    stop_r.close
    uris = ready_r.gets.to_s.split
    omit('forked server did not start') unless uris.size == 2
    service_uri, control_uri = uris

    DRb.start_service('druby://127.0.0.1:0')
    begin
      proxy = DRbObject.new_with_uri(service_uri)
      control = DRbObject.new_with_uri(control_uri)

      # One invocation replaces the front through a callback and then
      # reads its own front again: it must still be the version the call
      # started with.
      observed = proxy.version_after_callback do
        control.publish('v2')
        :switched
      end
      assert_equal(['v1', true], observed)
      assert_equal('status-v2', proxy.status)
    ensure
      DRb.stop_service
      DRb::DRbConn.stop_pool
      stop_w.close
      Process.wait(pid)
    end
  end
end
