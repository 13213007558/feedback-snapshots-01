# frozen_string_literal: true
require "test/unit"
require "webrick"
require_relative "utils"

class TestWEBrickHTTPServerTemporaryMount < Test::Unit::TestCase
  class RecordingServlet < WEBrick::HTTPServlet::AbstractServlet
    class << self
      attr_accessor :calls, :entered
      def reset
        @calls = []
        @entered = []
      end
    end
    reset

    def initialize(server, name, body = nil, block = nil)
      super(server)
      @name = name
      @body = body
      @block = block
    end

    def do_GET(req, res)
      self.class.calls << [@name, @body]
      self.class.entered << @name
      @block&.call(req, res, @name)
      res.status = 200
      res["Content-Type"] = "text/plain"
      res.body = @body || @name
    end
  end

  def setup
    RecordingServlet.reset
    @server = WEBrick::HTTPServer.new(
      :Logger => WEBrick::Log.new(File::NULL),
      :DoNotListen => true,
      :AccessLog => [],
    )
  end

  def teardown
    @server.shutdown
    WEBrick::Utils::TimeoutHandler.terminate
    super
  end

  def request(path)
    req = WEBrick::HTTPRequest.new(@server.config)
    req.instance_variable_set(:@request_method, "GET")
    req.instance_variable_set(:@unparsed_uri, path)
    req.instance_variable_set(:@request_uri, URI.parse("http://example.test#{path}"))
    req.instance_variable_set(:@path, path)
    req.instance_variable_set(:@script_name, "")
    req.instance_variable_set(:@path_info, path)
    req.instance_variable_set(:@http_version, WEBrick::HTTPVersion.new("1.1"))
    res = WEBrick::HTTPResponse.new(@server.config)
    @server.service(req, res)
    res
  end

  def wait_until(timeout = 3)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      flunk "condition not met within #{timeout}s" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.01
    end
    true
  end

  # The two requests below both target /admin but must reach different
  # servlets: the first enters the still-live temporary mount, while the
  # second arrives after expiry and must not enter the old servlet at all.
  def test_dispatches_two_requests_to_the_servlet_actually_invoked
    lease = @server.mount_temporary(
      "/admin", RecordingServlet, ["old-admin"], ttl: 0.1, drain_timeout: 0.3
    )

    first = request("/admin")
    assert_equal(200, first.status)
    assert_equal("old-admin", first.body)
    assert_equal([["old-admin", nil]], RecordingServlet.calls)
    assert_equal(["old-admin"], RecordingServlet.entered)
    assert_same(lease, @server.lookup_mount("/admin")[0].lease)
    assert_true(lease.accepting?)
    assert_true(lease.scheduled?)

    sleep 0.25

    # The mount no longer accepts, but stays mounted for the drain window so
    # requests that already entered can finish and new ones get 503 instead
    # of falling through to a parent mount.
    assert_false(lease.accepting?)
    assert_true(lease.expired?)
    assert_false(lease.closed?)
    assert_same(lease, @server.lookup_mount("/admin")[0].lease)
    assert_nil(@server.search_servlet("/admin"))

    err = assert_raise(WEBrick::HTTPStatus::ServiceUnavailable){ request("/admin") }
    assert_match(/temporarily unavailable/, err.message)

    # Only the first request actually entered the servlet.
    assert_equal([["old-admin", nil]], RecordingServlet.calls)
    assert_equal(["old-admin"], RecordingServlet.entered)

    # After the drain window closes the mount itself is cleaned up.
    wait_until { lease.closed? }
    assert_nil(@server.lookup_mount("/admin")[0])
    assert_raise(WEBrick::HTTPStatus::NotFound){ request("/admin") }
  end

  def test_inflight_request_gets_grace_period_and_old_cleanup_does_not_remove_remount
    gate = Queue.new
    release = Queue.new
    blocker = proc do |_req, _res, _name|
      gate << true
      release.pop
    end
    lease = @server.mount_temporary(
      "/admin", RecordingServlet, ["old-admin", nil, blocker],
      ttl: 0.1, drain_timeout: 1.0
    )

    worker = Thread.new { request("/admin") }
    assert_equal(true, gate.pop)

    sleep 0.2
    assert_false(lease.accepting?)
    assert_equal(1, lease.inflight)
    assert_true(lease.expired?)
    assert_false(lease.closed?)

    # Remount the same path with a normal, non-leased servlet while the old
    # request is still inside the old servlet.
    @server.mount("/admin", RecordingServlet, "new-admin")

    # Replacing the mount ends the old lease for new work immediately.
    assert_true(lease.expired?)

    # A new request goes to the replacement servlet, not the expired lease.
    second = request("/admin")
    assert_equal(200, second.status)
    assert_equal("new-admin", second.body)
    assert_equal([["old-admin", nil], ["new-admin", nil]], RecordingServlet.calls)
    assert_equal(["old-admin", "new-admin"], RecordingServlet.entered)

    # Let the in-flight request finish and the old reaper complete.
    release << true
    worker.join(2)
    assert_false(worker.alive?)

    wait_until { lease.closed? }
    assert_equal(0, lease.inflight)

    # The old lease's cleanup must not delete the replacement mount.
    entry = @server.lookup_mount("/admin")[0]
    assert_not_nil(entry)
    assert_nil(entry.lease)

    third = request("/admin")
    assert_equal("new-admin", third.body)
    assert_equal(["old-admin", "new-admin", "new-admin"], RecordingServlet.entered)
  end

  def test_expiry_rejects_new_requests_before_reaper_thread_runs
    lease = @server.mount_temporary(
      "/admin", RecordingServlet, ["old-admin"], ttl: 0.05, drain_timeout: 0.0
    )
    # Prevent the reaper from acting so admission itself must enforce expiry.
    lease.instance_variable_get(:@thread).kill
    sleep 0.08

    assert_raise(WEBrick::HTTPStatus::ServiceUnavailable){ request("/admin") }
    assert_empty(RecordingServlet.calls)
    assert_false(lease.accepting?)
  end

  def test_cancel_rejects_new_requests_and_removes_own_mount
    lease = @server.mount_temporary(
      "/ops", RecordingServlet, ["ops"], ttl: 60, drain_timeout: 0.0
    )
    assert_equal("ops", request("/ops").body)
    lease.cancel
    assert_true(lease.closed?)
    assert_nil(@server.lookup_mount("/ops")[0])
    assert_raise(WEBrick::HTTPStatus::NotFound){ request("/ops") }
  end

  def test_drain_timeout_bounds_inflight_request_and_cleanup
    gate = Queue.new
    release = Queue.new
    blocker = proc do |_req, _res, _name|
      gate << true
      release.pop
    end
    lease = @server.mount_temporary(
      "/admin", RecordingServlet, ["old-admin", nil, blocker],
      ttl: 0.05, drain_timeout: 0.15
    )
    worker = Thread.new { request("/admin") }
    assert_equal(true, gate.pop)

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    wait_until { lease.closed? }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_operator(elapsed, :>=, 0.1)
    assert_equal(1, lease.inflight)
    assert_nil(@server.lookup_mount("/admin")[0])
    assert_raise(WEBrick::HTTPStatus::NotFound){ request("/admin") }

    release << true
    worker.join(2)
    assert_false(worker.alive?)
  end

  def test_mount_temporary_validates_arguments
    assert_raise(ArgumentError) do
      @server.mount_temporary("/x", RecordingServlet, [], ttl: 1, expires_at: Time.now)
    end
    assert_raise(ArgumentError) do
      @server.mount_temporary("/x", RecordingServlet, [])
    end
    assert_raise(ArgumentError) do
      @server.mount_temporary("/x", RecordingServlet, [], ttl: 0)
    end
    assert_raise(ArgumentError) do
      @server.mount_temporary("/x", RecordingServlet, [], ttl: 1, drain_timeout: -1)
    end
    assert_raise(ArgumentError) do
      @server.mount_temporary("/x", RecordingServlet, "not-an-array", ttl: 1)
    end
  end

  def test_remount_while_live_closes_old_lease_immediately
    old = @server.mount_temporary(
      "/admin", RecordingServlet, ["old-admin"], ttl: 60, drain_timeout: 5
    )
    assert_true(old.accepting?)

    @server.mount("/admin", RecordingServlet, "normal-admin")
    assert_true(old.expired?)
    assert_true(old.closed?)

    assert_equal("normal-admin", request("/admin").body)
    assert_equal(["normal-admin"], RecordingServlet.entered)
    assert_nil(@server.lookup_mount("/admin")[0].lease)
  end
end
