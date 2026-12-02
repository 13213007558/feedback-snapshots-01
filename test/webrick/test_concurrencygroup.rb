# frozen_string_literal: false
require "test/unit"
require "webrick"

class TestWEBrickConcurrencyGroup < Test::Unit::TestCase
  class RequestDouble
    attr_accessor :path, :request_method, :script_name, :path_info,
                  :unparsed_uri

    def initialize(path)
      @path = path
      @unparsed_uri = path
      @request_method = "GET"
    end
  end

  class ResponseDouble
    attr_accessor :status, :body
  end

  # A servlet that parks each request on a per-path pair of queues so the
  # test can decide exactly when work starts and finishes, without sockets.
  class GatedServlet < WEBrick::HTTPServlet::AbstractServlet
    def self.gates
      @gates ||= Hash.new { |hash, key| hash[key] = [Queue.new, Queue.new] }
    end

    def do_GET(req, res)
      entered, release = self.class.gates[req.path]
      entered << :in
      release.pop
      res.status = 200
      res.body = "ok:#{req.path}"
    end
  end

  class HealthServlet < WEBrick::HTTPServlet::AbstractServlet
    def do_GET(req, res)
      res.status = 200
      res.body = "alive"
    end
  end

  class RaisingServlet < WEBrick::HTTPServlet::AbstractServlet
    def do_GET(req, res)
      raise "boom"
    end
  end

  def setup
    @log = File.open(File::NULL, "w")
  end

  def teardown
    @log.close
    GatedServlet.gates.clear
    WEBrick::Utils::TimeoutHandler.terminate
  end

  def new_server(config = {})
    WEBrick::HTTPServer.new({
      :DoNotListen => true,
      :Logger => WEBrick::Log.new(@log, WEBrick::BasicLog::WARN),
      :AccessLog => [],
      :ConcurrencyGroups => { :low => 2 }
    }.update(config))
  end

  def wait_for(path)
    entered, = GatedServlet.gates[path]
    entered.pop
  end

  def release(path)
    _, done = GatedServlet.gates[path]
    done << :go
  end

  def test_group_admits_up_to_capacity_and_rejects_the_rest
    group = WEBrick::ConcurrencyGroup.new(2, :low)
    assert_equal(2, group.capacity)
    assert_equal(2, group.available)

    assert_equal(true, group.enter)
    assert_equal(true, group.enter)
    assert_equal(0, group.available)
    assert_equal(false, group.enter)
    assert_equal(2, group.active)

    group.leave
    assert_equal(1, group.available)
    assert_equal(true, group.enter)
  end

  def test_capacity_must_be_positive
    assert_raise(ArgumentError) { WEBrick::ConcurrencyGroup.new(0) }
    assert_raise(ArgumentError) { WEBrick::ConcurrencyGroup.new(-1) }
  end

  def test_leave_without_enter_is_an_error
    group = WEBrick::ConcurrencyGroup.new(1)
    assert_raise(WEBrick::ServerError) { group.leave }
  end

  def test_servlet_group_caps_entries_and_replies_503
    server = new_server
    server.mount("/job", GatedServlet, :concurrency_group => :low)

    first = Thread.new { server.service(RequestDouble.new("/job/a"), ResponseDouble.new) }
    second = Thread.new { server.service(RequestDouble.new("/job/b"), ResponseDouble.new) }
    wait_for("/job/a")
    wait_for("/job/b")

    assert_equal(2, server.concurrency_group(:low).active)

    # The third low-priority request is overloaded and must never enter.
    overload = ResponseDouble.new
    error = assert_raise(WEBrick::HTTPStatus::ServiceUnavailable) do
      server.service(RequestDouble.new("/job/c"), overload)
    end
    assert_equal(503, error.code)
    assert_equal(2, server.concurrency_group(:low).active)
    assert_not_send([GatedServlet.gates, :key?, "/job/c"])

    release("/job/a")
    release("/job/b")
    [first, second].each(&:join)
    assert_equal(0, server.concurrency_group(:low).active)
  end

  def test_health_check_is_not_limited_by_the_group
    server = new_server
    server.mount("/job", GatedServlet, :concurrency_group => :low)
    server.mount("/health", HealthServlet)

    worker = Thread.new { server.service(RequestDouble.new("/job/x"), ResponseDouble.new) }
    wait_for("/job/x")
    assert_equal(1, server.concurrency_group(:low).active)

    # Fill the remaining slot so the group is saturated.
    extra = Thread.new { server.service(RequestDouble.new("/job/y"), ResponseDouble.new) }
    wait_for("/job/y")
    assert_equal(2, server.concurrency_group(:low).active)

    response = ResponseDouble.new
    assert_nothing_raised do
      server.service(RequestDouble.new("/health"), response)
    end
    assert_equal(200, response.status)
    assert_equal("alive", response.body)
    assert_equal(2, server.concurrency_group(:low).active)

    release("/job/x")
    release("/job/y")
    [worker, extra].each(&:join)
  end

  def test_finishing_a_request_returns_the_slot_to_the_next_request
    server = new_server
    server.mount("/job", GatedServlet, :concurrency_group => :low)

    first = Thread.new { server.service(RequestDouble.new("/job/a"), ResponseDouble.new) }
    second = Thread.new { server.service(RequestDouble.new("/job/b"), ResponseDouble.new) }
    wait_for("/job/a")
    wait_for("/job/b")

    rejected = assert_raise(WEBrick::HTTPStatus::ServiceUnavailable) do
      server.service(RequestDouble.new("/job/c"), ResponseDouble.new)
    end
    assert_equal(503, rejected.code)

    # End one ordinary request; its slot is handed back.
    release("/job/a")
    first.join
    assert_equal(1, server.concurrency_group(:low).active)

    # The next request can now enter and is processed normally.
    response = ResponseDouble.new
    successor = Thread.new do
      server.service(RequestDouble.new("/job/d"), response)
    end
    wait_for("/job/d")
    assert_equal(2, server.concurrency_group(:low).active)
    release("/job/d")
    successor.join
    assert_equal(200, response.status)
    assert_equal("ok:/job/d", response.body)

    release("/job/b")
    second.join
    assert_equal(0, server.concurrency_group(:low).active)
  end

  def test_a_servlet_error_still_returns_the_slot
    server = new_server(:ConcurrencyGroups => { :low => 1 })
    server.mount("/boom", RaisingServlet, :concurrency_group => :low)
    server.mount("/job", GatedServlet, :concurrency_group => :low)

    assert_raise(RuntimeError) do
      server.service(RequestDouble.new("/boom"), ResponseDouble.new)
    end
    assert_equal(0, server.concurrency_group(:low).active)

    # The freed slot is reusable by another servlet in the same group.
    successor = Thread.new { server.service(RequestDouble.new("/job/z"), ResponseDouble.new) }
    wait_for("/job/z")
    assert_equal(1, server.concurrency_group(:low).active)
    release("/job/z")
    successor.join
    assert_equal(0, server.concurrency_group(:low).active)
  end

  def test_mount_with_an_unknown_group_is_rejected
    server = new_server
    error = assert_raise(WEBrick::HTTPServerError) do
      server.mount("/job", GatedServlet, :concurrency_group => :missing)
    end
    assert_match(/unknown concurrency group/, error.message)
  end

  def test_a_manually_built_group_can_be_registered
    server = new_server
    group = WEBrick::ConcurrencyGroup.new(1)
    server.register_concurrency_group(:manual, group)
    assert_same(group, server.concurrency_group(:manual))

    server.mount("/job", GatedServlet, :concurrency_group => group)
    worker = Thread.new { server.service(RequestDouble.new("/job/m"), ResponseDouble.new) }
    wait_for("/job/m")
    assert_equal(1, group.active)
    release("/job/m")
    worker.join
    assert_equal(0, group.active)
  end

  def test_mounts_without_a_group_are_never_throttled
    server = new_server
    server.mount("/health", HealthServlet)

    3.times do
      response = ResponseDouble.new
      server.service(RequestDouble.new("/health"), response)
      assert_equal(200, response.status)
    end
  end
end
