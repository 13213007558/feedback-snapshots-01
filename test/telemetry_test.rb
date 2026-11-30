# frozen_string_literal: true

require_relative 'test_helper'
require 'socket'

# Telemetry is an opt-in, restricted subscription interface. A logical call
# can retry and follow redirects, so these tests replay a short failure, an
# approved redirect and a final response through an in-memory fake socket.
#
# The fake transport records every request line that Excon actually writes,
# which is the ground truth the send events are compared against.
class TelemetryFakeSocket
  attr_accessor :data

  def initialize(transport)
    @transport = transport
    @lines = []
    @body = +''
  end

  def write(bytes)
    if bytes.match?(/\A[A-Z]+ /)
      @transport.receive(bytes.lines.first)
      return
    end

    # A body (or a later chunk) follows the request head; nothing to answer.
    nil
  end

  def respond(status, headers, body)
    @lines = [status + "\r\n", *headers.map { |header| header + "\r\n" }, "\r\n"]
    @body = body.dup
  end

  def readline
    line = @lines.shift
    raise EOFError, 'no more response lines' unless line

    line
  end

  def read(length)
    return nil if @body.empty?

    @body.slice!(0, length)
  end

  def remote_ip
    '127.0.0.1'
  end

  def local_port
    1
  end

  def local_address
    '127.0.0.1'
  end

  def close
    @lines = []
    @body = +''
  end

  def closed?
    false
  end
end

class TelemetryFakeTransport
  attr_reader :requests

  def initialize(&responder)
    @responder = responder
    @requests = []
    @counts = Hash.new(0)
    @socket = TelemetryFakeSocket.new(self)
  end

  def socket_for(_datum)
    @socket
  end

  def receive(line)
    @requests << line.strip
    path = line.split(' ')[1].to_s.split('?', 2).first
    @counts[path] += 1
    status, headers, body = @responder.call(path, @counts[path])
    @socket.respond(status, headers, body)
  end
end

# Routes only Excon::Connection sockets to the fake transport for tests that
# set it in fiber-local storage. Other tests fall through to the real socket.
module TelemetryFakeSocketInjection
  def socket(datum = @data)
    transport = Thread.current[:excon_telemetry_test_transport]
    return super unless transport

    transport.socket_for(datum)
  end
end
Excon::Connection.prepend(TelemetryFakeSocketInjection)

class TelemetryTimelineTest < Minitest::Test
  include WithoutProxyEnv

  REDIRECT_LOCATION = '/final?token=REDIR_QUERY_SECRET'

  def setup
    super
    @events = []
    @subscription = Excon::Telemetry.subscribe { |event| @events << event }
  end

  def teardown
    @subscription&.unsubscribe
    Thread.current[:excon_telemetry_test_transport] = nil
    Excon.stubs.clear
    super
  end

  # /start fails once with a connection reset, then redirects to /final,
  # which answers 200 'ok'. The fake counts every request line written.
  def use_failure_then_redirect_transport
    transport = TelemetryFakeTransport.new do |path, count|
      case path
      when '/start'
        raise Errno::ECONNRESET if count == 1

        ['HTTP/1.1 302 Found', ["Location: #{REDIRECT_LOCATION}", 'Content-Length: 0'], '']
      when '/final'
        ['HTTP/1.1 200 OK', ['Content-Length: 2'], 'ok']
      when '/always-fails'
        raise Errno::ECONNRESET, 'SOCKET_ERROR_SECRET'
      when '/ok'
        ['HTTP/1.1 200 OK', ['Content-Length: 2'], 'ok']
      else
        ['HTTP/1.1 404 Not Found', ['Content-Length: 0'], '']
      end
    end
    Thread.current[:excon_telemetry_test_transport] = transport
    transport
  end

  def connection
    Excon.new(
      'http://user:pass@127.0.0.1:9999',
      headers: { 'Authorization' => 'Bearer LOCAL_AUTH_SECRET' },
      middlewares: Excon.defaults[:middlewares] + [Excon::Middleware::RedirectFollower]
    )
  end

  def test_retry_and_redirect_timeline_links_the_final_response_to_its_send
    transport = use_failure_then_redirect_transport

    response = connection.post(
      path: '/start',
      query: { api_key: 'LOCAL_QUERY_SECRET' },
      body: 'LOCAL_BODY_SECRET',
      idempotent: true,
      retry_limit: 2
    )

    # Ground truth: two attempts at /start, then one GET of the redirect target.
    assert_equal 3, transport.requests.length
    assert_match(/\APOST \/start\?api_key=LOCAL_QUERY_SECRET /, transport.requests[0])
    assert_match(/\APOST \/start\?api_key=LOCAL_QUERY_SECRET /, transport.requests[1])
    assert_match(/\AGET \/final\?token=REDIR_QUERY_SECRET /, transport.requests[2])

    sends = @events.select(&:send_event?)
    results = @events.select(&:result?)
    assert_equal %i[send send send result], @events.map(&:type)

    # One send event per actual write, with stable call/send identifiers.
    assert_equal 3, sends.length
    assert_equal 1, sends.map(&:parent_id).uniq.length
    assert_equal 3, sends.map(&:send_id).uniq.length
    assert_equal [1, 2, 1], sends.map(&:attempt) # retry within hop 0, then hop 1
    assert_equal [0, 0, 1], sends.map(&:hop)
    assert_equal %i[post post get], sends.map(&:http_method)
    assert_equal ['/start', '/start', '/final'], sends.map(&:path)

    # Exactly one terminal result, attached to the send that produced it.
    assert_equal 1, results.length
    result = results.first
    assert_equal :success, result.state
    assert_equal 200, result.http_status
    assert_equal sends.first.parent_id, result.parent_id
    assert_equal sends.last.send_id, result.send_id
    assert_equal [1, 1], [result.hop, result.attempt]
    assert_equal [:get, '/final'], [result.http_method, result.path]

    assert_equal 200, response.status
    assert_equal 'ok', response.body
  end

  def test_exhausted_retries_emit_one_terminal_failure
    use_failure_then_redirect_transport

    assert_raises(Excon::Error::Socket) do
      connection.get(path: '/always-fails', idempotent: true, retry_limit: 2)
    end

    sends = @events.select(&:send_event?)
    results = @events.select(&:result?)
    assert_equal 2, sends.length
    assert_equal [1, 2], sends.map(&:attempt)
    assert_equal 1, results.length
    assert_equal :failure, results.first.state
    assert_nil results.first.http_status
    assert_equal sends.last.send_id, results.first.send_id
  end

  def test_events_do_not_carry_or_reference_the_original_request
    use_failure_then_redirect_transport
    conn = connection

    conn.post(
      path: '/start',
      query: { api_key: 'LOCAL_QUERY_SECRET' },
      body: 'LOCAL_BODY_SECRET',
      idempotent: true,
      retry_limit: 2
    )

    secrets = %w[
      LOCAL_AUTH_SECRET LOCAL_QUERY_SECRET LOCAL_BODY_SECRET
      REDIR_QUERY_SECRET SOCKET_ERROR_SECRET
    ]
    @events.each do |event|
      # The restricted event has no member that can hold the request, its
      # response, headers, body, query or an exception.
      assert_equal %i[
        type parent_id send_id hop attempt http_method scheme host port path state http_status
      ], event.to_h.keys
      %i[request response headers body query error connection stack].each do |name|
        refute event.respond_to?(name), "event should not expose ##{name}"
      end

      secrets.each { |secret| refute_includes event.inspect, secret }

      event.to_h.each_value do |value|
        assert value.nil? || value.is_a?(String) || value.is_a?(Symbol) || value.is_a?(Integer)
      end
      assert event.frozen?
    end

    # The original request still holds the local debugging values.
    assert_equal 'pass', conn.data[:password]
    assert_equal 'Bearer LOCAL_AUTH_SECRET', conn.data[:headers]['Authorization']
  end

  def test_ordinary_calls_do_not_require_a_subscriber
    @subscription.unsubscribe
    @subscription = nil
    assert_equal false, Excon::Telemetry.enabled?
    use_failure_then_redirect_transport

    response = connection.get(path: '/ok')

    assert_equal 200, response.status
    assert_empty @events
  end
end

# A broken subscriber is out-of-band: it must not change the request's
# outcome, stop other subscribers, or duplicate the terminal event.
class TelemetrySubscriberFailureTest < Minitest::Test
  include WithoutProxyEnv

  def setup
    super
    @events = []
    @received = []
    transport = TelemetryFakeTransport.new do |_path, _count|
      ['HTTP/1.1 200 OK', ['Content-Length: 2'], 'ok']
    end
    Thread.current[:excon_telemetry_test_transport] = transport
  end

  def teardown
    Thread.current[:excon_telemetry_test_transport] = nil
    super
  end

  def test_raising_subscriber_does_not_change_success_or_duplicate_the_result
    good = Excon::Telemetry.subscribe { |event| @events << event }
    raiser = Excon::Telemetry.subscribe do |_event|
      @received << :called
      raise 'SUBSCRIBER_SECRET'
    end

    response = Excon.new('http://127.0.0.1:9999').get(path: '/ok')

    assert_equal 200, response.status
    assert_equal 'ok', response.body
    assert_equal 2, @received.length # both events were delivered to the raiser
    assert_equal %i[send result], @events.map(&:type)
    assert_equal 1, @events.count(&:result?)
    assert_equal :success, @events.find(&:result?).state
  ensure
    good&.unsubscribe
    raiser&.unsubscribe
  end

  def test_subscribe_requires_a_handler
    assert_raises(ArgumentError) { Excon::Telemetry.subscribe }
  end
end
