# frozen_string_literal: true

require_relative '../test_helper'

# Helpers for reading parts of PrettyPrinter output, which wraps array values
# over several lines.
module LoggingHeaderAssertions
  def headers_block(message)
    message[/:headers\s*=>\s*\{.*?\n\s*\}/m]
  end

  def header_values(message, key)
    message[/#{Regexp.escape(key)}.*?\n\s*\]/m]
  end
end

class LoggingInstrumentorTest < Minitest::Test
  include WithoutProxyEnv
  include LoggingHeaderAssertions

  # Logger's default format, e.g. "I, [2026-10-21T13:03:07.183517 #496]  INFO -- : "
  PREFIX = /I, \[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6} ##{Process.pid}\]  INFO -- : /

  # Any object responding to #info works as a logger.
  class TestLogger
    attr_reader :messages

    def initialize
      @messages = []
    end

    def info(message)
      @messages << message
    end
  end

  def setup
    super
    Excon.stub({ method: :get }, { body: 'body', status: 200 })
  end

  def teardown
    Excon.stubs.clear
    super
  end

  def test_logs_request_and_response_to_given_logger
    logger = TestLogger.new
    connection = Excon.new(
      'http://127.0.0.1:9292',
      instrumentor: Excon::LoggingInstrumentor,
      logger: logger,
      mock: true
    )

    connection.request(method: :get, path: '/logger')

    assert_equal ['request: http://127.0.0.1/logger', 'response: body'], logger.messages
  end

  def test_logs_query_hash_as_query_string
    logger = TestLogger.new
    connection = Excon.new(
      'http://127.0.0.1:9292',
      instrumentor: Excon::LoggingInstrumentor,
      logger: logger,
      mock: true
    )

    connection.request(method: :get, path: '/logger', query: { test: 'test' })

    assert_equal ['request: http://127.0.0.1/logger?test=test', 'response: body'], logger.messages
  end

  def test_default_logger_writes_logger_formatted_lines_to_stderr
    connection = Excon.new(
      'http://127.0.0.1:9292',
      instrumentor: Excon::LoggingInstrumentor,
      mock: true
    )

    _, err = capture_io { connection.request(method: :get, path: '/logger') }

    lines = err.lines
    assert_equal 2, lines.length
    assert_match(%r{\A#{PREFIX}request: http://127\.0\.0\.1/logger\n\z}o, lines[0])
    assert_match(/\A#{PREFIX}response: body\n\z/o, lines[1])
  end

  def test_log_headers_defaults_to_the_standard_subset_for_request_and_response
    logger = TestLogger.new
    Excon.stub({ method: :get }, {
      body: 'body', status: 200,
      headers: { 'Content-Type' => 'text/plain', 'Set-Cookie' => 'a=1' }
    })
    connection = Excon.new(
      'http://127.0.0.1:9292',
      instrumentor: Excon::LoggingInstrumentor,
      logger: logger,
      log_headers: true,
      mock: true
    )

    connection.request(method: :get, path: '/logger',
                       headers: { 'Accept' => 'application/json', 'Authorization' => 'Bearer token' })

    request_headers = headers_block(logger.messages.first)
    response_headers = headers_block(logger.messages.last)
    assert_includes request_headers, '"accept"'
    assert_includes request_headers, '"application/json"'
    refute_includes request_headers, 'Authorization'
    refute_includes request_headers, 'Bearer token'
    assert_includes response_headers, '"content-type"'
    refute_includes response_headers, 'set-cookie'
  end

  def test_log_headers_uses_one_convention_for_casing_and_multiple_values
    logger = TestLogger.new
    connection = Excon.new(
      'http://127.0.0.1:9292',
      instrumentor: Excon::LoggingInstrumentor,
      logger: logger,
      log_headers: true,
      logged_headers: ['X-Request-Id', 'ACCEPT'],
      mock: true
    )

    connection.request(method: :get, path: '/logger',
                       headers: { 'X-REQUEST-ID' => %w[first second], 'accept' => 'application/json' })

    headers = headers_block(logger.messages.first)
    assert_includes headers, '"x-request-id"'
    assert_includes headers, '"first"'
    assert_includes headers, '"second"'
    assert_includes headers, '"accept"'
    refute_includes headers, 'X-REQUEST-ID'
  end

  def test_log_headers_nil_keeps_every_header_normalized
    logger = TestLogger.new
    connection = Excon.new(
      'http://127.0.0.1:9292',
      instrumentor: Excon::LoggingInstrumentor,
      logger: logger,
      log_headers: true,
      logged_headers: nil,
      mock: true
    )

    connection.request(method: :get, path: '/logger', headers: { 'X-Trace' => 't-1' })

    assert_includes headers_block(logger.messages.first), '"x-trace"'
    assert_includes headers_block(logger.messages.first), '"t-1"'
  end

  def test_log_headers_keeps_the_one_line_summary_then_a_pretty_print_block
    logger = TestLogger.new
    connection = Excon.new(
      'http://127.0.0.1:9292',
      instrumentor: Excon::LoggingInstrumentor,
      logger: logger,
      log_headers: true,
      mock: true
    )

    connection.request(method: :get, path: '/logger')

    assert logger.messages.first.start_with?("request: http://127.0.0.1/logger\n  ")
    assert logger.messages.last.start_with?("response: body\n  ")
  end

  def test_without_log_headers_the_original_debug_output_is_unchanged
    logger = TestLogger.new
    connection = Excon.new(
      'http://127.0.0.1:9292',
      instrumentor: Excon::LoggingInstrumentor,
      logger: logger,
      mock: true
    )

    connection.request(method: :get, path: '/logger',
                       headers: { 'X-Request-Id' => %w[a b], 'Authorization' => 'secret' })

    assert_equal ['request: http://127.0.0.1/logger', 'response: body'], logger.messages
  end
end

# Drives a real request/response through the in-process fake service and
# checks the logged headers, including a repeated (same-name, multi-value)
# header read back from the response.
class LoggingInstrumentorServerTest < Minitest::Test
  include TestServer
  include WithoutProxyEnv
  include LoggingHeaderAssertions

  test_server :webrick, 'logging_headers.ru'

  class TestLogger
    attr_reader :messages

    def initialize
      @messages = []
    end

    def info(message)
      @messages << message
    end
  end

  def test_logs_request_and_response_headers_from_a_real_exchange
    logger = TestLogger.new
    connection = Excon.new(
      "http://127.0.0.1:#{server.bind.port}",
      instrumentor: Excon::LoggingInstrumentor,
      logger: logger,
      log_headers: true,
      logged_headers: ['X-Request-Id', 'Set-Cookie']
    )

    connection.get(path: '/', headers: { 'X-Request-Id' => %w[req-1 req-2] })

    request_message, response_message = logger.messages

    # request-side repeated header keeps each value as its own array entry
    request_id = header_values(request_message, '"x-request-id"')
    assert_includes request_id, '"req-1"'
    assert_includes request_id, '"req-2"'

    # the fake service repeats Set-Cookie; the response parser joins same-name
    # response fields, so the convention still renders them as an array, and
    # the separate :cookies list keeps the two cookies distinct
    set_cookie = header_values(response_message, '"set-cookie"')
    assert_includes set_cookie, '"a=1, b=2"'
    assert_includes response_message, '"a=1"'
    assert_includes response_message, '"b=2"'
  end
end
