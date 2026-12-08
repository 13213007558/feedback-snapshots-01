# frozen_string_literal: true

require_relative "helper"

require "puma/app/status"
require "rack"

class TestAppStatus < PumaTest
  class FakeServer
    def initialize
      @status = :running
    end

    attr_reader :status

    def stop
      @status = :stop
    end

    def halt
      @status = :halt
    end

    def stats
      {}
    end

    def update_request_body_timeout(seconds)
      raise ArgumentError, "negative" if seconds && seconds < 0
      @request_body_timeout = seconds.nil? ? 30 : seconds
    end
  end

  def setup
    @server = FakeServer.new
    @app = Puma::App::Status.new(@server)
  end

  def lint(uri)
    app = Rack::Lint.new @app
    mock_env = Rack::MockRequest.env_for uri
    app.call mock_env
  end

  def test_bad_token
    @app.instance_variable_set(:@auth_token, "abcdef")

    status, _, _ = lint('/whatever')

    assert_equal 403, status
  end

  def test_good_token
    @app.instance_variable_set(:@auth_token, "abcdef")

    status, _, _ = lint('/whatever?token=abcdef')

    assert_equal 404, status
  end

  def test_multiple_params
    @app.instance_variable_set(:@auth_token, "abcdef")

    status, _, _ = lint('/whatever?foo=bar&token=abcdef')

    assert_equal 404, status
  end

  def test_unsupported
    status, _, _ = lint('/not-real')

    assert_equal 404, status
  end

  def test_stop
    status, _ , app = lint('/stop')

    assert_equal :stop, @server.status
    assert_equal 200, status
    assert_equal ['{ "status": "ok" }'], app.enum_for.to_a
  end

  def test_halt
    status, _ , app = lint('/halt')

    assert_equal :halt, @server.status
    assert_equal 200, status
    assert_equal ['{ "status": "ok" }'], app.enum_for.to_a
  end

  def test_stats
    status, _ , app = lint('/stats')

    assert_equal 200, status
    assert_equal ['{}'], app.enum_for.to_a
  end

  def test_alternate_location
    status, _ , _ = lint('__alternatE_location_/stats')
    assert_equal 200, status
  end

  def test_disabled_command
    @app = Puma::App::Status.new(@server, data_only: true)

    status, _ , app = lint('/stats')

    assert_equal 200, status
    assert_equal ['{}'], app.enum_for.to_a

    status, _ , app = lint('/gc-stats')

    assert_equal 200, status

    status, _ , app = lint('/stop')

    assert_equal :running, @server.status
    assert_equal 404, status
    assert_equal ['Command "stop" unavailable'], app.enum_for.to_a
  end

  def test_data_token
    @app = Puma::App::Status.new(@server, token: "admin", data_token: "readonly")

    status, _, _ = lint('/stats')
    assert_equal 403, status

    status, _, _ = lint('/stats?token=wrong')
    assert_equal 403, status

    status, _, app = lint('/stats?token=readonly')
    assert_equal 200, status
    assert_equal ['{}'], app.enum_for.to_a

    status, _, _ = lint('/gc-stats?token=readonly')
    assert_equal 200, status

    status, _, _ = lint('/stop?token=readonly')
    assert_equal 403, status
    assert_equal :running, @server.status

    status, _, _ = lint('/halt?token=readonly')
    assert_equal 403, status
    assert_equal :running, @server.status

    status, _, _ = lint('/unknown?token=readonly')
    assert_equal 403, status

    status, _, _ = lint('/stats?token=admin')
    assert_equal 200, status

    status, _, _ = lint('/stop?token=admin')
    assert_equal 200, status
    assert_equal :stop, @server.status
  end

  def test_data_token_none
    @app = Puma::App::Status.new(@server, token: "admin", data_token: :none)

    status, _, app = lint('/stats')
    assert_equal 200, status
    assert_equal ['{}'], app.enum_for.to_a

    status, _, _ = lint('/gc-stats')
    assert_equal 200, status

    status, _, _ = lint('/stop')
    assert_equal 403, status
    assert_equal :running, @server.status

    status, _, _ = lint('/halt')
    assert_equal 403, status
    assert_equal :running, @server.status

    status, _, _ = lint('/stop?token=admin')
    assert_equal 200, status
    assert_equal :stop, @server.status
  end

  def test_data_token_none_string
    @app = Puma::App::Status.new(@server, token: "admin", data_token: "none")

    status, _, app = lint('/stats')
    assert_equal 200, status
    assert_equal ['{}'], app.enum_for.to_a

    status, _, _ = lint('/gc-stats')
    assert_equal 200, status

    status, _, _ = lint('/stop')
    assert_equal 403, status
    assert_equal :running, @server.status

    status, _, _ = lint('/stop?token=admin')
    assert_equal 200, status
    assert_equal :stop, @server.status
  end

  def test_data_token_empty_string_fails_closed
    @app = Puma::App::Status.new(@server, token: "admin", data_token: "")

    status, _, _ = lint('/stats')
    assert_equal 403, status

    status, _, _ = lint('/stats?token=')
    assert_equal 403, status

    status, _, _ = lint('/stats?token=admin')
    assert_equal 200, status
  end

  def test_request_body_timeout_command
    status, _, app = lint('/request-body-timeout?seconds=2.5')

    assert_equal 200, status
    assert_equal '{"request_body_timeout":2.5}', app.enum_for.to_a.first

    status, _, app = lint('/request-body-timeout?seconds=default')
    assert_equal 200, status
    assert_equal '{"request_body_timeout":30}', app.enum_for.to_a.first
  end

  def test_request_body_timeout_command_rejects_invalid_values
    ["/request-body-timeout?seconds=-1", "/request-body-timeout?seconds=abc"].each do |uri|
      status, _, body = lint(uri)
      assert_equal 400, status
      assert_equal ["Invalid request body timeout value"], body.enum_for.to_a
    end
  end

  def test_request_body_timeout_command_requires_control_token
    @app.instance_variable_set(:@auth_token, "abcdef")

    status, _, _ = lint('/request-body-timeout?seconds=1')
    assert_equal 403, status

    status, _, _ = lint('/request-body-timeout?seconds=1&token=abcdef')
    assert_equal 200, status
  end

  def test_data_token_with_data_only
    @app = Puma::App::Status.new(@server, token: "admin", data_token: "readonly", data_only: true)

    status, _, _ = lint('/stats?token=readonly')
    assert_equal 200, status

    status, _, _ = lint('/stop?token=readonly')
    assert_equal 403, status

    status, _, _ = lint('/stop?token=admin')
    assert_equal 404, status
    assert_equal :running, @server.status
  end
end
