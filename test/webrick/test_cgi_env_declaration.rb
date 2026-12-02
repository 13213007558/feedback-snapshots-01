# frozen_string_literal: true

require "test/unit"
require "webrick"
require File.expand_path("../../examples/cgi_env_convergence/scenario", __dir__)

class TestWEBrickCGIEnvDeclaration < Test::Unit::TestCase
  include CGIEnvConvergence

  def test_coerce_accepts_declaration_array_and_hash
    declaration = WEBrick::HTTPServlet::CGIEnvDeclaration.new(purpose: "p", allow: %w[PATH])
    assert_same declaration, WEBrick::HTTPServlet::CGIEnvDeclaration.coerce(declaration)
    assert_nil WEBrick::HTTPServlet::CGIEnvDeclaration.coerce(nil)

    from_array = WEBrick::HTTPServlet::CGIEnvDeclaration.coerce(%w[PATH HOME])
    assert_true from_array.declared?
    assert_equal %w[HOME PATH], from_array.allow.sort

    from_hash = WEBrick::HTTPServlet::CGIEnvDeclaration.coerce(
      { purpose: "ops", allow: ["LANG"] }
    )
    assert_equal "ops", from_hash.purpose
    assert_equal ["LANG"], from_hash.allow

    assert_raise(ArgumentError) do
      WEBrick::HTTPServlet::CGIEnvDeclaration.coerce(42)
    end
    assert_raise(ArgumentError) do
      WEBrick::HTTPServlet::CGIEnvDeclaration.new(allow: [])
    end
  end

  def test_filter_converges_to_allowlist_and_keeps_launch_key
    declaration = WEBrick::HTTPServlet::CGIEnvDeclaration.new(allow: %w[PATH HOME])
    source = {
      "SCRIPT_FILENAME" => "/srv/echo.cgi",
      "PATH" => "/usr/bin",
      "HOME" => "/home/ops",
      "SECRET_TOKEN" => "do-not-leak",
      "HTTP_X_ROLE" => "admin",
    }
    filtered = declaration.filter(source)
    assert_equal(
      {
        "SCRIPT_FILENAME" => "/srv/echo.cgi",
        "PATH" => "/usr/bin",
        "HOME" => "/home/ops",
      },
      filtered
    )
    # Filtering works on a copy; the derived source hash is untouched.
    assert_equal "do-not-leak", source["SECRET_TOKEN"]

    open_declaration = WEBrick::HTTPServlet::CGIEnvDeclaration.new
    assert_false open_declaration.declared?
    assert_equal source, open_declaration.filter(source)
  end

  def test_reconcile_distinguishes_missing_and_denied
    declaration = WEBrick::HTTPServlet::CGIEnvDeclaration.new(purpose: "ops", allow: %w[PATH HOME])
    report = declaration.reconcile(%w[PATH SCRIPT_FILENAME EXTRA])
    assert_false report[:converged]
    assert_equal ["HOME"], report[:allowed_but_missing]
    assert_equal ["EXTRA"], report[:denied_but_received]

    clean = declaration.reconcile(%w[PATH HOME SCRIPT_FILENAME])
    assert_true clean[:converged]
    assert_equal [], clean[:denied_but_received]
  end

  def test_derive_matches_legacy_handler_setup_and_adds_config_env
    meta = {
      "REQUEST_METHOD" => "GET",
      "HTTP_PROXY" => "http://proxy.example/",
      "HTTP_X_TEST" => "yes",
    }
    config = {
      CGIPathEnv: "/usr/bin:/bin",
      CGIEnv: { "APP_ENV" => "intranet", "UNSET" => nil },
    }
    env = WEBrick::HTTPServlet::CGIEnv.derive(meta, config, "/srv/echo.cgi")
    assert_equal "/srv/echo.cgi", env["SCRIPT_FILENAME"]
    assert_equal "/usr/bin:/bin", env["PATH"]
    assert_nil env["HTTP_PROXY"]
    assert_equal "yes", env["HTTP_X_TEST"]
    assert_equal "intranet", env["APP_ENV"]
    assert_nil env["UNSET"]
    # The caller's meta hash is not mutated by derivation.
    assert_equal "http://proxy.example/", meta["HTTP_PROXY"]
    assert_nil meta["SCRIPT_FILENAME"]
  end

  def test_handler_without_declaration_passes_full_derived_environment
    request = build_request("/routes/ops", "req-open")
    handler = build_handler(nil)
    meta = handler.build_cgi_meta(request)
    assert_equal ECHO_SCRIPT, meta["SCRIPT_FILENAME"]
    assert_equal "rogue-value", meta["HTTP_X_SECRET"]
    assert_equal "ops-auditor", meta["HTTP_X_ROLE"]
  end

  def test_declared_handler_filters_but_request_remains_intact
    route = ROUTES.find { |item| item[:key] == "report" }
    request = build_request(route[:mount], "req-filter")
    handler = build_handler(declaration_for(route))

    meta = handler.build_cgi_meta(request)
    assert_nil meta["HOME"]
    assert_nil meta["HTTP_X_ROLE"]
    assert_equal "req-filter", meta["HTTP_X_REQUEST_ID"]
    assert_equal ECHO_SCRIPT, meta["SCRIPT_FILENAME"]

    # The original request-derived environment is still fully available.
    original = request.meta_vars
    assert_equal "ops-auditor", original["HTTP_X_ROLE"]
    assert_equal "rogue-value", original["HTTP_X_SECRET"]
  end

  def test_real_cgi_subprocess_receives_exactly_each_routes_approved_set
    ROUTES.each do |route|
      request_id = "test-#{route[:key]}-#{Process.pid}"
      outcome = CGIEnvConvergence.direct_exercise(route, request_id)
      assert_equal 200, outcome[:status]
      assert_include outcome[:log_line], "x-request-id=#{request_id}"

      result = evaluate_route(route, outcome[:body], request_id)
      assert_equal([], result[:failures],
                   "#{route[:key]} route acceptance failed: #{result[:failures].inspect}\n" \
                   "body=#{outcome[:body][0, 800]}")
      expected = (route[:allow] + WEBrick::HTTPServlet::CGIEnvDeclaration::LAUNCH_KEYS).uniq.sort
      assert_equal expected, result[:received_names]

      report = result[:report]
      assert_not_nil report
      if route[:key] == "ops"
        assert_include report["env_names"], "HOME"
        assert_include report["env_names"], "USER"
        assert_include report["env_names"], "HTTP_X_ROLE"
        assert_equal CGIEnvConvergence::REQUEST_ROLE, report["variables"]["HTTP_X_ROLE"]
      else
        assert_false report["env_names"].include?("HOME")
        assert_false report["env_names"].include?("USER")
        assert_false report["env_names"].include?("LOGNAME")
        assert_false report["env_names"].include?("HTTP_X_ROLE")
      end
      assert_equal request_id, report["variables"]["HTTP_X_REQUEST_ID"]
    end
  end

  def test_access_log_format_still_reads_original_request_line_and_headers
    route = ROUTES.first
    request = build_request(route[:mount], "log-req-id")
    request.instance_variable_set(:@request_line,
                                  "GET #{route[:mount]}?#{QUERY_STRING} HTTP/1.1")
    request.instance_variable_set(:@request_time, Time.now)
    response = WEBrick::HTTPResponse.new(test_config)
    response.status = 200

    params = WEBrick::AccessLog.setup_params(test_config, request, response)
    line = WEBrick::AccessLog.format(ACCESS_LOG_FORMAT + "\n", params)
    assert_include line, "GET #{route[:mount]}?#{QUERY_STRING} HTTP/1.1"
    assert_include line, "x-request-id=log-req-id"
    assert_include line, "x-role=ops-auditor"
    assert_include line, "status=200"
  end

  private

  def test_config
    @test_config ||= WEBrick::Config::HTTP.dup.update(
      TempDir: ENV["TMPDIR"] || Dir.tmpdir,
      Logger: WEBrick::Log.new(File::NULL, WEBrick::BasicLog::FATAL),
      HTTPVersion: WEBrick::HTTPVersion.new("1.1"),
    )
  end

  def build_handler(declaration)
    config = test_config.dup.update(
      CGIInterpreter: [RbConfig.ruby, "-I", CGIEnvConvergence::LIB_DIR],
      CGIPathEnv: ENV["PATH"] || "/usr/bin:/bin",
      CGIEnv: service_config_env,
    )
    WEBrick::HTTPServlet::CGIHandler.new(config, ECHO_SCRIPT, declaration)
  end

  # A real HTTPRequest whose parsed header/state is injected without opening
  # a socket; meta_vars is the production derivation path.
  def build_request(mount, request_id)
    request = WEBrick::HTTPRequest.new(test_config)
    request.instance_variable_set(:@request_method, "GET")
    request.instance_variable_set(:@http_version, WEBrick::HTTPVersion.new("1.1"))
    request.instance_variable_set(:@query_string, QUERY_STRING)
    request.instance_variable_set(:@path_info, "")
    request.instance_variable_set(:@script_name, mount)
    request.instance_variable_set(:@request_uri, URI("#{mount}?#{QUERY_STRING}"))
    request.instance_variable_set(:@unparsed_uri, "#{mount}?#{QUERY_STRING}")
    request.instance_variable_set(:@host, "127.0.0.1")
    request.instance_variable_set(:@port, 18081)
    request.instance_variable_set(:@peeraddr, ["AF_INET", 18081, "127.0.0.1", "127.0.0.1"])
    request.instance_variable_set(:@attributes, {})
    request.instance_variable_set(:@header, Hash.new([].freeze).update({
      "host" => ["127.0.0.1:18081"],
      "x-request-id" => [request_id],
      "x-role" => [CGIEnvConvergence::REQUEST_ROLE],
      "x-secret" => ["rogue-value"],
      "user-agent" => ["webrick-cgi-env-test"],
    }))
    request
  end
end
