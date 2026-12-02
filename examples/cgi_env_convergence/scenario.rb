# frozen_string_literal: true
#
# Shared definition for the "CGI environment convergence from route to
# subprocess" acceptance scenario.
#
# Two WEBrick CGI routes mount the SAME local echo script.  Each route
# carries an optional CGIEnvDeclaration with its own purpose-shaped
# allowlist; the same ordinary variable (notably HOME / USER and the
# X-Role request header) is approved on one route and denied on the other.

require "rbconfig"
require "fileutils"
require "json"

module CGIEnvConvergence

  SCENARIO_DIR = File.expand_path(__dir__)
  REPO_ROOT = File.expand_path("../..", SCENARIO_DIR)
  LIB_DIR = File.join(REPO_ROOT, "lib")

  $LOAD_PATH.unshift(LIB_DIR) unless $LOAD_PATH.include?(LIB_DIR)

  require "webrick"
  require "webrick/httpservlet/cgihandler"

  # Ordinary variable names the local echo script reports.  They span the
  # three derivation sources: service-process ambient/config values,
  # service-defined values, and request-derived CGI metavariables.
  WATCHED_NAMES = %w[
    PATH LANG LC_ALL TZ TERM HOME USER LOGNAME
    APP_ENV SERVICE_NAME
    REQUEST_METHOD QUERY_STRING HTTP_X_REQUEST_ID HTTP_X_ROLE
  ].freeze

  QUERY_STRING = "scan=ordinary-names&from=acceptance"
  REQUEST_ROLE = "ops-auditor"

  ACCESS_LOG_FORMAT =
    '%t %h "%r" status=%s bytes=%b x-request-id=%{X-Request-Id}i x-role=%{X-Role}i'

  # The two routes.  Both launch ECHO_SCRIPT; their declarations differ.
  # +allow+ is the exact set the route's script is permitted to receive.
  ROUTES = [
    {
      key: "ops",
      mount: "/routes/ops",
      purpose: "ops-diagnostics",
      description: "运维诊断路由：允许脚本读取操作员环境与角色头",
      allow: %w[
        SCRIPT_FILENAME
        PATH LANG LC_ALL TZ TERM HOME USER LOGNAME
        APP_ENV SERVICE_NAME
        REQUEST_METHOD REQUEST_URI SCRIPT_NAME PATH_INFO QUERY_STRING
        SERVER_NAME SERVER_PORT SERVER_PROTOCOL REMOTE_ADDR
        HTTP_X_REQUEST_ID HTTP_X_ROLE
      ],
    },
    {
      key: "report",
      mount: "/routes/report",
      purpose: "reporting",
      description: "报表路由：最小权限，不接收操作员环境与角色头",
      allow: %w[
        SCRIPT_FILENAME
        PATH LANG LC_ALL TZ TERM
        APP_ENV SERVICE_NAME
        REQUEST_METHOD REQUEST_URI SCRIPT_NAME PATH_INFO QUERY_STRING
        SERVER_NAME SERVER_PORT SERVER_PROTOCOL REMOTE_ADDR
        HTTP_X_REQUEST_ID
      ],
    },
  ].freeze

  ECHO_SCRIPT = File.join(SCENARIO_DIR, "echo_env.cgi")

  # Variables the operating system injects into every launched runtime
  # below the WEBrick CGI boundary (for example macOS CoreFoundation adds
  # __CF_USER_TEXT_ENCODING to Ruby/Python processes even with a cleaned
  # environment).  They are outside the route declaration's governing
  # boundary: the echo script still reports them in the raw received set,
  # while convergence is checked over the environment WEBrick derived and
  # handed to the CGI runner.
  PLATFORM_INJECTED_PATTERNS = [/\A__CF_/].freeze

  module_function

  def platform_injected_names(names)
    Array(names).select do |name|
      PLATFORM_INJECTED_PATTERNS.any? { |pattern| pattern.match?(name.to_s) }
    end
  end

  def declaration_for(route)
    WEBrick::HTTPServlet::CGIEnvDeclaration.new(
      purpose: route[:purpose],
      allow: route[:allow]
    )
  end

  # Environment derived from the service configuration: the deployment
  # explicitly forwards a few ordinary variables from the server process
  # environment and adds service-defined values.  This is the
  # +:CGIEnv+ configuration channel consumed by CGIEnv.derive.
  def service_config_env
    {
      "APP_ENV" => ENV["CGI_DEMO_APP_ENV"] || "intranet",
      "SERVICE_NAME" => "intranet-cgi-gateway",
      "PATH" => ENV["PATH"] || "/usr/bin:/bin",
      "LANG" => ENV["LANG"] || "C.UTF-8",
      "LC_ALL" => ENV["LC_ALL"] || ENV["LANG"] || "C.UTF-8",
      "TZ" => ENV["TZ"] || "Asia/Shanghai",
      "TERM" => ENV["TERM"] || "dumb",
      "HOME" => ENV["HOME"].to_s,
      "USER" => ENV["USER"] || ENV["LOGNAME"].to_s,
      "LOGNAME" => ENV["LOGNAME"].to_s || ENV["USER"].to_s,
    }
  end

  # Builds (and mounts) the intranet WEBrick service.  The server is not
  # started here; callers choose the transport (in-process thread server
  # for acceptance, or +server.rb+ for a standalone service).
  #
  # +access_log_targets+ is an Array of WEBrick access-log sinks (an Array
  # of lines or an IO such as +$stdout+ / a File); each receives entries in
  # ACCESS_LOG_FORMAT.  +port+ defaults to 0 so the OS assigns a free port
  # (read back via +server.listeners[0].addr[1]+).
  def build_server(access_log_targets: [[]], logger: nil, port: 0, bind: "127.0.0.1")
    access_log = access_log_targets.map { |target| [target, ACCESS_LOG_FORMAT] }

    config = {
      BindAddress: bind,
      Port: port,
      ServerType: Thread,
      DoNotReverseLookup: true,
      Logger: logger || WEBrick::Log.new($stderr, WEBrick::BasicLog::ERROR),
      AccessLog: access_log,
      CGIInterpreter: [RbConfig.ruby, "-I", LIB_DIR],
      CGIPathEnv: ENV["PATH"] || "/usr/bin:/bin",
      CGIEnv: service_config_env,
    }

    server = WEBrick::HTTPServer.new(config)
    ROUTES.each do |route|
      server.mount(
        route[:mount],
        WEBrick::HTTPServlet::CGIHandler,
        ECHO_SCRIPT,
        declaration_for(route)
      )
    end
    server
  end

  # Socket-free transport for environments where local TCP binding is
  # unavailable (for example a sandboxed review shell).  It drives the very
  # same CGIHandler#do_GET launch boundary - production meta_vars
  # derivation, declaration filtering, cgi_runner and the real echo CGI
  # subprocess - with a real HTTPRequest whose parsed state is injected
  # without a socket, and renders the same AccessLog line the server would
  # write after the request.  Returns the HTTP status, response body and
  # the formatted access-log line.
  def direct_exercise(route, request_id)
    config = WEBrick::Config::HTTP.dup.update(
      TempDir: ENV["TMPDIR"] || Dir.tmpdir,
      Logger: WEBrick::Log.new(File::NULL, WEBrick::BasicLog::FATAL),
    )
    handler_config = config.dup.update(
      CGIInterpreter: [RbConfig.ruby, "-I", LIB_DIR],
      CGIPathEnv: ENV["PATH"] || "/usr/bin:/bin",
      CGIEnv: service_config_env,
    )
    request = build_direct_request(config, route[:mount], request_id)
    response = WEBrick::HTTPResponse.new(config)
    response.status = 200
    handler = WEBrick::HTTPServlet::CGIHandler.new(
      handler_config, ECHO_SCRIPT, declaration_for(route)
    )
    handler.do_GET(request, response)
    log_line = WEBrick::AccessLog.format(
      ACCESS_LOG_FORMAT + "\n",
      WEBrick::AccessLog.setup_params(config, request, response)
    ).rstrip
    { status: 200, body: response.body.to_s, log_line: log_line }
  end

  # A real HTTPRequest with parsed header/state injected without a socket,
  # shaped like the request the HTTP transport sends to each route.
  def build_direct_request(config, mount, request_id)
    request = WEBrick::HTTPRequest.new(config)
    request.instance_variable_set(:@request_method, "GET")
    request.instance_variable_set(:@http_version, WEBrick::HTTPVersion.new("1.1"))
    request.instance_variable_set(:@query_string, QUERY_STRING)
    request.instance_variable_set(:@path_info, "")
    request.instance_variable_set(:@script_name, mount)
    request.instance_variable_set(:@request_uri, URI("#{mount}?#{QUERY_STRING}"))
    request.instance_variable_set(:@unparsed_uri, "#{mount}?#{QUERY_STRING}")
    request.instance_variable_set(:@request_line, "GET #{mount}?#{QUERY_STRING} HTTP/1.1")
    request.instance_variable_set(:@request_time, Time.now)
    request.instance_variable_set(:@host, "127.0.0.1")
    request.instance_variable_set(:@port, 18081)
    request.instance_variable_set(:@peeraddr, ["AF_INET", 18081, "127.0.0.1", "127.0.0.1"])
    request.instance_variable_set(:@attributes, {})
    request.instance_variable_set(:@header, Hash.new([].freeze).update(
      "host" => ["127.0.0.1:18081"],
      "x-request-id" => [request_id],
      "x-role" => [REQUEST_ROLE],
      "accept" => ["application/json"],
    ))
    request
  end

  # Evaluates one echo response against the route declaration.  Returns a
  # result Hash with the parsed report, the reconciliation and a list of
  # human-readable failure messages (empty when the route converges).
  def evaluate_route(route, response_body, request_id)
    report = JSON.parse(response_body)
    declaration = declaration_for(route)
    raw_received = report.fetch("env_names").map(&:to_s).sort
    platform_noise = platform_injected_names(raw_received)
    received_names = raw_received - platform_noise
    reconciliation = declaration.reconcile(received_names)

    expected_names = (route[:allow] + WEBrick::HTTPServlet::CGIEnvDeclaration::LAUNCH_KEYS).uniq.sort
    failures = []

    unless received_names == expected_names
      missing = expected_names - received_names
      extra = received_names - expected_names
      failures << "子进程实际集合与路由声明不一致：缺少=#{missing.inspect} 多出=#{extra.inspect}"
    end
    unless reconciliation[:converged]
      failures << "核对发现未批准变量进入子进程：#{reconciliation[:denied_but_received].inspect}"
    end

    watched = report["variables"] || {}
    conflict_names = %w[HOME USER LOGNAME HTTP_X_ROLE]
    if route[:key] == "ops"
      conflict_names.each do |name|
        if watched[name].nil? || !received_names.include?(name)
          failures << "ops 路由应批准同一变量 #{name}，但子进程未收到（values=#{watched.inspect}）"
        end
      end
      unless watched["HTTP_X_REQUEST_ID"] == request_id
        failures << "ops 路由的请求派生变量 HTTP_X_REQUEST_ID 未原样到达：#{watched["HTTP_X_REQUEST_ID"].inspect}"
      end
    else
      conflict_names.each do |name|
        if received_names.include?(name) || !watched[name].nil?
          failures << "report 路由不应批准 #{name}，但子进程实际收到了（value=#{watched[name].inspect}）"
        end
      end
      unless watched["HTTP_X_REQUEST_ID"] == request_id
        failures << "report 路由的请求派生变量 HTTP_X_REQUEST_ID 未原样到达：#{watched["HTTP_X_REQUEST_ID"].inspect}"
      end
    end

    {
      route: route,
      request_id: request_id,
      report: report,
      reconciliation: reconciliation,
      received_names: received_names,
      raw_received_names: raw_received,
      platform_injected: platform_noise,
      expected_names: expected_names,
      watched: watched,
      failures: failures,
    }
  rescue JSON::ParserError => ex
    {
      route: route,
      request_id: request_id,
      report: nil,
      reconciliation: nil,
      received_names: [],
      raw_received_names: [],
      platform_injected: [],
      expected_names: route[:allow].sort,
      watched: {},
      failures: ["回显脚本返回的不是 JSON：#{ex.message}; body=#{response_body[0, 500].inspect}"],
    }
  end

  # Confirms the original requests remained usable by the service access
  # log after environment derivation/filtering.
  def check_access_log(log_lines, results)
    lines = Array(log_lines).map(&:to_s).map(&:rstrip).reject(&:empty?)
    joined = lines.join("\n")
    failures = []
    results.each do |result|
      route = result[:route]
      request_line = "GET #{route[:mount]}?#{QUERY_STRING} HTTP/1.1"
      unless joined.include?(request_line)
        failures << "访问日志缺少原请求行：#{request_line.inspect}"
      end
      unless joined.include?("x-request-id=#{result[:request_id]}")
        failures << "访问日志未能读取原请求头 X-Request-Id=#{result[:request_id]}"
      end
    end
    unless joined.include?("status=200")
      failures << "访问日志中未确认 200 状态"
    end
    { lines: lines, joined: joined, failures: failures }
  end

  def access_log_path
    dir = File.join(ENV["TMPDIR"] || Dir.tmpdir, "cgi-env-convergence")
    FileUtils.mkdir_p(dir)
    File.join(dir, "access.log")
  end
end
