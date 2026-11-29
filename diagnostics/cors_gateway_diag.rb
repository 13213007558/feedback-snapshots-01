# frozen_string_literal: true

# Reproducible, low-disclosure CORS decision diagnostic for a gateway that
# mounts two Rack::Cors allow blocks over overlapping resource conditions.
#
# The script drives the real Rack::Cors middleware in-process (no socket, no
# network) and records, for every probe, the same decision stages the
# middleware walks:
#
#   S1 origin      allow_origin? over the allow blocks in declaration order
#   S2 path        resource match over the blocks that passed S1
#   S3 method      Access-Control-Request-Method membership (preflight only)
#   S4 header      Access-Control-Request-Headers membership (preflight only)
#
# Two artefacts are produced:
#   * an internal trace with literal origins, paths, response headers and
#     application entry counts, for engineers with configuration access;
#   * a redacted ticket view that names only probe ids, rule codes, stage
#     codes and verdicts, never origins, paths or header values.
#
# Run:  ruby diagnostics/cors_gateway_diag.rb
# Exit status is non-zero if any cross-check assertion fails.

require 'stringio'
require 'logger'
require 'json'
require 'rack'

LIB_ROOT = File.expand_path('../lib', __dir__)
$LOAD_PATH.unshift(LIB_ROOT) unless $LOAD_PATH.include?(LIB_ROOT)
require 'rack/cors'

module CorsGatewayDiag
  # Fictitious origins. Both are reserved .invalid names, never real hosts.
  ORIGIN_REGISTERED = 'https://origin-alpha.invalid'
  ORIGIN_UNREGISTERED = 'https://origin-bravo.invalid'

  # Fictitious resource conditions. The first two overlap between the two
  # rules; the unprovisioned one is covered by no resource at all.
  PATH_OVERLAP = '/gw/partner/orders'
  PATH_DEFAULT_ONLY = '/gw/open/ping'
  PATH_UNPROVISIONED = '/internal/legacy/export'

  # Rule codes used in the redacted view; literal origins/paths stay internal.
  RULE_REGISTERED = 'R-REG'
  RULE_DEFAULT = 'R-DEFAULT'
  RULE_NONE = 'R-NONE'

  # Stage / reason codes mirror Rack::Cors::Result miss reasons 1:1, so the
  # ticket can discuss a stage without quoting configuration or headers.
  STAGE_ORIGIN = 'S1-ORIGIN'
  STAGE_PATH = 'S2-PATH'
  STAGE_METHOD = 'S3-METHOD'
  STAGE_HEADER = 'S4-HEADER'
  STAGE_APP = 'APP'

  REASON_TO_STAGE = {
    Rack::Cors::Result::MISS_NO_ORIGIN => STAGE_ORIGIN,
    Rack::Cors::Result::MISS_NO_PATH => STAGE_PATH,
    Rack::Cors::Result::MISS_NO_METHOD => STAGE_METHOD,
    Rack::Cors::Result::MISS_DENY_METHOD => STAGE_METHOD,
    Rack::Cors::Result::MISS_DENY_HEADER => STAGE_HEADER
  }.freeze

  CORS_HEADER_KEYS = %w[
    access-control-allow-origin
    access-control-allow-methods
    access-control-allow-headers
    access-control-allow-credentials
    access-control-expose-headers
    access-control-max-age
  ].freeze

  # Minimal downstream application. It always answers with its own rejection
  # so the diagnostic can prove that CORS allowance and application
  # authorisation are independent decisions.
  class DenyingApp
    attr_reader :entry_count, :last_status

    def initialize
      @entry_count = 0
      @last_status = 403
    end

    def call(_env)
      @entry_count += 1
      [@last_status, { 'content-type' => 'application/json' }, ['app-native-deny']]
    end
  end

  # The two allow blocks from the ticket, in declaration order. R-REG is the
  # block limited to registered origins; R-DEFAULT is the permissive default.
  # Their resource conditions deliberately overlap on the shared path.
  def self.build_middleware(app)
    Rack::Cors.new(app, debug: true, logger: Logger.new(IO::NULL)) do
      allow do
        origins CorsGatewayDiag::ORIGIN_REGISTERED
        resource CorsGatewayDiag::PATH_OVERLAP,
                 methods: %i[get post],
                 headers: 'x-partner-token',
                 max_age: 600
      end

      allow do
        origins '*'
        resource '/gw/*',
                 methods: %i[get head],
                 max_age: 60
      end
    end
  end

  # One probe. request_kind is :preflight (OPTIONS + ACRM) or :normal.
  Probe = Struct.new(:id, :request_kind, :origin_label, :path_label,
                     :method, :acrm, :acrh, :expectation, keyword_init: true)

  def self.probe_plan
    [
      Probe.new(
        id: 'PF-01', request_kind: :preflight,
        origin_label: :unregistered, path_label: :unprovisioned,
        method: 'OPTIONS', acrm: 'POST', acrh: nil,
        expectation: { decision_stage: STAGE_PATH, winner: RULE_NONE,
                       cors: false, entered_app: false, hit: false }
      ),
      Probe.new(
        id: 'PF-02', request_kind: :preflight,
        origin_label: :unregistered, path_label: :overlap,
        method: 'OPTIONS', acrm: 'POST', acrh: nil,
        expectation: { decision_stage: STAGE_METHOD, winner: RULE_DEFAULT,
                       cors: false, entered_app: false, hit: false }
      ),
      Probe.new(
        id: 'PF-03', request_kind: :preflight,
        origin_label: :registered, path_label: :overlap,
        method: 'OPTIONS', acrm: 'DELETE', acrh: nil,
        expectation: { decision_stage: STAGE_METHOD, winner: RULE_REGISTERED,
                       cors: false, entered_app: false, hit: false }
      ),
      Probe.new(
        id: 'PF-04', request_kind: :preflight,
        origin_label: :registered, path_label: :overlap,
        method: 'OPTIONS', acrm: 'POST', acrh: 'x-unknown-hdr',
        expectation: { decision_stage: STAGE_HEADER, winner: RULE_REGISTERED,
                       cors: false, entered_app: false, hit: false }
      ),
      Probe.new(
        id: 'PF-05', request_kind: :preflight,
        origin_label: :registered, path_label: :overlap,
        method: 'OPTIONS', acrm: 'POST', acrh: 'x-partner-token',
        expectation: { decision_stage: STAGE_HEADER, winner: RULE_REGISTERED,
                       cors: true, entered_app: false, hit: true }
      ),
      Probe.new(
        id: 'NR-01', request_kind: :normal,
        origin_label: :unregistered, path_label: :unprovisioned,
        method: 'GET', acrm: nil, acrh: nil,
        expectation: { decision_stage: STAGE_PATH, winner: RULE_NONE,
                       cors: false, entered_app: true, hit: false }
      ),
      Probe.new(
        id: 'NR-02', request_kind: :normal,
        origin_label: :unregistered, path_label: :overlap,
        method: 'GET', acrm: nil, acrh: nil,
        expectation: { decision_stage: STAGE_APP, winner: RULE_DEFAULT,
                       cors: true, entered_app: true, hit: true }
      ),
      Probe.new(
        id: 'NR-03', request_kind: :normal,
        origin_label: :registered, path_label: :overlap,
        method: 'GET', acrm: nil, acrh: nil,
        expectation: { decision_stage: STAGE_APP, winner: RULE_REGISTERED,
                       cors: true, entered_app: true, hit: true }
      ),
      Probe.new(
        id: 'NR-04', request_kind: :normal,
        origin_label: :registered, path_label: :default_only,
        method: 'GET', acrm: nil, acrh: nil,
        expectation: { decision_stage: STAGE_APP, winner: RULE_DEFAULT,
                       cors: true, entered_app: true, hit: true }
      ),
      Probe.new(
        id: 'NR-05', request_kind: :normal,
        origin_label: :unregistered, path_label: :default_only,
        method: 'GET', acrm: nil, acrh: nil,
        expectation: { decision_stage: STAGE_APP, winner: RULE_DEFAULT,
                       cors: true, entered_app: true, hit: true }
      )
    ]
  end

  def self.origin_for(label)
    label == :registered ? ORIGIN_REGISTERED : ORIGIN_UNREGISTERED
  end

  def self.path_for(label)
    case label
    when :overlap then PATH_OVERLAP
    when :default_only then PATH_DEFAULT_ONLY
    when :unprovisioned then PATH_UNPROVISIONED
    end
  end

  def self.build_env(probe)
    env = {
      'REQUEST_METHOD' => probe.method,
      'PATH_INFO' => path_for(probe.path_label),
      'HTTP_ORIGIN' => origin_for(probe.origin_label),
      'rack.input' => StringIO.new,
      'QUERY_STRING' => '',
      'SERVER_NAME' => 'gateway.local',
      'SERVER_PORT' => '443',
      'rack.url_scheme' => 'https'
    }
    env['HTTP_ACCESS_CONTROL_REQUEST_METHOD'] = probe.acrm if probe.acrm
    env['HTTP_ACCESS_CONTROL_REQUEST_HEADERS'] = probe.acrh if probe.acrh
    env
  end

  # Re-derive the winner rule and per-stage booleans from the public matching
  # surface, independently of the response path, so the recorded stage values
  # are an observation rather than an assumption.
  def self.observe_stages(middleware, probe)
    origin = origin_for(probe.origin_label)
    path = path_for(probe.path_label)
    resources = middleware.instance_variable_get(:@all_resources)

    origin_by_rule = {}
    path_by_rule = {}
    winner = RULE_NONE
    origin_any = false

    rule_codes = [RULE_REGISTERED, RULE_DEFAULT]
    resources.each_with_index do |block, index|
      rule_code = rule_codes.fetch(index)
      origin_ok = block.allow_origin?(origin, {})
      origin_by_rule[rule_code] = origin_ok
      origin_any ||= origin_ok
      path_hit = origin_ok && !block.match_resource(path, {}).nil?
      path_by_rule[rule_code] = path_hit
      if path_hit && winner == RULE_NONE
        winner = rule_code
      end
    end

    {
      origin_any: origin_any,
      origin_by_rule: origin_by_rule,
      path_by_rule: path_by_rule,
      winner: winner
    }
  end

  def self.cors_headers(headers)
    headers.select { |k, _| CORS_HEADER_KEYS.include?(k) }
  end

  def self.decision_stage_for(result, probe)
    unless result.hit?
      return REASON_TO_STAGE.fetch(result.miss_reason) if result.miss_reason
    end

    return STAGE_APP unless result.preflight?

    # A successful preflight short-circuits before the app. When request
    # headers were evaluated the last gate is S4, otherwise S3.
    probe.acrh ? STAGE_HEADER : STAGE_METHOD
  end

  def self.run
    app = DenyingApp.new
    middleware = build_middleware(app)
    internal_rows = []

    probe_plan.each do |probe|
      env = build_env(probe)
      before = app.entry_count
      status, headers, = middleware.call(env)
      entered = app.entry_count > before
      result = env[Rack::Cors::ENV_KEY]
      stages = observe_stages(middleware, probe)
      cors = cors_headers(headers)

      row = {
        id: probe.id,
        request_kind: probe.request_kind.to_s,
        origin_literal: origin_for(probe.origin_label),
        path_literal: path_for(probe.path_label),
        acrm: probe.acrm,
        acrh: probe.acrh,
        observed: {
          origin_match_any: stages[:origin_any],
          origin_by_rule: stages[:origin_by_rule],
          path_by_rule: stages[:path_by_rule],
          winner_rule: stages[:winner],
          preflight: result.preflight?,
          hit: result.hit?,
          miss_reason: result.miss_reason,
          decision_stage: decision_stage_for(result, probe),
          http_status: status,
          cors_headers: cors,
          entered_app: entered,
          app_entry_count_total: app.entry_count,
          app_native_status: app.last_status,
          debug_header: headers['x-rack-cors']
        },
        expectation: probe.expectation
      }
      internal_rows << row
    end

    check!(internal_rows)
    [internal_rows, app]
  end

  def self.check!(rows)
    failures = []
    rows.each do |row|
      observed = row[:observed]
      expected = row[:expectation]

      failures << "#{row[:id]} winner" unless observed[:winner_rule] == expected[:winner]
      failures << "#{row[:id]} cors presence" unless observed[:cors_headers].any? == expected[:cors]
      failures << "#{row[:id]} app entry" unless observed[:entered_app] == expected[:entered_app]
      failures << "#{row[:id]} hit flag" unless observed[:hit] == expected[:hit]
      failures << "#{row[:id]} stage" unless observed[:decision_stage] == expected[:decision_stage]

      if observed[:preflight]
        failures << "#{row[:id]} preflight must not enter app" if observed[:entered_app]
        failures << "#{row[:id]} preflight http status" unless observed[:http_status] == 200
      else
        failures << "#{row[:id]} normal status" unless observed[:http_status] == observed[:app_native_status]
      end
    end

    # Every rejected preflight must look identical from the outside (HTTP 200
    # with no CORS headers), while the recorded stages tell them apart:
    # PF-01 stops at S2, PF-02/PF-03 at S3, PF-04 at S4.
    failed_preflights = rows.select { |r| r[:request_kind] == 'preflight' && !r[:observed][:hit] }
    same_look = failed_preflights.all? do |r|
      r[:observed][:cors_headers].empty? && r[:observed][:http_status] == 200
    end
    failures << 'rejected preflights do not share the same default appearance' unless same_look
    distinct_stages = failed_preflights.map { |r| r[:observed][:decision_stage] }.uniq
    required_stages = [STAGE_PATH, STAGE_METHOD, STAGE_HEADER]
    missing = required_stages - distinct_stages
    failures << "rejected preflights miss required stages: #{missing}" unless missing.empty?

    # At least one genuine allowance must survive as positive evidence.
    failures << 'no positive CORS allowance observed' unless rows.any? { |r| r[:observed][:hit] && r[:observed][:cors_headers].any? }

    raise "diagnostic cross-checks failed:\n  #{failures.join("\n  ")}" unless failures.empty?
  end

  # Ticket-safe projection: rule/stage/probe codes and booleans only.
  def self.redact(rows)
    rows.map do |row|
      observed = row[:observed]
      {
        probe: row[:id],
        kind: row[:request_kind],
        s1_origin_reg: observed[:origin_by_rule][RULE_REGISTERED],
        s1_origin_default: observed[:origin_by_rule][RULE_DEFAULT],
        s2_path_reg: observed[:path_by_rule][RULE_REGISTERED],
        s2_path_default: observed[:path_by_rule][RULE_DEFAULT],
        s3_method_judgement: observed[:preflight] ? stage_code(observed, STAGE_METHOD) : 'n/a',
        s4_header_judgement: observed[:preflight] ? stage_code(observed, STAGE_HEADER) : 'n/a',
        winner_rule: observed[:winner_rule],
        decision_stage: observed[:decision_stage],
        cors_granted: observed[:cors_headers].any?,
        app_entered: observed[:entered_app]
      }
    end
  end

  def self.stage_code(observed, stage)
    return 'block' if observed[:decision_stage] == stage && !observed[:hit]
    return 'pass' if observed[:hit]

    'not-reached'
  end

  def self.print_report(rows)
    puts '=== INTERNAL TRACE (configuration access only) ==='
    rows.each do |row|
      observed = row[:observed]
      puts "[#{row[:id]}] #{row[:request_kind]} origin=#{row[:origin_literal]} " \
           "path=#{row[:path_literal]} acrm=#{row[:acrm].inspect} acrh=#{row[:acrh].inspect}"
      puts "  S1 origin per rule=#{observed[:origin_by_rule]} any=#{observed[:origin_match_any]}"
      puts "  S2 path per rule=#{observed[:path_by_rule]} winner=#{observed[:winner_rule]}"
      puts "  preflight=#{observed[:preflight]} hit=#{observed[:hit]} " \
           "miss_reason=#{observed[:miss_reason].inspect} stage=#{observed[:decision_stage]}"
      puts "  http_status=#{observed[:http_status]} app_status=#{observed[:app_native_status]} " \
           "entered_app=#{observed[:entered_app]} app_entries_total=#{observed[:app_entry_count_total]}"
      puts "  cors_headers=#{observed[:cors_headers].to_json}"
      puts "  debug_header=#{observed[:debug_header].inspect}"
    end

    puts
    puts '=== TICKET VIEW (low disclosure; codes only) ==='
    columns = %w[probe kind s1_origin_reg s1_origin_default s2_path_reg
                 s2_path_default s3_method_judgement s4_header_judgement
                 winner_rule decision_stage cors_granted app_entered]
    widths = column_widths(redact(rows), columns)
    puts columns.map { |c| c.ljust(widths[c]) }.join(' | ')
    redact(rows).each do |entry|
      puts columns.map { |c| entry[c.to_sym].to_s.ljust(widths[c]) }.join(' | ')
    end
    puts
    puts 'cross-checks: PASS'
  end

  def self.column_widths(entries, columns)
    columns.each_with_object({}) do |column, memo|
      memo[column] = [column.length, *entries.map { |e| e[column.to_sym].to_s.length }].max
    end
  end
end

rows, = CorsGatewayDiag.run
CorsGatewayDiag.print_report(rows)
