# frozen_string_literal: true

require_relative 'common'
require_relative 'webrick_harness'

CASES = [
  {
    scenario_id: 'B',
    scenario: 'webrick_options_star',
    title: '机房B：WEBrick 合法星号请求 OPTIONS * HTTP/1.1',
    raw_fixture: 'webrick_star.raw',
    output_file: 'webrick_star.json'
  },
  {
    scenario_id: 'C',
    scenario: 'webrick_normal_mount_path',
    title: '对照：WEBrick 普通源路径 GET /ops/incidents/2026-1205（适配器 else 分支）',
    raw_fixture: 'webrick_normal.raw',
    output_file: 'webrick_normal.json'
  }
].freeze

CASES.each do |case_def|
  raw_path = File.join(ForensicsCommon::FIXTURES_DIR, case_def[:raw_fixture])
  raw_bytes = File.binread(raw_path)
  harness_result = ForensicWEBrick.run_raw(raw_bytes)

  artifact = {
    scenario_id: case_def[:scenario_id],
    scenario: case_def[:scenario],
    title: case_def[:title],
    generated_at: ForensicsCommon.replay_at,
    execution: {
      runner: 'forensics/replay/run_webrick.rb',
      harness: 'forensics/replay/webrick_harness.rb',
      method: '真实 WEBrick::HTTPRequest#parse(StringIO) + 真实 Rackup::Handler::WEBrick#service；Server 以 DoNotListen=true 构造，不绑定端口',
      sandbox_note: '本沙箱禁止 TCP bind(EPERM)，故未走真实 socket；可选 live 复算：ruby forensics/replay/webrick_live.rb'
    },
    adapter_source: {
      file: File.join(ForensicsCommon::WORKSPACE_ROOT, 'lib/rackup/handler/webrick.rb'),
      snapshot: 'forensics/source/rackup-handler-webrick.rb'
    },
    input: {
      kind: 'raw-http-request-bytes',
      raw_fixture: "forensics/fixtures/#{case_def[:raw_fixture]}",
      raw_request: raw_bytes
    },
    harness_result: harness_result
  }

  out_path = File.join(ForensicsCommon::RESULTS_DIR, case_def[:output_file])
  ForensicsCommon.write_json(out_path, artifact)

  receipt = harness_result[:app_receipt] || {}
  observed = receipt['observed_env'] || {}
  derived = receipt['rack_derived'] || {}
  puts "#{case_def[:scenario_id]} #{case_def[:scenario]} status=#{harness_result[:response_status]} errors=#{!harness_result[:service_error].nil? || !harness_result[:parse_error].nil?}"
  puts "  meta SERVER_NAME=#{harness_result[:meta_vars_raw]&.[]('SERVER_NAME').inspect} SERVER_PORT=#{harness_result[:meta_vars_raw]&.[]('SERVER_PORT').inspect} REQUEST_URI=#{harness_result[:meta_vars_raw]&.[]('REQUEST_URI').inspect}"
  puts "  app  SERVER_NAME=#{observed['SERVER_NAME'].inspect} SERVER_PORT=#{observed['SERVER_PORT'].inspect} PATH_INFO=#{observed['PATH_INFO'].inspect} REQUEST_PATH=#{observed['REQUEST_PATH'].inspect}"
  puts "  app  rack.url_scheme=#{observed['rack.url_scheme'].inspect} Rack#scheme=#{derived['scheme'].inspect} Rack#path=#{derived['request_path'].inspect}"
  if harness_result[:service_error]
    warn "  SERVICE ERROR: #{harness_result[:service_error][:class]}: #{harness_result[:service_error][:message]}"
  end
end
