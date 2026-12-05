# frozen_string_literal: true

require_relative 'common'
require_relative 'cgi_harness'

fixture_path = File.join(ForensicsCommon::FIXTURES_DIR, 'cgi_mount.json')
fixture = ForensicsCommon.read_json(fixture_path)
equivalent_raw = File.binread(File.join(ForensicsCommon::FIXTURES_DIR, 'cgi_mount.raw'))

result = ForensicsCGI.run_fixture(fixture_path, 'dc-a-cgi-normal-mount')

File.binwrite(File.join(ForensicsCommon::RESULTS_DIR, 'cgi_mount.raw'), result[:raw_stdout])
File.binwrite(File.join(ForensicsCommon::RESULTS_DIR, 'cgi_mount.stderr'), result[:stderr])

artifact = {
  scenario_id: 'A',
  scenario: 'cgi_normal_mount',
  title: '机房A：CGI 适配器处理普通挂载路径 GET /ops/incidents/2026-1205',
  generated_at: ForensicsCommon.replay_at,
  execution: {
    runner: 'forensics/replay/run_cgi_mount.rb',
    entrypoint: 'forensics/replay/cgi_entry.rb（独立 Ruby 子进程，经 Open3 启动）',
    handler_code: 'Rackup::Handler::CGI#run / #serve',
    exit_status: result[:exit_status],
    stderr: result[:stderr]
  },
  adapter_source: {
    file: File.join(ForensicsCommon::WORKSPACE_ROOT, 'lib/rackup/handler/cgi.rb'),
    snapshot: 'forensics/source/rackup-handler-cgi.rb'
  },
  input: {
    kind: 'upstream-cgi-environment-fixture',
    fixture_file: 'forensics/fixtures/cgi_mount.json',
    environment: fixture,
    equivalent_raw_http_request: equivalent_raw
  },
  output: {
    cgi_status_line: result[:wire][:status_line],
    cgi_headers: result[:wire][:headers],
    raw_response_file: 'forensics/results/cgi_mount.raw',
    receipt_parse_error: result[:wire][:receipt_parse_error],
    app_receipt: result[:app_receipt]
  }
}

ForensicsCommon.write_json(File.join(ForensicsCommon::RESULTS_DIR, 'cgi_mount.json'), artifact)

receipt = result[:app_receipt] || {}
observed = receipt['observed_env'] || {}
derived = receipt['rack_derived'] || {}
puts "A CGI mount exit=#{result[:exit_status]} #{result[:wire][:status_line]}"
puts "  SERVER_NAME=#{observed['SERVER_NAME'].inspect} SERVER_PORT=#{observed['SERVER_PORT'].inspect} HTTPS=#{observed['HTTPS'].inspect}"
puts "  SCRIPT_NAME=#{observed['SCRIPT_NAME'].inspect} PATH_INFO=#{observed['PATH_INFO'].inspect} REQUEST_PATH=#{observed['REQUEST_PATH'].inspect}"
puts "  rack.url_scheme=#{observed['rack.url_scheme'].inspect} Rack#scheme=#{derived['scheme'].inspect} Rack#path=#{derived['request_path'].inspect}"
warn result[:stderr] unless result[:stderr].to_s.empty?
