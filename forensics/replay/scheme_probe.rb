# frozen_string_literal: true

# Focused matrix for the question: "the app only knows it received https —
# does that prove the client transport was TLS?"
#
# Every row executes the real adapter boundary (CGI child process or WEBrick
# parser+adapter). The replay itself never performs TLS: scheme values are
# either read from upstream CGI variables / headers or derived by Rack.

require_relative 'common'
require_relative 'cgi_harness'
require_relative 'webrick_harness'

ForensicsCommon.setup_load_path
FileUtils.mkdir_p(ForensicsCommon::PROBE_FIXTURES_DIR)

base_fixture = ForensicsCommon.read_json(File.join(ForensicsCommon::FIXTURES_DIR, 'cgi_mount.json'))
clean_base = base_fixture.reject { |key, _| %w[HTTPS HTTP_X_FORWARDED_PROTO HTTP_X_FORWARDED_SSL].include?(key) }

cgi_cases = {
  'cgi_plain' => {},
  'cgi_https_on' => { 'HTTPS' => 'on' },
  'cgi_https_yes' => { 'HTTPS' => 'yes' },
  'cgi_https_off' => { 'HTTPS' => 'off' },
  'cgi_xfp_only' => { 'HTTP_X_FORWARDED_PROTO' => 'https' },
  'cgi_xfpssl_on' => { 'HTTP_X_FORWARDED_SSL' => 'on' }
}

rows = []

cgi_cases.each do |name, extra|
  fixture = clean_base.merge(extra)
  fixture_path = File.join(ForensicsCommon::PROBE_FIXTURES_DIR, "#{name}.json")
  ForensicsCommon.write_json(fixture_path, fixture)

  result = ForensicsCGI.run_fixture(fixture_path, name)
  receipt = result[:app_receipt] || {}
  observed = receipt['observed_env'] || {}
  derived = receipt['rack_derived'] || {}

  rows << {
    case: name,
    adapter: 'rackup-cgi',
    input_signals: extra,
    process_exit_status: result[:exit_status],
    adapter_rack_url_scheme: observed['rack.url_scheme'],
    env_https_value: observed['HTTPS'],
    http_x_forwarded_proto: observed['HTTP_X_FORWARDED_PROTO'],
    http_x_forwarded_ssl: observed['HTTP_X_FORWARDED_SSL'],
    rack_request_scheme: derived['scheme'],
    rack_request_ssl: derived['ssl?'],
    stderr: result[:stderr]
  }
end

star_raw = File.binread(File.join(ForensicsCommon::FIXTURES_DIR, 'webrick_star.raw'))
normal_raw = File.binread(File.join(ForensicsCommon::FIXTURES_DIR, 'webrick_normal.raw'))

webrick_cases = {
  'webrick_star_plain' => star_raw,
  'webrick_star_xfp' => star_raw.gsub("Connection: close\r\n", "X-Forwarded-Proto: https\r\nConnection: close\r\n"),
  'webrick_normal_plain' => normal_raw,
  'webrick_normal_xfp' => normal_raw.gsub("Connection: close\r\n", "X-Forwarded-Proto: https\r\nConnection: close\r\n")
}

webrick_cases.each do |name, raw|
  result = ForensicWEBrick.run_raw(raw)
  receipt = result[:app_receipt] || {}
  observed = receipt['observed_env'] || {}
  derived = receipt['rack_derived'] || {}

  rows << {
    case: name,
    adapter: 'rackup-webrick',
    input_signals: { 'raw_request_headers' => raw.lines.grep(/\A(Host|X-Forwarded|Connection):/).map(&:strip) },
    service_error: result[:service_error],
    adapter_rack_url_scheme: observed['rack.url_scheme'],
    env_https_value: observed['HTTPS'],
    http_x_forwarded_proto: observed['HTTP_X_FORWARDED_PROTO'],
    http_x_forwarded_ssl: observed['HTTP_X_FORWARDED_SSL'],
    rack_request_scheme: derived['scheme'],
    rack_request_ssl: derived['ssl?']
  }
end

artifact = {
  generated_at: ForensicsCommon.replay_at,
  purpose: 'Demonstrate that rack.url_scheme / Rack::Request#scheme are asserted or derived fields, not transport observations.',
  rack_scheme_precedence: 'Rack::Request#scheme (rack-3.2.8/lib/rack/request.rb:253): HTTPS=="on" -> HTTP_X_FORWARDED_SSL=="on" -> Forwarded/X-Forwarded-Proto -> env["rack.url_scheme"].',
  rows: rows
}

ForensicsCommon.write_json(File.join(ForensicsCommon::RESULTS_DIR, 'scheme_probe.json'), artifact)

puts 'scheme probe matrix:'
puts format('%-22s %-14s %-18s %-18s', 'case', 'adapter', 'rack.url_scheme', 'Rack#scheme')
rows.each do |row|
  puts format('%-22s %-14s %-18p %-18p', row[:case], row[:adapter], row[:adapter_rack_url_scheme], row[:rack_request_scheme])
end
