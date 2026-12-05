# frozen_string_literal: true

require_relative 'common'
require 'open3'

module ForensicsCGI
  module_function

  # Split the CGI wire response produced by Rackup::Handler::CGI
  # ("Status: ...\r\n" + headers + "\r\n" + body).
  def parse_wire(raw_stdout)
    head, separator, body = raw_stdout.partition("\r\n\r\n")
    raise 'CGI response has no header/body separator' unless separator

    lines = head.split("\r\n")
    status_line = lines.shift.to_s
    headers = {}
    lines.each do |line|
      key, value = line.split(': ', 2)
      headers[key.to_s.downcase] = value
    end

    receipt = nil
    parse_error = nil
    begin
      receipt = JSON.parse(body)
    rescue JSON::ParserError => error
      parse_error = error.message
    end

    {
      status_line: status_line,
      headers: headers,
      body: body,
      receipt: receipt,
      receipt_parse_error: parse_error
    }
  end

  # Spawn cgi_entry.rb as a separate Ruby process with a controlled environment,
  # mirroring a CGI gateway exec. Returns the parsed wire response plus diagnostics.
  def run_fixture(fixture_path, label)
    absolute_fixture = File.expand_path(fixture_path, ForensicsCommon::PACKAGE_ROOT)
    env = {
      'FORENSIC_FIXTURE_PATH' => absolute_fixture,
      'FORENSIC_REPLAY_AT' => ForensicsCommon.replay_at
    }

    stdout, stderr, wait_thread = Open3.capture3(
      env,
      RbConfig.ruby,
      File.join(ForensicsCommon::REPLAY_DIR, 'cgi_entry.rb'),
      stdin_data: ''
    )

    wire = parse_wire(stdout)
    {
      label: label,
      fixture_path: File.join('.', 'fixtures', File.basename(fixture_path)).sub('./fixtures/', 'fixtures/'),
      exit_status: wait_thread.exitstatus,
      stderr: stderr,
      raw_stdout: stdout,
      wire: wire,
      app_receipt: wire[:receipt]
    }
  end
end
