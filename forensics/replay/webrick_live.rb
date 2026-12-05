# frozen_string_literal: true

# Optional LIVE-socket corroboration for scenario B/C.
#
# The default offline replay drives the real WEBrick parser and rackup adapter
# in-process because this sandbox denies TCP bind(2) (Errno::EPERM). Run this
# script in an environment where loopback binding is allowed (or enable
# sandbox.network.allowLocalBinding in the Codex settings) to obtain genuine
# TCP request/response evidence:
#
#   ruby forensics/replay/webrick_live.rb
#   FORENSIC_LIVE_PORT=19204 ruby forensics/replay/webrick_live.rb

require_relative 'common'
ForensicsCommon.setup_load_path

require 'socket'
require 'webrick'
require 'rackup/handler/webrick'
require_relative '../app/forensic_app'

port = (ENV['FORENSIC_LIVE_PORT'] || '19203').to_i
result = { generated_at: ForensicsCommon.replay_at, port: port, cases: {} }

server = nil
thread = nil
begin
  server = Rackup::Handler::WEBrick::Server.new(
    ForensicApp,
    BindAddress: '127.0.0.1',
    Port: port,
    ServerName: 'relay.example.test',
    Logger: WEBrick::Log.new($stderr, WEBrick::BasicLog::WARN),
    AccessLog: []
  )
  thread = Thread.new { server.start }

  deadline = Time.now + 10
  until server.status == :Running || Time.now > deadline
    sleep 0.05
  end
  raise "server did not reach Running (status=#{server.status.inspect})" unless server.status == :Running

  {
    star: File.binread(File.join(ForensicsCommon::FIXTURES_DIR, 'webrick_star.raw')),
    normal: File.binread(File.join(ForensicsCommon::FIXTURES_DIR, 'webrick_normal.raw'))
  }.each do |name, raw|
    socket = TCPSocket.new('127.0.0.1', port)
    socket.write(raw)
    response = socket.read
    socket.close
    head, _, body = response.partition("\r\n\r\n")
    receipt = JSON.parse(body) rescue nil
    result[:cases][name] = { raw_response: response, status_line: head.split("\r\n").first, app_receipt: receipt }
  end
rescue => error
  result[:bind_or_run_error] = { class: error.class.name, message: error.message, backtrace: error.backtrace.first(10) }
  warn "webrick_live failed: #{error.class}: #{error.message}"
  warn 'If this is the sandbox EPERM on bind(2), run this script outside the sandbox or enable sandbox.network.allowLocalBinding.'
ensure
  begin
    server&.shutdown
    thread&.join(2)
  rescue StandardError
    nil
  end
end

ForensicsCommon.write_json(File.join(ForensicsCommon::RESULTS_DIR, 'webrick_live.json'), result)
puts "wrote results/webrick_live.json (error=#{result.key?(:bind_or_run_error)})"
