#!/usr/bin/env ruby
# frozen_string_literal: true
#
# Standalone intranet WEBrick service for the CGI environment convergence
# scenario.  Boots the same two declared routes used by acceptance.rb.
#
#   ruby examples/cgi_env_convergence/server.rb
#   PORT=18081 ruby examples/cgi_env_convergence/server.rb
#
# Then in another terminal:
#
#   curl -s -H 'X-Request-Id: demo-ops' -H 'X-Role: ops-auditor' \
#     'http://127.0.0.1:18081/routes/ops?scan=ordinary-names&from=manual'
#   curl -s -H 'X-Request-Id: demo-report' \
#     'http://127.0.0.1:18081/routes/report?scan=ordinary-names&from=manual'

require_relative "scenario"

port = Integer(ENV["CGI_DEMO_PORT"] || ENV["PORT"] || 18081)
log_path = CGIEnvConvergence.access_log_path
FileUtils.mkdir_p(File.dirname(log_path))
access_file = File.open(log_path, "a")

begin
  server = CGIEnvConvergence.build_server(
    access_log_targets: [$stdout, access_file],
    port: port
  )
rescue SystemCallError => ex
  access_file.close
  warn "[server] 无法监听 127.0.0.1:#{port}：#{ex.class}: #{ex.message}"
  warn "[server] 若当前环境禁止本地端口绑定，请在允许本地绑定的环境运行，" \
       "或运行 ruby -Ilib test/webrick/test_cgi_env_declaration.rb 做离线核对。"
  exit 2
end

%w[INT TERM].each do |signal|
  Signal.trap(signal) do
    puts "\n[server] received SIG#{signal}, shutting down ..."
    server.shutdown
    access_file.close
    exit(0)
  end
end

puts "[server] CGI environment convergence service listening on http://127.0.0.1:#{server[:Port]}"
puts "[server]   ops route    : /routes/ops      (allows HOME/USER/LOGNAME/HTTP_X_ROLE)"
puts "[server]   report route : /routes/report   (denies HOME/USER/LOGNAME/HTTP_X_ROLE)"
puts "[server] access log     : #{log_path}"

server.start
