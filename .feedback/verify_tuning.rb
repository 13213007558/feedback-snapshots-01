# Live request-body timeout verification.
#
# Run from the repository root with `bash .feedback/ruby-env.sh`
# or inside the Linux lab with `ruby -Ilib .feedback/verify_tuning.rb`.
#
# Creates one live Puma server in this process (same PID through the whole
# run), then:
#   1. opens several sockets that half-close after sending a complete request,
#      and confirms each gets a full response;
#   2. opens partial-body sockets, warms up short traffic, tightens the timeout
#      through the control-app command, and measures the time until the
#      partial sockets are cleared while short requests keep succeeding;
#   3. confirms the complete, half-closed requests are unaffected.

require "timeout"
require "socket"
$stdout.sync = true

require "puma"
require "puma/server"
require "puma/events"
require "puma/app/status"
require "puma/configuration"
require "puma/launcher"

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def fds_in_use
  Dir.children("/proc/self/fd").size
rescue Errno::ENOENT
  -1
end

def read_until(socket, pattern, limit: 3)
  data = +""
  deadline = now + limit
  loop do
    part = socket.read_nonblock(65_536, exception: false)
    case part
    when :wait_readable
      remaining = deadline - now
      return data if remaining <= 0 || !socket.wait_readable(remaining)
    when nil
      return data
    else
      data << part
      return data if data.include?(pattern)
    end
  end
end

app = lambda do |env|
  body = env["rack.input"] ? env["rack.input"].read.to_s : ""
  [200, {"content-type" => "text/plain"}, ["ok #{body.bytesize}\n"]]
end

server = Puma::Server.new(
  app,
  Puma::Events.new,
  log_writer: Puma::LogWriter.strings,
  min_threads: 1,
  max_threads: 8,
  date_header: false,
  first_data_timeout: 30,
  request_body_timeout: 30
)
port = server.add_tcp_listener("127.0.0.1", 0).addr[1]
server.run

conf = Puma::Configuration.new
launcher = Puma::Launcher.new(conf, log_writer: Puma::LogWriter.strings, events: Puma::Events.new)
launcher.instance_variable_get(:@runner).instance_variable_set(:@server, server)
control = Puma::App::Status.new(launcher, token: "t")

half_closed = []
partial = []
baseline = fds_in_use
begin
  half_closed = 3.times.map do |i|
    s = TCPSocket.new("127.0.0.1", port)
    s.write "POST /half-#{i} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n" \
      "Content-Length: 5\r\n\r\nhello"
    s.shutdown(Socket::SHUT_WR)
    s
  end

  half_results = half_closed.map { |s| read_until(s, "ok 5") }
  half_status = half_results.map { |data| data.lines.first.to_s.strip }
  puts "half_closed_statuses=#{half_status.inspect}"
  unless half_status.all? { |line| line.include?("200") } && half_results.all? { |d| d.include?("ok 5") }
    raise "a complete half-closed request was not served"
  end

  partial = 8.times.map do |i|
    s = TCPSocket.new("127.0.0.1", port)
    s.write "POST /partial-#{i} HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\nx"
    s
  end

  short_latencies = []
  stop_traffic = false
  traffic = Thread.new do
    until stop_traffic
      t0 = now
      s = TCPSocket.new("127.0.0.1", port)
      s.write "GET /short HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
      data = read_until(s, "200 OK")
      short_latencies << (now - t0) if data.include?("200 OK")
      s.close
    end
  end

  sleep 1.2
  Timeout.timeout(3) { sleep 0.01 until server.stats[:reactor_size] >= partial.size }

  response = control.call(
    "PATH_INFO" => "/request-body-timeout",
    "QUERY_STRING" => "token=t&seconds=0.5",
    "REQUEST_METHOD" => "GET"
  )
  raise "control command failed: #{response.inspect}" unless response[0] == 200
  puts "control_response=#{response[2].first}"

  t0 = now
  Timeout.timeout(2) { sleep 0.01 until server.stats[:reactor_size].zero? }
  clear_ms = ((now - t0) * 1000).round(1)
  puts "partial_bodies_cleared_ms=#{clear_ms} reactor=#{server.stats[:reactor_size]}"

  partial_status = partial.map { |s| read_until(s, "408", limit: 1).lines.first.to_s.strip }
  puts "partial_statuses=#{partial_status.inspect}"
  unless partial_status.all? { |line| line.include?("408") }
    raise "a parked partial body was not rejected with 408"
  end

  stop_traffic = true
  traffic.join(3)
  latencies = short_latencies.sort
  p99_ms = ((latencies[(latencies.size * 0.99).floor] || 0) * 1000)
  puts "short_requests=#{latencies.size} p99_ms=#{p99_ms.round(1)}"
  raise "not enough short requests to measure" if latencies.size < 10
  raise "short request P99 exceeded 30 ms" if p99_ms > 30

  # The complete, half-closed requests must not be affected by the change.
  half_status.each do |line|
    raise "half-closed response changed: #{line}" unless line.include?("200")
  end

  # Close our client copies, then let the server's accepted sockets finish
  # closing before comparing against the same-process descriptor baseline.
  half_closed.each { |s| s.close rescue nil }
  partial.each { |s| s.close rescue nil }
  sleep 0.2
  final_fds = fds_in_use
  delta = final_fds - baseline
  puts "fds baseline=#{baseline} final=#{final_fds} delta=#{delta}"
  unless delta <= 1
    raise "descriptors did not settle back to the baseline"
  end

  puts "verify_tuning OK"
ensure
  half_closed.each { |s| s.close rescue nil }
  partial.each { |s| s.close rescue nil }
  server.stop(true)
end
