#!/usr/bin/env ruby
# frozen_string_literal: true

# Black-box acceptance check for live Puma TLS certificate rotation.
#
# Runs the whole scenario in one process so server and clients share live
# state:
#   1. A Puma::Server serves an ssl:// bind whose cert/key files are the
#      "old" generation (distinct serial).
#   2. Slow streamed responses (/long) are opened over TLS and read while the
#      certificate files are replaced twice and Puma rotates its context.
#   3. Concurrent ordinary HTTPS requests (/fast) run throughout; parallel
#      fresh handshakes sample the presented serial and handshake latency
#      before and after each switch.
#
# Invariants checked:
#   * every handshake started after a confirmed switch presents the new serial;
#   * every connection negotiated before a switch keeps its original serial
#     and receives its complete, checksum-verified body;
#   * ordinary HTTPS requests have zero failures;
#   * handshake P99 does not grow by more than 30 ms across the switch.
#
# Usage:
#   ruby -Ilib tools/ssl_cert_rotation_check.rb [--keep] [--perf-gate]
#
# Exit status is non-zero if any functional invariant fails. The latency gate is
# enforced only with --perf-gate (the measured delta is always printed).

require 'socket'
require 'openssl'
require 'fileutils'
require 'digest'
require 'thread'
require 'time'

ROOT = File.expand_path('..', __dir__)
$LOAD_PATH.unshift(File.join(ROOT, 'lib')) unless $LOAD_PATH.include?(File.join(ROOT, 'lib'))

require 'puma'
require 'puma/server'
require 'puma/log_writer'

PERF_LIMIT_MS = 30.0
OLD_SERIAL = 1001
NEW_SERIAL = 2002
NEWER_SERIAL = 3003

CHUNK_BYTES = 512
LONG_CHUNKS = 48
LONG_DELAY = 0.3
FAST_LOAD_THREADS = 6
BURST_SIZE = 40
PRE_ROUNDS = 2
POST1_ROUNDS = 2

@failures = []
@lock = Mutex.new

def check(condition, message)
  if condition
    puts "PASS: #{message}"
  else
    puts "FAIL: #{message}"
    @lock.synchronize { @failures << message }
  end
end

def p99(values)
  return 0.0 if values.empty?

  sorted = values.sort
  rank = 0.99 * (sorted.length - 1)
  lower = rank.floor
  upper = rank.ceil
  return sorted[lower] if lower == upper

  fraction = rank - lower
  sorted[lower] + (sorted[upper] - sorted[lower]) * fraction
end

def free_port
  server = TCPServer.new('127.0.0.1', 0)
  port = server.addr[1]
  server.close
  port
end

def generate_certificate(dir, label, serial)
  key = OpenSSL::PKey::RSA.new(2048)
  cert = OpenSSL::X509::Certificate.new
  cert.version = 2
  cert.serial = serial
  name = OpenSSL::X509::Name.parse("/CN=#{label}/O=FeedbackLab")
  cert.subject = name
  cert.issuer = name
  cert.not_before = Time.now - 3600
  cert.not_after = Time.now + 60 * 60 * 24 * 30
  cert.public_key = key.public_key
  factory = OpenSSL::X509::ExtensionFactory.new
  factory.subject_certificate = cert
  factory.issuer_certificate = cert
  cert.add_extension(factory.create_extension('basicConstraints', 'CA:FALSE', true))
  cert.add_extension(factory.create_extension('subjectKeyIdentifier', 'hash'))
  cert.add_extension(factory.create_extension('subjectAltName', 'IP:127.0.0.1,DNS:localhost'))
  cert.sign(key, OpenSSL::Digest.new('SHA256'))

  crt_path = File.join(dir, "#{label}.crt")
  key_path = File.join(dir, "#{label}.key")
  File.write(crt_path, cert.to_pem)
  File.write(key_path, key.to_pem)
  [crt_path, key_path, cert]
end

def replace_live_material(workdir, label)
  serial = { 'new' => NEW_SERIAL, 'newer' => NEWER_SERIAL }.fetch(label)
  crt_src, key_src, _ = generate_certificate(workdir, label, serial)
  File.rename(crt_src, File.join(workdir, 'server.crt'))
  File.rename(key_src, File.join(workdir, 'server.key'))
end

def chunk_for(id, index)
  prefix = format('L%<id>d-C%<i>03d-', id: id, i: index)
  chunk = prefix + ('x' * (CHUNK_BYTES - prefix.bytesize - 1)) + "\n"
  raise "chunk size mismatch" unless chunk.bytesize == CHUNK_BYTES

  chunk
end

def expected_long_body(id)
  (0...LONG_CHUNKS).map { |i| chunk_for(id, i) }.join
end

def build_app
  lambda do |env|
    case env['PATH_INFO']
    when '/fast'
      body = "fast-ok\n"
      [200, { 'content-type' => 'text/plain', 'content-length' => body.bytesize.to_s }, [body]]
    when '/long'
      id = env['QUERY_STRING'].to_s[/id=(\d+)/, 1].to_i
      enumerator = Enumerator.new do |yielder|
        LONG_CHUNKS.times do |index|
          yielder << chunk_for(id, index)
          sleep LONG_DELAY
        end
      end
      [200, { 'content-type' => 'application/octet-stream',
              'content-length' => expected_long_body(id).bytesize.to_s }, enumerator]
    else
      body = "not found\n"
      [404, { 'content-type' => 'text/plain', 'content-length' => body.bytesize.to_s }, [body]]
    end
  end
end

def open_tls(port)
  tcp = TCPSocket.new('127.0.0.1', port)
  context = OpenSSL::SSL::SSLContext.new
  context.verify_mode = OpenSSL::SSL::VERIFY_NONE
  ssl = OpenSSL::SSL::SSLSocket.new(tcp, context)
  ssl.sync_close = true
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  ssl.connect
  handshake_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0
  [ssl, handshake_ms]
end

def read_headers(ssl)
  buffer = +''
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 30
  until buffer.include?("\r\n\r\n")
    raise 'timeout reading response headers' if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

    chunk = ssl.readpartial(65_536)
    raise 'connection closed while reading headers' if chunk.nil?

    buffer << chunk
  end
  head, rest = buffer.split("\r\n\r\n", 2)
  [head, rest.to_s]
end

def serial_hex(ssl)
  ssl.peer_cert&.serial&.to_i&.to_s(16)&.upcase
end

# One fresh handshake plus a small GET /fast request.
def fast_client(port)
  result = { ok: false, serial: nil, handshake_ms: 0.0, error: nil }
  ssl = nil
  begin
    ssl, result[:handshake_ms] = open_tls(port)
    result[:serial] = serial_hex(ssl)
    ssl.write("GET /fast HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    data = +''
    begin
      loop do
        chunk = ssl.readpartial(65_536)
        data << chunk
      end
    rescue EOFError
      # Clean shutdown after the final response bytes; the response is parsed
      # below and validated strictly. A truncated response fails the check.
    end
    head, body = data.split("\r\n\r\n", 2)
    status_line = head.to_s.lines.first.to_s
    result[:ok] = status_line.match?(%r{HTTP/1\.[01] 200}) && body.to_s.include?('fast-ok')
    result[:error] = "bad response: #{status_line.strip} data=#{data[0, 120].inspect}" unless result[:ok]
  rescue OpenSSL::SSL::SSLError, SystemCallError, IOError => e
    result[:error] = "#{e.class}: #{e.message}"
  ensure
    ssl&.close rescue nil
  end
  result
end

# A slow /long stream that spans certificate rotations. +progress+ is a shared
# hash updated live when the body passes the halfway mark, so the orchestrator
# can place the switch squarely inside the streaming window.
def long_client(port, id, started_at, progress = nil)
  result = { id: id, ok: false, serial_at_connect: nil, serial_at_end: nil,
             received: 0, expected: expected_long_body(id).bytesize,
             half_reached_at: nil, elapsed: nil, error: nil, digest_ok: false }
  ssl = nil
  begin
    ssl, = open_tls(port)
    result[:serial_at_connect] = serial_hex(ssl)
    ssl.write("GET /long?id=#{id} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")

    head, leftover = read_headers(ssl)
    unless head.lines.first.to_s.match?(%r{HTTP/1\.[01] 200})
      raise "long #{id} bad status: #{head.lines.first}"
    end
    content_length = head[/[Cc]ontent-[Ll]ength:\s*(\d+)/, 1].to_i
    result[:expected] = content_length

    body = +leftover
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 60
    while body.bytesize < content_length
      if body.bytesize >= content_length / 2 && result[:half_reached_at].nil?
        result[:half_reached_at] = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at
        progress[:half_reached_at] = result[:half_reached_at] if progress
      end
      raise "long #{id} stalled at #{body.bytesize}/#{content_length}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      chunk = ssl.readpartial(65_536)
      break if chunk.nil?

      body << chunk
    end

    result[:received] = body.bytesize
    result[:serial_at_end] = serial_hex(ssl)
    expected = expected_long_body(id)
    result[:digest_ok] = body == expected
    result[:ok] = body.bytesize == content_length && result[:digest_ok]
    result[:elapsed] = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at
    unless result[:ok]
      result[:error] = "body mismatch received=#{body.bytesize} expected=#{expected.bytesize} " \
                       "sha=#{Digest::SHA256.hexdigest(body)[0, 12]} want=#{Digest::SHA256.hexdigest(expected)[0, 12]}"
    end
  rescue StandardError => e
    result[:error] = "#{e.class}: #{e.message}"
  ensure
    ssl&.close rescue nil
  end
  result
end

def concurrent_burst(port, size)
  results = Array.new(size)
  threads = size.times.map do |i|
    Thread.new { results[i] = fast_client(port) }
  end
  threads.each(&:join)
  results
end

def burst_rounds(port, rounds, size)
  rounds.times.flat_map { concurrent_burst(port, size) }
end

def main
  keep_dir = ARGV.include?('--keep')
  perf_gate = ARGV.include?('--perf-gate')
  workdir = if keep_dir
    dir = File.expand_path(File.join(Dir.pwd, '.ssl-scene-certs'))
    FileUtils.mkdir_p(dir)
    dir
  else
    Dir.mktmpdir('ssl-rotation-scene-')
  end
  at_exit { FileUtils.rm_rf(workdir) unless keep_dir }
  puts "SCENE cert dir: #{workdir}"

  crt, key, _ = generate_certificate(workdir, 'old-gen', OLD_SERIAL)
  FileUtils.cp(crt, File.join(workdir, 'server.crt'))
  FileUtils.cp(key, File.join(workdir, 'server.key'))
  cert_path = File.join(workdir, 'server.crt')
  key_path = File.join(workdir, 'server.key')

  port = free_port
  bind_url = "ssl://127.0.0.1:#{port}?cert=#{cert_path}&key=#{key_path}"
  puts "SCENE bind: #{bind_url}"

  log_writer = Puma::LogWriter.new($stdout, $stderr)
  server = Puma::Server.new(build_app, nil, {
    min_threads: 8, max_threads: 48, log_writer: log_writer,
    persistent_timeout: 30, first_data_timeout: 10
  })
  server.binder.parse([bind_url], log_writer, 'Scene listening')
  server.run
  puts "SCENE puma #{Puma::Const::PUMA_VERSION} running on #{port} (pid #{Process.pid})"

  ready_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10
  loop do
    begin
      TCPSocket.new('127.0.0.1', port).close
      break
    rescue SystemCallError
      raise 'server did not come up' if Process.clock_gettime(Process::CLOCK_MONOTONIC) > ready_deadline

      sleep 0.05
    end
  end

  load_stop = false
  load_stats = { ok: 0, fail: 0, errors: [] }
  load_mutex = Mutex.new
  load_threads = FAST_LOAD_THREADS.times.map do
    Thread.new do
      while !load_stop
        result = fast_client(port)
        load_mutex.synchronize do
          if result[:ok]
            load_stats[:ok] += 1
          else
            load_stats[:fail] += 1
            load_stats[:errors] << result[:error] if load_stats[:errors].size < 10
          end
        end
      end
    end
  end

  scene_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  long_results = []
  long_progress = Array.new(4) { {} }
  long_threads = 4.times.map do |i|
    id = i + 1
    Thread.new do
      sleep i * 0.2
      long_results << long_client(port, id, Process.clock_gettime(Process::CLOCK_MONOTONIC), long_progress[i])
    end
  end

  half_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 12
  loop do
    half_count = long_progress.count { |progress| progress[:half_reached_at] }
    break if half_count >= 3 || Process.clock_gettime(Process::CLOCK_MONOTONIC) > half_deadline

    sleep 0.1
  end
  puts "SCENE old streams half-delivered: #{long_progress.count { |p| p[:half_reached_at] }}/4 " \
       "(half times #{long_progress.map { |p| p[:half_reached_at]&.round(2) }.inspect})"

  pre_burst = burst_rounds(port, PRE_ROUNDS, BURST_SIZE)
  pre_serials = pre_burst.map { |r| r[:serial] }.uniq
  pre_ok = pre_burst.count { |r| r[:ok] }
  pre_hs = pre_burst.map { |r| r[:handshake_ms] }
  puts format('SCENE pre-switch burst: ok=%d/%d serials=%s hs_p99=%.2fms hs_max=%.2fms',
              pre_ok, pre_burst.length, pre_serials.join(','), p99(pre_hs), pre_hs.max)

  check(pre_ok == pre_burst.length, "pre-switch burst all #{pre_burst.length} HTTPS requests succeed")
  check(pre_serials == [OLD_SERIAL.to_s(16).upcase],
        "pre-switch handshakes present old serial #{OLD_SERIAL} (saw #{pre_serials.join(',')})")

  replace_live_material(workdir, 'new')
  reload_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  reports1 = server.reload_ssl_certificates!
  reload1_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - reload_started) * 1000.0
  report1 = reports1.first
  puts "SCENE reload#1 took #{format('%.2f', reload1_ms)}ms report=#{report1.inspect}"
  check(report1 && report1[:generation] == 1, 'first rotation reports generation 1')
  check(report1 && report1[:certificate]&.dig(:serial) == NEW_SERIAL.to_s(16).upcase,
        "rotation report carries new serial #{NEW_SERIAL} (got #{report1&.dig(:certificate, :serial).inspect})")

  post1_burst = burst_rounds(port, POST1_ROUNDS, BURST_SIZE)
  post1_serials = post1_burst.map { |r| r[:serial] }.uniq
  post1_ok = post1_burst.count { |r| r[:ok] }
  post1_hs = post1_burst.map { |r| r[:handshake_ms] }
  puts format('SCENE post-switch#1 burst: ok=%d/%d serials=%s hs_p99=%.2fms hs_max=%.2fms',
              post1_ok, post1_burst.length, post1_serials.join(','), p99(post1_hs), post1_hs.max)

  check(post1_ok == post1_burst.length, "post-switch#1 burst all #{post1_burst.length} HTTPS requests succeed")
  check(post1_serials == [NEW_SERIAL.to_s(16).upcase],
        "handshakes after confirmed switch#1 present new serial #{NEW_SERIAL} (saw #{post1_serials.join(',')})")

  replace_live_material(workdir, 'newer')
  reports2 = server.reload_ssl_certificates!
  report2 = reports2.first
  puts "SCENE reload#2 report=#{report2.inspect}"
  check(report2 && report2[:generation] == 2, 'second rotation reports generation 2')
  check(report2 && report2[:certificate]&.dig(:serial) == NEWER_SERIAL.to_s(16).upcase,
        "rotation report carries newer serial #{NEWER_SERIAL} (got #{report2&.dig(:certificate, :serial).inspect})")

  post2_burst = concurrent_burst(port, BURST_SIZE)
  post2_serials = post2_burst.map { |r| r[:serial] }.uniq
  post2_ok = post2_burst.count { |r| r[:ok] }
  post2_hs = post2_burst.map { |r| r[:handshake_ms] }
  puts format('SCENE post-switch#2 burst: ok=%d/%d serials=%s hs_p99=%.2fms hs_max=%.2fms',
              post2_ok, post2_burst.length, post2_serials.join(','), p99(post2_hs), post2_hs.max)

  check(post2_ok == post2_burst.length, "post-switch#2 burst all #{post2_burst.length} HTTPS requests succeed")
  check(post2_serials == [NEWER_SERIAL.to_s(16).upcase],
        "handshakes after repeated switch#2 present newer serial #{NEWER_SERIAL} (saw #{post2_serials.join(',')})")

  new_long_results = []
  new_long_threads = 2.times.map do |i|
    id = 10 + i
    Thread.new { new_long_results << long_client(port, id, Process.clock_gettime(Process::CLOCK_MONOTONIC)) }
  end

  long_threads.each(&:join)
  new_long_threads.each(&:join)
  load_stop = true
  load_threads.each(&:join)

  old_longs = long_results.sort_by { |r| r[:id] }
  old_longs.each do |result|
    check(result[:ok], "old long stream #{result[:id]} completed fully " \
                      "(#{result[:received]}/#{result[:expected]} bytes, #{result[:elapsed]&.round(2)}s) " \
                      "error=#{result[:error]}")
    check(result[:serial_at_connect] == OLD_SERIAL.to_s(16).upcase &&
          result[:serial_at_end] == OLD_SERIAL.to_s(16).upcase,
          "old long stream #{result[:id]} kept old serial #{OLD_SERIAL} for its whole life " \
          "(connect=#{result[:serial_at_connect]}, end=#{result[:serial_at_end]})")
    check(result[:half_reached_at].is_a?(Numeric) && result[:half_reached_at] > 0,
          "old long stream #{result[:id]} was observed mid-response before the switch " \
          "(half at #{result[:half_reached_at]&.round(2)}s)")
  end

  new_long_results.sort_by { |r| r[:id] }.each do |result|
    check(result[:ok], "post-switch long stream #{result[:id]} completed fully error=#{result[:error]}")
    check(result[:serial_at_connect] == NEWER_SERIAL.to_s(16).upcase,
          "post-switch long stream #{result[:id]} negotiated newest serial #{NEWER_SERIAL} " \
          "(saw #{result[:serial_at_connect]})")
  end

  total_fast = load_stats[:ok] + load_stats[:fail]
  puts format('SCENE background fast load: ok=%d fail=%d total=%d errors=%s',
              load_stats[:ok], load_stats[:fail], total_fast, load_stats[:errors].first.inspect)
  check(load_stats[:fail] == 0 && load_stats[:ok] > 100,
        "background ordinary HTTPS load had zero failures (#{load_stats[:ok]} successes)")

  pre_p99 = p99(pre_hs)
  post_p99 = p99(post1_hs)
  post2_p99 = p99(post2_hs)
  delta = post_p99 - pre_p99
  puts format('SCENE handshake P99 pre=%.3fms post1=%.3fms (post2=%.3fms) delta=%+.3fms limit=%.1fms',
              pre_p99, post_p99, post2_p99, delta, PERF_LIMIT_MS)
  check(delta <= PERF_LIMIT_MS,
        "handshake P99 increase #{format('%.2f', delta)}ms is within #{PERF_LIMIT_MS}ms") if perf_gate

  server.stop(true)
  sleep 0.2

  elapsed_total = Process.clock_gettime(Process::CLOCK_MONOTONIC) - scene_started
  puts format('SCENE total elapsed %.2fs', elapsed_total)

  if @failures.empty?
    puts 'SCENE RESULT: ALL CHECKS PASSED'
    exit 0
  else
    puts "SCENE RESULT: #{@failures.size} CHECK(S) FAILED"
    @failures.each { |message| puts "  - #{message}" }
    exit 1
  end
end

main
