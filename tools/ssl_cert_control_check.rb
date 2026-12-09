#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end ops-surface check for live Puma TLS certificate rotation.
#
# Spawns the real bin/puma CLI from this worktree with an ssl:// bind and a
# token-protected control server, then rotates the same on-disk certificate
# twice using the two operator-facing triggers:
#   1. `pumactl --control-url ... --control-token ... reload-ssl` (HTTP control
#      command, synchronous confirmation with a JSON serial report);
#   2. SIGWINCH delivered to the Puma PID (signal-triggered reload).
#
# A slow /long stream is opened and held across the pumactl switch; it must
# keep the old serial and deliver its complete body. Concurrent /fast requests
# must have zero failures. The Puma log must record both reloads.
#
# Runs inside the Linux lab (or any environment where local bind(2) is allowed
# and the rack gem is available to parse config.ru).

require 'socket'
require 'openssl'
require 'fileutils'
require 'open3'
require 'thread'
require 'tmpdir'

ROOT = File.expand_path('..', __dir__)
RUBY = RbConfig.ruby
PUMA_BIN = File.join(ROOT, 'bin', 'puma')
PUMACTL_BIN = File.join(ROOT, 'bin', 'pumactl')

OLD_SERIAL = 1001
NEW_SERIAL = 2002
NEWER_SERIAL = 3003
TOKEN = 'scene-token'

@failures = []
@lock = Mutex.new

def check(condition, message)
  puts "#{condition ? 'PASS' : 'FAIL'}: #{message}"
  @lock.synchronize { @failures << message } unless condition
end

def free_port
  server = TCPServer.new('127.0.0.1', 0)
  port = server.addr[1]
  server.close
  port
end

def generate_cert(dir, label, serial)
  key = OpenSSL::PKey::RSA.new(2048)
  cert = OpenSSL::X509::Certificate.new
  cert.version = 2
  cert.serial = serial
  name = OpenSSL::X509::Name.parse("/CN=#{label}/O=FeedbackLab")
  cert.subject = name
  cert.issuer = name
  cert.not_before = Time.now - 3600
  cert.not_after = Time.now + 3600 * 24 * 30
  cert.public_key = key.public_key
  factory = OpenSSL::X509::ExtensionFactory.new
  factory.subject_certificate = cert
  factory.issuer_certificate = cert
  cert.add_extension(factory.create_extension('basicConstraints', 'CA:FALSE', true))
  cert.add_extension(factory.create_extension('subjectAltName', 'IP:127.0.0.1,DNS:localhost'))
  cert.sign(key, OpenSSL::Digest.new('SHA256'))
  File.write(File.join(dir, "#{label}.crt"), cert.to_pem)
  File.write(File.join(dir, "#{label}.key"), key.to_pem)
end

def install_live_cert(dir, label, serial)
  generate_cert(dir, label, serial)
  File.rename(File.join(dir, "#{label}.crt"), File.join(dir, 'server.crt'))
  File.rename(File.join(dir, "#{label}.key"), File.join(dir, 'server.key'))
end

def serial_hex(ssl)
  ssl.peer_cert&.serial&.to_i&.to_s(16)&.upcase
end

def tls_connect(port)
  tcp = TCPSocket.new('127.0.0.1', port)
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
  ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
  ssl.sync_close = true
  ssl.connect
  ssl
end

def fast_request(port)
  ssl = nil
  begin
    ssl = tls_connect(port)
    serial = serial_hex(ssl)
    ssl.write("GET /fast HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    data = +''
    begin
      loop { data << ssl.readpartial(65_536) }
    rescue EOFError
    end
    head, body = data.split("\r\n\r\n", 2)
    ok = head.to_s.lines.first.to_s.match?(%r{HTTP/1\.[01] 200}) && body.to_s.include?('fast-ok')
    { ok: ok, serial: serial, error: ok ? nil : data[0, 160].inspect }
  rescue StandardError => e
    { ok: false, serial: nil, error: "#{e.class}: #{e.message}" }
  ensure
    ssl&.close rescue nil
  end
end

LONG_CHUNKS = 30
LONG_DELAY = 0.3

def chunk_for(id, index)
  prefix = format('L%<id>d-C%<i>03d-', id: id, i: index)
  chunk = prefix + ('x' * (512 - prefix.bytesize - 1)) + "\n"
  raise 'bad chunk' unless chunk.bytesize == 512

  chunk
end

def expected_long(id)
  (0...LONG_CHUNKS).map { |i| chunk_for(id, i) }.join
end

def long_stream(port, id, progress)
  result = { ok: false, serial_connect: nil, serial_end: nil, error: nil, bytes: 0 }
  ssl = nil
  begin
    ssl = tls_connect(port)
    result[:serial_connect] = serial_hex(ssl)
    ssl.write("GET /long?id=#{id} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    head_buf = +''
    until head_buf.include?("\r\n\r\n")
      head_buf << ssl.readpartial(65_536)
    end
    head, leftover = head_buf.split("\r\n\r\n", 2)
    raise "bad status #{head.lines.first}" unless head.lines.first.to_s.match?(%r{HTTP/1\.[01] 200})

    length = head[/[Cc]ontent-[Ll]ength:\s*(\d+)/, 1].to_i
    body = +leftover
    deadline = Time.now + 30
    while body.bytesize < length
      if progress && body.bytesize >= length / 2
        progress[:half] = true unless progress[:half]
      end
      raise 'long stalled' if Time.now > deadline

      chunk = ssl.readpartial(65_536)
      break if chunk.nil?

      body << chunk
    end
    result[:bytes] = body.bytesize
    result[:serial_end] = serial_hex(ssl)
    result[:ok] = body == expected_long(id)
    result[:error] = "body mismatch #{body.bytesize}/#{expected_long(id).bytesize}" unless result[:ok]
  rescue StandardError => e
    result[:error] = "#{e.class}: #{e.message}"
  ensure
    ssl&.close rescue nil
  end
  result
end

def wait_for_serial(port, expected_hex, timeout: 10)
  deadline = Time.now + timeout
  last = nil
  while Time.now < deadline
    result = fast_request(port)
    last = result[:serial]
    return result if result[:ok] && result[:serial] == expected_hex

    sleep 0.2
  end
  { ok: false, serial: last, error: 'serial never reached expected generation' }
end

def tcp_ready?(port)
  socket = TCPSocket.new('127.0.0.1', port)
  socket.close
  true
rescue SystemCallError
  false
end

def main
  dir = ENV['SCENE_DIR'] || Dir.mktmpdir('ssl-control-scene-')
  keep_dir = ENV['SCENE_KEEP'] == '1'
  at_exit { FileUtils.rm_rf(dir) unless keep_dir }
  puts "CTRL-SCENE dir=#{dir}#{keep_dir ? ' (kept)' : ''}"

  install_live_cert(dir, 'old', OLD_SERIAL)

  File.write(File.join(dir, 'config.ru'), <<~RUBY)
    # frozen_string_literal: true
    def chunk_for(id, index)
      prefix = format('L%<id>d-C%<i>03d-', id: id, i: index)
      prefix + ('x' * (512 - prefix.bytesize - 1)) + "\\n"
    end

    APP = lambda do |env|
      case env['PATH_INFO']
      when '/fast'
        body = "fast-ok\\n"
        [200, { 'content-type' => 'text/plain', 'content-length' => body.bytesize.to_s }, [body]]
      when '/long'
        id = env['QUERY_STRING'].to_s[/id=(\\d+)/, 1].to_i
        expected = (0...#{LONG_CHUNKS}).map { |i| chunk_for(id, i) }.join
        enumerator = Enumerator.new do |yielder|
          #{LONG_CHUNKS}.times do |i|
            yielder << chunk_for(id, i)
            sleep #{LONG_DELAY}
          end
        end
        [200, { 'content-type' => 'application/octet-stream', 'content-length' => expected.bytesize.to_s }, enumerator]
      else
        [404, { 'content-length' => '9' }, ['not found\\n']]
      end
    end

    run APP
  RUBY

  https_port = free_port
  control_port = free_port
  bind_url = "ssl://127.0.0.1:#{https_port}?cert=#{File.join(dir, 'server.crt')}&key=#{File.join(dir, 'server.key')}"
  control_url = "tcp://127.0.0.1:#{control_port}"
  log_path = File.join(dir, 'puma.log')
  log_file = File.open(log_path, 'w')
  child_stdio = if ENV['CTRL_INHERIT'] == '1'
                  { out: $stdout, err: $stderr }
                else
                  { out: log_file, err: log_file }
                end

  env = ENV.to_h.merge('RUBYLIB' => File.join(ROOT, 'lib'),
                       'GEM_HOME' => ENV['GEM_HOME'] || '/opt/feedback-gems',
                       'GEM_PATH' => ENV['GEM_PATH'] || '/opt/feedback-gems')

  puma_args = [
    env, RUBY, '-I', File.join(ROOT, 'lib'), PUMA_BIN,
    '--dir', dir,
    '-b', bind_url,
    '--control-url', control_url,
    '--control-token', TOKEN,
    '--threads', '4:16',
    '-q'
  ]
  puma_args += ['--workers', ENV['SCENE_WORKERS'].to_s] if ENV['SCENE_WORKERS']&.to_i&.positive?
  puma_pid = Process.spawn(
    *puma_args,
    in: '/dev/null', **child_stdio, chdir: dir
  )
  puts "CTRL-SCENE puma pid=#{puma_pid} https=#{https_port} control=#{control_port} " \
       "workers=#{ENV['SCENE_WORKERS'] || 'single'}"

  begin
    deadline = Time.now + 25
    ports_ready = false
    until tcp_ready?(https_port) && tcp_ready?(control_port)
      if Time.now > deadline
        puts "CTRL-SCENE puma log:\n#{File.exist?(log_path) ? File.read(log_path)[-4000..] : '(no log)'}"
        raise 'puma did not open ports'
      end

      sleep 0.2
    end
    ports_ready = true
    ready = wait_for_serial(https_port, OLD_SERIAL.to_s(16).upcase, timeout: 15)
    check(ready[:ok], "initial CLI Puma serves old serial #{OLD_SERIAL} (saw #{ready[:serial]}, #{ready[:error]})")

    load_stop = false
    load_stats = { ok: 0, fail: 0 }
    load_mutex = Mutex.new
    load_threads = 4.times.map do
      Thread.new do
        while !load_stop
          result = fast_request(https_port)
          load_mutex.synchronize do
            result[:ok] ? load_stats[:ok] += 1 : load_stats[:fail] += 1
          end
        end
      end
    end

    progress = {}
    long_thread = Thread.new { @long_result = long_stream(https_port, 7, progress) }
    half_deadline = Time.now + 12
    until progress[:half] || Time.now > half_deadline
      sleep 0.1
    end
    check(progress[:half] == true, 'slow /long stream reached half body before the control reload')

    # Trigger 1: real pumactl talking to the token-protected control server.
    install_live_cert(dir, 'new', NEW_SERIAL)
    out, err, status = Open3.capture3(
      env, RUBY, '-I', File.join(ROOT, 'lib'), PUMACTL_BIN,
      '--control-url', control_url, '--control-token', TOKEN, 'reload-ssl',
      chdir: dir
    )
    puts "CTRL-SCENE pumactl exit=#{status.exitstatus} out=#{out.strip[0, 400]} err=#{err.strip[0, 300]}"
    check(status.success?, "pumactl reload-ssl exits 0 (stderr=#{err.strip[0, 200]})")
    check(out.include?(NEW_SERIAL.to_s(16).upcase) || out.include?('7D2'),
          'pumactl prints the new certificate serial report')

    switched = wait_for_serial(https_port, NEW_SERIAL.to_s(16).upcase)
    check(switched[:ok], "handshakes after pumactl switch present new serial #{NEW_SERIAL} " \
                         "(saw #{switched[:serial]}, #{switched[:error]})")

    long_thread.join(30)
    long_result = @long_result
    check(long_result&.dig(:ok), "long stream spanning the pumactl switch delivered the full body " \
                                 "(#{long_result&.dig(:bytes)} bytes, error=#{long_result&.dig(:error)})")
    check(long_result&.dig(:serial_connect) == OLD_SERIAL.to_s(16).upcase &&
          long_result&.dig(:serial_end) == OLD_SERIAL.to_s(16).upcase,
          "the pre-switch long session kept old serial #{OLD_SERIAL} (connect=#{long_result&.dig(:serial_connect)}, " \
          "end=#{long_result&.dig(:serial_end)})")

    # Trigger 2: SIGWINCH to the running Puma PID.
    install_live_cert(dir, 'newer', NEWER_SERIAL)
    begin
      Process.kill('WINCH', puma_pid)
      puts 'CTRL-SCENE sent SIGWINCH'
    rescue SystemCallError => e
      check(false, "SIGWINCH delivery failed: #{e.class}: #{e.message}")
    end
    winch = wait_for_serial(https_port, NEWER_SERIAL.to_s(16).upcase, timeout: 12)
    check(winch[:ok], "handshakes after SIGWINCH present newer serial #{NEWER_SERIAL} " \
                     "(saw #{winch[:serial]}, #{winch[:error]})")

    # Wrong token must be rejected by the control command (pumactl reports
    # the failure on stdout via its top-level rescue).
    bad_out, bad_err, bad_status = Open3.capture3(
      env, RUBY, '-I', File.join(ROOT, 'lib'), PUMACTL_BIN,
      '--control-url', control_url, '--control-token', 'wrong-token', 'reload-ssl',
      chdir: dir
    )
    check(!bad_status.success? && (bad_out.include?('Unauthorized') || bad_err.include?('Unauthorized')),
          "control command rejects a bad token (status=#{bad_status.exitstatus} " \
          "out=#{bad_out.strip[0, 160].inspect} err=#{bad_err.strip[0, 160].inspect})")

    sleep 1
    load_stop = true
    load_threads.each(&:join)
    puts "CTRL-SCENE concurrent fast load: ok=#{load_stats[:ok]} fail=#{load_stats[:fail]}"
    check(load_stats[:fail] == 0 && load_stats[:ok] > 20,
          "concurrent ordinary HTTPS requests had zero failures (#{load_stats[:ok]} ok)")

    log_file.flush
    log_content = File.read(log_path) rescue ''
    reload_lines = log_content.lines.grep(/SSL certificate reloaded/).size
    puts "CTRL-SCENE puma reload log lines=#{reload_lines}"
    check(reload_lines >= 2, "Puma log records both SSL reloads (#{reload_lines})")
    check(!log_content.match?(/\b(Error|Exception|Traceback)\b/),
          'Puma log contains no error/exception markers')
  rescue StandardError => e
    puts "CTRL-SCENE ERROR: #{e.class}: #{e.message}\n#{e.backtrace.first(8).join("\n")}"
    @failures << "orchestration error: #{e.class}: #{e.message}"
  ensure
    begin
      Process.kill('TERM', puma_pid)
      deadline = Time.now + 10
      while Process.wait(puma_pid, Process::WNOHANG).nil? && Time.now < deadline
        sleep 0.2
      end
      Process.kill('KILL', puma_pid) if Process.wait(puma_pid, Process::WNOHANG).nil?
    rescue Errno::ESRCH, Errno::ECHILD
    end
    log_file.close rescue nil
  end

  if @failures.empty?
    puts 'CTRL-SCENE RESULT: ALL CHECKS PASSED'
    exit 0
  else
    puts "CTRL-SCENE RESULT: #{@failures.size} CHECK(S) FAILED"
    @failures.each { |message| puts "  - #{message}" }
    exit 1
  end
end

main
