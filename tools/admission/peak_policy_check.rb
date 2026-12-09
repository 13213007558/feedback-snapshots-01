#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end acceptance check for FB-20261209-SS-R17:
# "runtime, reversible admission change without squeezing out accepted work".
#
# Boots the REAL Puma CLI from this worktree (bin/puma) with a generated config
# loading peak_scenario.rb, then drives the incident shape:
#   * continuous slow /slow requests on the normal lane;
#   * 8 health sampler threads recording client-observed /health latency in
#     baseline / confirmed-gated / reverted windows;
#   * ticket producers POST /tickets and collect every acceptance id;
#   * operator confirms a lower effective capacity via the control server
#     (GET /admission-apply?capacity=...&fast_reserve=...), later reverts it
#     (/admission-revert) and exercises pumactl;
#   * a monitor samples the combined /admission record (policy + gates +
#     thread pool + reactor socket wait + acceptance list) to JSONL.
#
# Acceptance contract:
#   1. same Puma PID throughout, no restart;
#   2. every sampled thread-pool running count <= configured max;
#   3. enforced records keep active gauges within the confirmed policy;
#   4. gated-window health P99 < 55 ms with >= 100 samples;
#   5. app-level slow concurrency bounded by capacity - fast_reserve;
#   6. every acceptance id reaches exactly one terminal state in the business
#      store and in the Puma admission ledger (counts match);
#   7. the combined record bundles thread_pool / socket_wait / acceptance;
#   8. revert restores native baseline; pumactl works end to end.
#
# Tunables: PEAK_BASELINE_SECONDS, PEAK_GATED_SECONDS, PEAK_REVERT_SECONDS,
# PEAK_MAX_THREADS, PEAK_CAPACITY, PEAK_FAST_RESERVE, PEAK_SLOW_THREADS,
# PEAK_HEALTH_THREADS, PEAK_TICKET_THREADS, PEAK_SLOW_MS, PEAK_EVIDENCE_DIR.

require 'socket'
require 'json'
require 'tmpdir'
require 'fileutils'
require 'thread'
require 'rbconfig'
require 'timeout'
require 'open3'

ROOT = File.expand_path('../..', __dir__)
$LOAD_PATH.unshift(File.join(ROOT, 'lib'))

MIN_THREADS = Integer(ENV.fetch('PEAK_MIN_THREADS', '4'))
MAX_THREADS = Integer(ENV.fetch('PEAK_MAX_THREADS', '16'))
CAPACITY = Integer(ENV.fetch('PEAK_CAPACITY', '8'))
FAST_RESERVE = Integer(ENV.fetch('PEAK_FAST_RESERVE', '3'))
SLOW_THREADS = Integer(ENV.fetch('PEAK_SLOW_THREADS', '6'))
HEALTH_THREADS = Integer(ENV.fetch('PEAK_HEALTH_THREADS', '8'))
TICKET_THREADS = Integer(ENV.fetch('PEAK_TICKET_THREADS', '2'))
SLOW_MS = Integer(ENV.fetch('PEAK_SLOW_MS', '120'))
JOB_MS = Integer(ENV.fetch('PEAK_JOB_MS', '120'))
BASELINE_SECONDS = Float(ENV.fetch('PEAK_BASELINE_SECONDS', '8'))
GATED_SECONDS = Float(ENV.fetch('PEAK_GATED_SECONDS', '22'))
REVERT_SECONDS = Float(ENV.fetch('PEAK_REVERT_SECONDS', '10'))
P99_LIMIT_MS = Float(ENV.fetch('PEAK_P99_LIMIT_MS', '55'))

@failures = []
@lock = Mutex.new

def check(condition, message)
  puts "#{condition ? 'PASS' : 'FAIL'}: #{message}"
  @lock.synchronize { @failures << message } unless condition
  condition
end

def free_port
  server = TCPServer.new('127.0.0.1', 0)
  port = server.addr[1]
  server.close
  port
end

def mono_ms
  Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond)
end

def http_call(port, method, path, body: nil, timeout: 15)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  sock = nil
  elapsed_ms = -> { (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0 }
  begin
    sock = TCPSocket.new('127.0.0.1', port)
    sock.close_on_exec = true
    request = +"#{method} #{path} HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nConnection: close\r\n"
    if body
      body = body.to_s
      request << "Content-Type: application/json\r\nContent-Length: #{body.bytesize}\r\n"
    end
    request << "\r\n"
    request << body if body
    sock.write(request)

    raw = +''
    Timeout.timeout(timeout) do
      while (chunk = sock.read(65_536))
        raw << chunk
      end
    end

    header_block, response_body = raw.split("\r\n\r\n", 2)
    status_line = header_block.to_s.split("\r\n", 1).first.to_s
    code = status_line.split(' ')[1].to_i
    headers = {}
    header_block.to_s.split("\r\n")[1..].each do |line|
      key, value = line.split(':', 2)
      headers[key.to_s.downcase] = value.to_s.strip if key
    end
    { code: code, headers: headers, body: response_body.to_s, ms: elapsed_ms.call }
  rescue Timeout::Error => e
    { code: 0, headers: {}, body: '', ms: elapsed_ms.call, error: e.class.name }
  rescue StandardError => e
    { code: 0, headers: {}, body: '', ms: elapsed_ms.call,
      error: "#{e.class}: #{e.message[0, 160]}" }
  ensure
    sock&.close rescue nil
  end
end

def json_get(port, path, timeout: 15)
  response = http_call(port, 'GET', path, timeout: timeout)
  [response, JSON.parse(response.body)]
rescue JSON::ParserError
  [response, { '_parse_error' => true, '_raw' => response&.body.to_s[0, 500] }]
end

def percentile_ms(samples)
  return nil if samples.empty?

  sorted = samples.sort
  index = (0.99 * sorted.length).ceil - 1
  sorted[[index, 0].max]
end

evidence_dir = ENV['PEAK_EVIDENCE_DIR'] || File.join(Dir.tmpdir, 'peak-admission-evidence')
begin
  FileUtils.mkdir_p(evidence_dir)
rescue StandardError
  evidence_dir = File.join(Dir.tmpdir, 'peak-admission-evidence')
  FileUtils.mkdir_p(evidence_dir)
end
records_path = File.join(evidence_dir, 'records.jsonl')
FileUtils.rm_f(records_path)

http_port = free_port
ctl_port = free_port
ctl_port = free_port while ctl_port == http_port
work_dir = Dir.mktmpdir('peak-admission-', evidence_dir)
scenario_path = File.expand_path('tools/admission/peak_scenario.rb', ROOT)
config_path = File.join(work_dir, 'peak_puma.rb')
puma_log = File.join(work_dir, 'puma.log')

config_source = <<~CONFIG_EOF
  # Generated by tools/admission/peak_policy_check.rb — do not edit.
  require #{scenario_path.inspect}

  bind 'tcp://127.0.0.1:#{http_port}'
  activate_control_app 'tcp://127.0.0.1:#{ctl_port}', no_token: true
  threads #{MIN_THREADS}, #{MAX_THREADS}

  app PeakScenario.app(job_ms: #{JOB_MS})
CONFIG_EOF
File.write(config_path, config_source)

puts "ROOT=#{ROOT}"
puts "http_port=#{http_port} control_port=#{ctl_port} evidence_dir=#{evidence_dir}"
puts "policy: capacity=#{CAPACITY} fast_reserve=#{FAST_RESERVE} max_threads=#{MAX_THREADS}"

ruby_bin = RbConfig.ruby
lib_dir = File.join(ROOT, 'lib')
puma_bin = File.join(ROOT, 'bin', 'puma')
pumactl_bin = File.join(ROOT, 'bin', 'pumactl')

child_env = ENV.to_h.dup
child_env['RUBYLIB'] = [lib_dir, ENV['RUBYLIB']].compact.join(File::PATH_SEPARATOR)
log_io = File.open(puma_log, 'w')

puma_pid = nil
producer_stop = false
monitor_stop = false
producer_threads = []
begin
  puma_pid = Process.spawn(
    child_env, ruby_bin, '-I', lib_dir, puma_bin, '-C', config_path,
    chdir: ROOT, out: log_io, err: [:child, :out]
  )
  puts "puma_pid=#{puma_pid}"

  ready = false
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 30
  while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
    if Process.wait(puma_pid, Process::WNOHANG)
      puts 'FATAL: puma exited early; log tail:'
      puts File.read(puma_log)[-4000..].to_s
      exit 2
    end
    response = http_call(http_port, 'GET', '/health', timeout: 2)
    if response[:code] == 200
      ready = true
      break
    end
    sleep 0.25
  end
  check(ready, 'Puma booted and /health answers on the app port')
  raise 'server not ready' unless ready

  ctl_mutex = Mutex.new
  records = []
  scene_samples = []
  record_lock = Mutex.new

  ctl_get = lambda do |path|
    ctl_mutex.synchronize { json_get(ctl_port, path, timeout: 10) }
  end

  monitor = Thread.new do
    File.open(records_path, 'a') do |io|
      until monitor_stop
        begin
          _response, record = ctl_get('/admission')
          if record.is_a?(Hash) && record['admission']
            record['_sampled_at_ms'] = mono_ms
            record_lock.synchronize { records << record }
            io.puts(JSON.generate(record))
            io.flush
          end
          _scene_response, scene = json_get(http_port, '/scene', timeout: 5)
          if scene.is_a?(Hash) && scene['slow_max']
            scene['_sampled_at_ms'] = mono_ms
            record_lock.synchronize { scene_samples << scene }
          end
        rescue StandardError => e
          warn "monitor sample error: #{e.class}: #{e.message}"
        end
        sleep 0.5
      end
    end
  end

  health_samples = []
  health_lock = Mutex.new
  ticket_ids = []
  ticket_lock = Mutex.new

  SLOW_THREADS.times do |index|
    producer_threads << Thread.new do
      until producer_stop
        result = http_call(http_port, 'GET', "/slow?ms=#{SLOW_MS}", timeout: 10)
        if result[:code] != 200
          @lock.synchronize { @failures << "slow producer #{index} got code #{result[:code]} #{result[:error]}" }
        end
      end
    end
  end

  TICKET_THREADS.times do |index|
    producer_threads << Thread.new do
      until producer_stop
        response = http_call(http_port, 'POST', '/tickets', body: '{}', timeout: 10)
        if response[:code] == 202
          begin
            data = JSON.parse(response.body)
            ticket_lock.synchronize { ticket_ids << data['ticket_id'] }
          rescue JSON::ParserError
            @lock.synchronize { @failures << "ticket producer #{index} bad JSON: #{response.body[0, 200]}" }
          end
        else
          @lock.synchronize { @failures << "ticket producer #{index} got code #{response[:code]}" }
        end
        sleep 0.5
      end
    end
  end

  health_started = mono_ms
  HEALTH_THREADS.times do |index|
    producer_threads << Thread.new do
      until producer_stop
        started = mono_ms
        result = http_call(http_port, 'GET', '/health', timeout: 10)
        finished = mono_ms
        if result[:code] == 200
          health_lock.synchronize { health_samples << [started, finished - started] }
        else
          @lock.synchronize { @failures << "health sampler #{index} got code #{result[:code]}" }
        end
        sleep 0.001
      end
    end
  end

  sleep 1.0

  baseline_begin = mono_ms
  sleep BASELINE_SECONDS
  baseline_end = mono_ms

  _resp, initial_record = ctl_get('/admission')
  check(initial_record['admission']&.dig('mode') == 'native',
        "initial policy is native (got #{initial_record['admission']&.dig('mode')})")
  check(initial_record['pid'] == puma_pid, "record pid #{initial_record['pid']} == puma pid #{puma_pid}")
  check(initial_record.dig('thread_pool', 'running').to_i <= MAX_THREADS,
        "baseline thread count #{initial_record.dig('thread_pool', 'running')} <= #{MAX_THREADS}")
  check(initial_record.dig('socket_wait', 'reactor_clients').is_a?(Integer),
        'record exposes socket_wait.reactor_clients')
  check(initial_record.dig('acceptance', 'tickets').is_a?(Array),
        'record exposes acceptance.tickets list')

  _resp, receipt_record = ctl_get('/admission')
  recent_requests = receipt_record.dig('acceptance', 'request_receipts', 'recent') || []
  fast_health_receipt = recent_requests.any? do |receipt|
    receipt['lane'] == 'fast' && receipt['path'] == '/health' && receipt['state'] == 'succeeded'
  end
  check(fast_health_receipt,
        'admission record lists terminal fast-lane /health request receipts ' \
        "(recent=#{recent_requests.size})")
  check(recent_requests.any? { |receipt| receipt['id'].to_s.start_with?('REQ-') },
        'Puma request receipts carry REQ- acceptance ids')

  apply_path = "/admission-apply?capacity=#{CAPACITY}&fast_reserve=#{FAST_RESERVE}&reason=peak-r17-check&source=check"
  apply_response, apply_json = ctl_get(apply_path)
  check(apply_response[:code] == 200,
        "admission-apply HTTP 200 (got #{apply_response[:code]} #{apply_response&.body&.[](0, 200)})")
  policy = apply_json.dig('policy') || {}
  check(policy['capacity'] == CAPACITY, "confirmed capacity=#{CAPACITY} (got #{policy['capacity']})")
  check(policy['fast_reserve'] == FAST_RESERVE,
        "confirmed fast_reserve=#{FAST_RESERVE} (got #{policy['fast_reserve']})")
  check(policy['enforced'] == true, 'confirmed policy is enforced/gated')
  apply_at = mono_ms

  # Reset scenario maxima, let slow requests that started before the
  # confirmation drain past the switch, then reset again so the gated
  # concurrency gauge only counts the confirmed window.
  http_call(http_port, 'GET', '/scene?reset=1')
  sleep(SLOW_MS / 1000.0 + 0.4)
  http_call(http_port, 'GET', '/scene?reset=1')

  sleep GATED_SECONDS
  gated_end = mono_ms

  _resp, gated_record = ctl_get('/admission')
  _scene_response, gated_scene = json_get(http_port, '/scene')
  check(gated_record['pid'] == puma_pid, 'same PID after applying policy')
  check(gated_record['admission']&.dig('mode') == 'gated', 'record reports gated mode')

  revert_response, revert_json = ctl_get('/admission-revert')
  check(revert_response[:code] == 200, "admission-revert HTTP 200 (got #{revert_response[:code]})")
  restored = revert_json.dig('policy') || {}
  check(restored['capacity'] == MAX_THREADS && restored['fast_reserve'] == 0 && restored['enforced'] == false,
        "revert restores baseline capacity=#{MAX_THREADS}/reserve=0/native (got #{restored.inspect})")
  revert_at = mono_ms

  sleep REVERT_SECONDS
  revert_end = mono_ms

  producer_stop = true
  producer_threads.each { |thread| thread.join(10) }
  sleep 1.5
  monitor_stop = true
  monitor.join(5)

  baseline_samples = health_samples.map { |at, ms| ms if at >= baseline_begin + 3000 && at <= baseline_end - 1000 }.compact
  gated_samples = health_samples.map { |at, ms| ms if at >= apply_at + 1000 && at <= gated_end - 1000 }.compact
  reverted_samples = health_samples.map { |at, ms| ms if at >= revert_at + 1000 && at <= revert_end }.compact

  baseline_p99 = percentile_ms(baseline_samples)
  gated_p99 = percentile_ms(gated_samples)
  reverted_p99 = percentile_ms(reverted_samples)
  puts "health samples: baseline=#{baseline_samples.size} p99=#{baseline_p99&.round(2)}ms | " \
       "gated=#{gated_samples.size} p99=#{gated_p99&.round(2)}ms | " \
       "reverted=#{reverted_samples.size} p99=#{reverted_p99&.round(2)}ms"
  check(gated_samples.size >= 100, "gated window has >=100 health samples (got #{gated_samples.size})")
  check(!gated_p99.nil? && gated_p99 < P99_LIMIT_MS,
        "gated-window short-request P99 #{gated_p99&.round(3)}ms < #{P99_LIMIT_MS}ms")

  max_running = records.map { |r| r.dig('thread_pool', 'running').to_i }.max || 0
  check(max_running <= MAX_THREADS,
        "actual Puma processor threads max=#{max_running} <= configured max #{MAX_THREADS}")

  gate_violations = records.select do |r|
    adm = r['admission'] || {}
    gates = adm['gates'] || {}
    pol = adm['policy'] || {}
    next false unless pol['enforced']
    gates['active_total'].to_i > pol['capacity'].to_i ||
      gates['active_normal'].to_i > pol['capacity'].to_i - pol['fast_reserve'].to_i
  end
  check(gate_violations.empty?,
        "all #{records.size} sampled records respect active<=capacity and normal<=capacity-fast_reserve " \
        "(violations=#{gate_violations.size})")

  saw_normal_waiter = records.any? { |r| (r.dig('admission', 'gates', 'waiters_normal').to_i > 0) }
  gated_scene_slow_max = gated_scene['slow_max'].to_i
  puts "scene gated slow_max=#{gated_scene_slow_max} (normal quota=#{CAPACITY - FAST_RESERVE}); " \
       "saw_normal_gate_waiter=#{saw_normal_waiter}; records=#{records.size}"
  check(gated_scene_slow_max <= CAPACITY - FAST_RESERVE,
        "app-level slow concurrency #{gated_scene_slow_max} <= normal quota #{CAPACITY - FAST_RESERVE}")
  check(gated_scene_slow_max >= SLOW_THREADS - 2 || saw_normal_waiter,
        "capacity actually binds the slow mix (slow_max=#{gated_scene_slow_max}, waiter=#{saw_normal_waiter})")

  sections_ok = records.all? do |r|
    r['thread_pool'].is_a?(Hash) && r['socket_wait'].is_a?(Hash) && r['acceptance'].is_a?(Hash) &&
      r.dig('acceptance', 'tickets').is_a?(Array)
  end
  check(sections_ok, 'every sampled record bundles thread_pool + socket_wait + acceptance list')

  ticket_ids = ticket_ids.uniq
  puts "accepted tickets collected=#{ticket_ids.size}"
  check(ticket_ids.size >= 20, "ticket producers issued a meaningful number of acceptance ids (#{ticket_ids.size})")

  pending = ticket_ids.dup
  drain_deadline = mono_ms + 45_000
  while !pending.empty? && mono_ms < drain_deadline
    still_pending = []
    pending.each do |id|
      _resp, ticket = json_get(http_port, "/tickets/#{id}", timeout: 5)
      state = ticket.is_a?(Hash) ? ticket['state'] : nil
      if %w[succeeded failed cancelled].include?(state)
        @lock.synchronize { @failures << "ticket #{id} terminal #{state}" } if state != 'succeeded'
      else
        still_pending << id
      end
    end
    pending = still_pending
    sleep 0.25 unless pending.empty?
  end
  check(pending.empty?,
        "all #{ticket_ids.size} acceptance ids reached a terminal business state (stuck=#{pending.size})")

  _resp, final_record = ctl_get('/admission')
  counts = final_record.dig('acceptance', 'ticket_counts') || {}
  ledger_succeeded = counts['succeeded'].to_i
  ledger_open = counts['accepted'].to_i + counts['running'].to_i
  puts "ledger ticket counts=#{counts.inspect}"
  check(ledger_succeeded == ticket_ids.size,
        "Puma acceptance ledger has one terminal finish per id: succeeded=#{ledger_succeeded} vs issued=#{ticket_ids.size}")
  check(ledger_open == 0, "no ticket left open in the Puma ledger (open=#{ledger_open})")
  check(final_record['pid'] == puma_pid, 'final record still reports the original Puma PID')

  alive =
    begin
      Process.kill(0, puma_pid)
      true
    rescue Errno::ESRCH
      false
    end
  check(alive, 'original Puma process is still alive after apply/revert/drain')

  cli_spec = {
    ruby_bin: ruby_bin, lib_dir: lib_dir, pumactl_bin: pumactl_bin,
    ctl_port: ctl_port, child_env: child_env, chdir: ROOT
  }

  def run_pumactl(spec, *args)
    command = [spec[:ruby_bin], '-I', spec[:lib_dir], spec[:pumactl_bin], '-Q', '-C',
               "tcp://127.0.0.1:#{spec[:ctl_port]}", *args]
    output, status = Open3.capture2e(spec[:child_env], *command, chdir: spec[:chdir])
    [status, output]
  rescue StandardError => e
    [nil, e.message]
  end

  status, output = run_pumactl(cli_spec, 'admission')
  check(status&.success?, "pumactl admission exits 0 (status=#{status.inspect})")
  check(output.include?('"mode":"native"') || output.include?('"mode": "native"'),
        "pumactl admission prints the combined record (#{output[0, 120].gsub(/\s+/, ' ')})")

  status, output = run_pumactl(cli_spec, 'admission-apply', CAPACITY.to_s, FAST_RESERVE.to_s)
  check(status&.success?, "pumactl admission-apply #{CAPACITY} #{FAST_RESERVE} exits 0")
  begin
    cli_apply = JSON.parse(output[/\{.*\}/m] || '{}')
    check(cli_apply.dig('policy', 'capacity') == CAPACITY,
          "pumactl apply confirms capacity #{CAPACITY} (got #{cli_apply.dig('policy', 'capacity')})")
  rescue JSON::ParserError
    check(false, "pumactl apply output is JSON: #{output[0, 300]}")
  end

  _resp, cli_record = ctl_get('/admission')
  check(cli_record&.dig('admission', 'policy', 'capacity') == CAPACITY,
        'HTTP record reflects the pumactl-confirmed capacity')

  status, output = run_pumactl(cli_spec, 'admission-revert')
  check(status&.success?, 'pumactl admission-revert exits 0')
  begin
    cli_revert = JSON.parse(output[/\{.*\}/m] || '{}')
    check(cli_revert.dig('policy', 'enforced') == false, 'pumactl revert returns to native mode')
  rescue JSON::ParserError
    check(false, "pumactl revert output is JSON: #{output[0, 300]}")
  end

  _resp, final_after_cli = ctl_get('/admission')
  check(final_after_cli&.dig('admission', 'mode') == 'native',
        'control record is native after pumactl revert')

  report = {
    'result' => @failures.empty? ? 'pass' : 'fail',
    'failures' => @failures,
    'pid' => puma_pid,
    'ports' => { 'http' => http_port, 'control' => ctl_port },
    'config' => { 'min_threads' => MIN_THREADS, 'max_threads' => MAX_THREADS,
                  'capacity' => CAPACITY, 'fast_reserve' => FAST_RESERVE },
    'p99_ms' => { 'baseline' => baseline_p99&.round(3), 'gated' => gated_p99&.round(3),
                  'reverted' => reverted_p99&.round(3), 'limit' => P99_LIMIT_MS },
    'samples' => { 'baseline' => baseline_samples.size, 'gated' => gated_samples.size,
                   'reverted' => reverted_samples.size, 'records' => records.size },
    'max_running_threads' => max_running,
    'gated_scene_slow_max' => gated_scene_slow_max,
    'saw_normal_waiter' => saw_normal_waiter,
    'tickets_issued' => ticket_ids.size,
    'ledger_counts' => counts,
    'evidence_dir' => evidence_dir,
    'records_jsonl' => records_path,
    'puma_log' => puma_log
  }
  begin
    File.write(File.join(evidence_dir, 'peak-report.json'), JSON.pretty_generate(report))
  rescue StandardError => e
    puts "WARN: could not write peak-report.json: #{e.class}: #{e.message}"
  end
  puts '--- REPORT ' + JSON.generate(report)
  puts "EVIDENCE_DIR=#{evidence_dir}"
ensure
  producer_stop = true
  monitor_stop = true
  if puma_pid
    begin
      Process.kill('TERM', puma_pid)
      kill_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 8
      while Process.clock_gettime(Process::CLOCK_MONOTONIC) < kill_deadline
        break if Process.wait(puma_pid, Process::WNOHANG)
        sleep 0.2
      end
      Process.kill('KILL', puma_pid) if Process.wait(puma_pid, Process::WNOHANG).nil?
    rescue Errno::ESRCH
      # already gone
    end
  end
  log_io.close rescue nil
end

puts @failures.empty? ? 'PEAK_POLICY_CHECK=PASS' : "PEAK_POLICY_CHECK=FAIL (#{@failures.size} failures)"
exit(@failures.empty? ? 0 : 1)
