# frozen_string_literal: true

# Standalone black-box probe for the generation-aware memory monitor.
# Run inside the Linux laboratory:
#   python3 .lab/lab.py --seconds 220 -- ruby test/integration/memory_monitor_live_probe.rb
#
# Choreography mirrors the feedback incident and Pitchfork's slot-based
# rolling refork:
#   * 5 workers boot (generation 0);
#   * three long downloads are accepted by slots nr0..nr2 and stay open;
#   * USR2 asks the monitor to refork; the promotion is delivered to the
#     lowest-numbered current worker (nr0, busy with the first download),
#     so we release that first download early: its worker returns to its
#     message pump and spawns the generation-1 mold;
#   * the other two downloads keep streaming on generation 0 while the new
#     generation's workers replace the idle/freed slots;
#   * the PID-attributed status page must keep generations separate (no
#     double counting of old shared pages into the new generation), must
#     not false-alert under a huge threshold, and 200 short requests must
#     all succeed;
#   * a tiny PSS caliber produces exactly a cooldown-bounded candidate
#     action without killing any download PID;
#   * releasing the remaining streams removes all generation-0 reports;
#   * monitor CPU stays below 5% of one core.
#
# The deterministic accounting/lifecycle core is also replayed in-process
# with synthetic smaps rollups.  Exits non-zero on any failed check.

require 'net/http'
require 'json'
require 'fileutils'
require 'etc'

ROOT = File.expand_path('../..', __dir__)
lib_dir = File.join(ROOT, 'lib')
$LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)
require 'pitchfork'

FAILURES = []
$probe_checks = 0

def check(condition, message)
  $probe_checks += 1
  unless condition
    FAILURES << message
    warn "CHECK FAILED: #{message}"
  end
  condition
end

def step(message)
  puts "PROBE_STEP #{Time.now.strftime('%H:%M:%S')} #{message}"
  $stdout.flush
end

def wait_until(what, timeout: 25, interval: 0.2)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  loop do
    return true if yield
    raise "timed out waiting for: #{what}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    sleep interval
  end
end

def free_port
  socket = TCPServer.new('127.0.0.1', 0)
  port = socket.addr[1]
  socket.close
  port
end

def http_get(port, path, timeout: 5)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  response = Net::HTTP.start('127.0.0.1', port, read_timeout: timeout, open_timeout: timeout) do |http|
    http.get(path)
  end
  [response, Process.clock_gettime(Process::CLOCK_MONOTONIC) - started]
end

def read_json(path)
  JSON.parse(File.read(path))
rescue Errno::ENOENT, JSON::ParserError
  nil
end

def proc_cpu_ticks(pid)
  stat = File.read("/proc/#{pid}/stat")
  # Trailing newline and spaces in comm make the anchored regex fragile;
  # parse after the final closing parenthesis like the repo's own tests.
  fields = stat.rpartition(")").last.split
  [fields[11].to_i, fields[12].to_i]
end

def pid_alive?(pid)
  Process.kill(0, pid)
  true
rescue Errno::ESRCH
  false
rescue SystemCallError
  true
end

# ---------------------------------------------------------------------------
# Deterministic library replay of the exact double-count/withdrawal/storm
# contract (same fixture family as test/unit/test_memory_monitor.rb).
# ---------------------------------------------------------------------------
def library_incident_replay
  step 'library incident replay (PID attribution / withdrawal / storm guard)'
  clock = Object.new
  now = 10_000.0
  clock.define_singleton_method(:call) { now }

  old_rollup = "Rss: 180000 kB\nPss: 60000 kB\nShared_Clean: 100000 kB\n" \
               "Shared_Dirty: 0 kB\nPrivate_Clean: 20000 kB\nPrivate_Dirty: 60000 kB\n"
  new_rollup = "Rss: 170000 kB\nPss: 55000 kB\nShared_Clean: 100000 kB\n" \
               "Shared_Dirty: 0 kB\nPrivate_Clean: 15000 kB\nPrivate_Dirty: 55000 kB\n"
  big_rollup = new_rollup.gsub(/Pss:\s+\d+ kB/, 'Pss: 900000 kB')

  reports = [
    Pitchfork::MemoryReport.from_meminfo(Pitchfork::MemInfo.from_rollup(101, old_rollup, clock: clock),
                                         pid: 101, nr: 0, generation: 0, sequence: 1),
    Pitchfork::MemoryReport.from_meminfo(Pitchfork::MemInfo.from_rollup(102, old_rollup, clock: clock),
                                         pid: 102, nr: 1, generation: 0, sequence: 2),
    Pitchfork::MemoryReport.from_meminfo(Pitchfork::MemInfo.from_rollup(201, new_rollup, clock: clock),
                                         pid: 201, nr: 0, generation: 1, sequence: 3),
    Pitchfork::MemoryReport.from_meminfo(Pitchfork::MemInfo.from_rollup(202, new_rollup, clock: clock),
                                         pid: 202, nr: 1, generation: 1, sequence: 4),
  ]

  ledger = Pitchfork::MemoryLedger.new(clock: clock)
  reports.each { |report| ledger.publish(report) }

  new_gen_shared = ledger.totals(metric: :shared, version: 0, generation: 1).shared_kb
  check(new_gen_shared == 200_000, "new generation shared total must be 200000, got #{new_gen_shared}")
  check(ledger.totals(metric: :shared).shared_kb == 400_000, 'all-generation shared sum must be 400000')

  monitor = Pitchfork::MemoryMonitor.new(
    300_000, metric: :shared, scope: :current_generation,
    debounce: 1, cooldown: 100, ledger: ledger, clock: clock,
    current_generation: [0, 1], logger: Logger.new(File::NULL)
  )
  monitor.sampler = ->(_mon) { reports }
  actions = []
  monitor.action = ->(alert) { actions << alert }
  5.times { monitor.tick! }
  check(monitor.alerts.empty?, 'mixed-generation window with correct caliber must not alert')
  check(actions.empty?, 'mixed-generation window must not request candidates')

  big = Pitchfork::MemoryReport.from_meminfo(
    Pitchfork::MemInfo.from_rollup(303, big_rollup, clock: clock),
    pid: 303, nr: 2, generation: 1, sequence: 9
  )
  ledger.publish(big)
  ledger.withdraw(pid: 303, reason: 'retracted report')
  monitor2 = Pitchfork::MemoryMonitor.new(
    200_000, metric: :pss, scope: :current_generation, debounce: 1, cooldown: 100,
    ledger: ledger, clock: clock, current_generation: [0, 1], logger: Logger.new(File::NULL)
  )
  monitor2.tick!
  check(monitor2.alerts.empty?, 'withdrawn report must not count as a current alert')

  storm_ledger = Pitchfork::MemoryLedger.new(clock: clock)
  storm = Pitchfork::MemoryMonitor.new(
    10, metric: :pss, scope: :all, debounce: 2, cooldown: 30,
    ledger: storm_ledger, clock: clock, logger: Logger.new(File::NULL)
  )
  storm.sampler = ->(_mon) { [reports[2]] }
  storm_actions = []
  storm.action = ->(alert) { storm_actions << alert.number }
  20.times { storm.tick! }
  check(storm_actions.size <= 1, "cooldown must cap candidate actions, got #{storm_actions.size}")
  puts "LIBRARY_REPLAY_OK new_gen_shared=#{new_gen_shared} false_caliber_actions=0 storm_actions=#{storm_actions.size}"
end

library_incident_replay

# ---------------------------------------------------------------------------
# Live server scenario
# ---------------------------------------------------------------------------
workdir = File.join(Dir.tmpdir, "pitchfork-mem-probe-#{Process.pid}")
FileUtils.mkdir_p(workdir)
ENV['MEM_PROBE_DIR'] = workdir

port = free_port
status_path = File.join(workdir, 'memory-status.json')
caliber_path = File.join(workdir, 'memory-caliber.json')
withdraw_path = File.join(workdir, 'memory-withdraw.json')

app_path = File.join(workdir, 'app.ru')
File.write(app_path, <<'APP_RUBY')
  WORKDIR = ENV.fetch("MEM_PROBE_DIR") { Dir.pwd }
  IDS = %w[dl1 dl2 dl3]

  class DownloadBody
    def initialize(id)
      @id = id
    end

    def each
      File.write(File.join(WORKDIR, "stream-start-#{@id}"), "#{Process.pid}\n")
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 90
      index = 0
      released = -> {
        File.exist?(File.join(WORKDIR, "release-#{@id}")) ||
          File.exist?(File.join(WORKDIR, "release-all"))
      }
      until released.call || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        yield "chunk-#{@id}-#{index}\n"
        index += 1
        sleep 0.2
      end
      yield "FINAL-DOWNLOAD-#{@id}\n"
      File.write(File.join(WORKDIR, "stream-done-#{@id}"), "#{Process.pid}\n")
    end

    def close; end
  end

  app = lambda do |env|
    path = env["PATH_INFO"].to_s
    if path.start_with?("/stream/")
      id = path.split("/").last
      [200, { "content-type" => "text/plain" }, DownloadBody.new(id)]
    elsif path == "/ping"
      [200, { "content-type" => "text/plain" }, ["pong\n"]]
    else
      [404, { "content-type" => "text/plain" }, ["not-found\n"]]
    end
  end

  run app
APP_RUBY

config_path = File.join(workdir, 'pitchfork.conf.rb')
File.write(config_path, <<~CONF_RUBY)
  listen "127.0.0.1:#{port}"
  worker_processes 5
  timeout 60
  refork_max_unavailable 5

  memory_alert 10_000_000, metric: :shared, scope: :current_generation,
    interval: 0.25, cooldown: 5.0, debounce: 1,
    status_path: #{status_path.inspect},
    caliber_path: #{caliber_path.inspect},
    withdraw_path: #{withdraw_path.inspect}
CONF_RUBY

stderr_log = File.join(workdir, 'stderr.log')
stdout_log = File.join(workdir, 'stdout.log')
server_bin = File.join(ROOT, 'exe', 'pitchfork')

step "starting Pitchfork on port #{port} (workdir=#{workdir})"
server_env = ENV.to_h.merge(
  'RUBYLIB' => lib_dir,
  'GEM_HOME' => ENV['GEM_HOME'] || '/opt/feedback-gems',
  'GEM_PATH' => ENV['GEM_PATH'] || '/opt/feedback-gems',
  'MEM_PROBE_DIR' => workdir
)
monitor_pid = Process.spawn(
  server_env, Gem.ruby, server_bin, app_path, '-c', config_path,
  chdir: workdir, out: stdout_log, err: stderr_log
)
puts "PROBE_MONITOR_PID=#{monitor_pid}"

server_exited = false
begin
  wait_until('server healthy', timeout: 25) do
    begin
      response, = http_get(port, '/ping', timeout: 1)
      response.code == '200'
    rescue StandardError
      false
    end
  end
  step 'server healthy'

  wait_until('initial gen-0 workers reported', timeout: 15) do
    data = read_json(status_path)
    data && data['reports'].count { |r| r['generation'] == 0 && r['kind'] == 'worker' } >= 5
  end

  stream_ids = %w[dl1 dl2 dl3]
  stream_clients = {}
  stream_pids = {}
  stream_ids.each do |id|
    stream_clients[id] = Thread.new do
      response, _elapsed = http_get(port, "/stream/#{id}", timeout: 100)
      response
    rescue StandardError => error
      error
    end

    marker = File.join(workdir, "stream-start-#{id}")
    wait_until("stream #{id} accepted", timeout: 10) do
      if File.exist?(marker)
        stream_pids[id] = Integer(File.read(marker).strip)
        true
      else
        false
      end
    end
  end
  puts "PROBE_STREAM_PIDS=#{stream_pids.inspect} distinct=#{stream_pids.values.uniq.size}"
  check(stream_pids.values.uniq.size == 3, 'three streams must land on three distinct workers')

  step 'USR2 refork while downloads are in flight'
  Process.kill(:USR2, monitor_pid)

  # The promotion is queued to slot nr0, which serves dl1.  Release dl1 so
  # that worker reaches its message pump and spawns the generation-1 mold.
  File.write(File.join(workdir, 'release-dl1'), '')
  wait_until('dl1 completed after early release', timeout: 15) do
    File.exist?(File.join(workdir, 'stream-done-dl1'))
  end
  dl1_result = stream_clients['dl1'].value
  dl1_body = dl1_result.is_a?(StandardError) ? nil : dl1_result.body.to_s
  check(dl1_body.to_s.include?('FINAL-DOWNLOAD-dl1'), 'early-released promoter stream dl1 completes fully')

  wait_until('generation [0,1] with replacement workers', timeout: 30) do
    data = read_json(status_path)
    data && data['current_generation'] == [0, 1] &&
      data['reports'].count { |r| r['generation'] == 1 && r['kind'] == 'worker' } >= 2
  end
  step 'new generation is up; dl2/dl3 still streaming on generation 0'
  sleep 1.0

  snapshots = []
  4.times do
    data = read_json(status_path)
    snapshots << data if data
    sleep 0.4
  end
  latest = snapshots.compact.last
  check(latest, 'status snapshot available during mixed-generation window')

  long_ids = %w[dl2 dl3]
  if latest
    by_pid = latest['reports'].to_h { |report| [report['pid'], report] }

    long_ids.each do |id|
      pid = stream_pids[id]
      report = by_pid[pid]
      check(!report.nil?, "long stream pid #{pid} (#{id}) present in status reports")
      next unless report

      check(report['generation'] == 0,
            "old download pid #{pid} must stay attributed to generation 0, got #{report['generation']}")
      check(pid_alive?(pid), "old download pid #{pid} still alive during rollout")

      begin
        real = Pitchfork::MemInfo.new(pid)
        pss_tol = [2_000, (report['pss_kb'] * 0.25).to_i].max
        shared_tol = [2_000, (report['shared_kb'] * 0.25).to_i].max
        check((real.pss - report['pss_kb']).abs <= pss_tol,
              "pid #{pid} PSS #{report['pss_kb']} matches /proc (#{real.pss})")
        check((real.shared_memory - report['shared_kb']).abs <= shared_tol,
              "pid #{pid} shared #{report['shared_kb']} matches /proc (#{real.shared_memory})")
      rescue StandardError => error
        check(false, "could not read /proc for stream pid #{pid}: #{error.class}")
      end
    end

    gen1 = latest['reports'].select { |r| r['generation'] == 1 }
    current = latest.dig('totals', 'current_generation')
    check(current && current['shared_kb'] == gen1.sum { |r| r['shared_kb'] },
          'current-generation shared total must equal its own reports (old pages not folded in twice)')
    check(current && current['pss_kb'] == gen1.sum { |r| r['pss_kb'] },
          'current-generation PSS total must equal its own reports')
    check(latest.dig('totals', 'all', 'shared_kb') == latest['reports'].sum { |r| r['shared_kb'] },
          'all-generation shared total must equal sum of every active report')

    gen0_pids = latest['reports'].select { |r| r['generation'] == 0 }.map { |r| r['pid'] }
    gen1_pids = gen1.map { |r| r['pid'] }
    check((gen0_pids & gen1_pids).empty?, 'a PID must never be reported in two generations')
  end

  max_actions = snapshots.compact.map { |d| d['action_count'].to_i }.max || 0
  any_alert = snapshots.compact.any? { |d| !d['alerts'].empty? }
  check(!any_alert, 'correctly attributed readings below the caliber must not alert')
  check(max_actions == 0, "the huge false caliber must not request candidates (action_count=#{max_actions})")

  step '200 short requests across the mixed-generation window'
  latencies = []
  failures = 0
  200.times do |index|
    begin
      response, elapsed = http_get(port, "/ping?n=#{index}", timeout: 5)
      if response.code == '200' && response.body.include?('pong')
        latencies << elapsed
      else
        failures += 1
      end
    rescue StandardError
      failures += 1
    end
  end
  latencies.sort!
  p50 = latencies[latencies.size / 2]
  p95 = latencies[(latencies.size * 0.95).to_i]
  max_latency = latencies.max
  puts "PROBE_SHORT_REQUESTS total=200 failures=#{failures} p50=#{(p50 * 1000).round(1)}ms " \
       "p95=#{(p95 * 1000).round(1)}ms max=#{(max_latency * 1000).round(1)}ms"
  check(failures == 0, "200 short requests must all succeed, failures=#{failures}")
  check(max_latency < 3.0, "short request max latency #{max_latency.round(3)}s exceeds 3s")

  step 'switching caliber to a tiny PSS limit'
  File.write(caliber_path, JSON.generate(metric: 'pss', limit_kb: 1))
  wait_until('a real alert and candidate action', timeout: 12) do
    data = read_json(status_path)
    data && data['action_count'].to_i >= 1 && !data['alerts'].empty?
  end
  after_alert = read_json(status_path)
  alert = after_alert['alerts'].last
  check(alert && alert['value_kb'].to_i > 1, "alert value must reflect real PSS: #{alert && alert['value_kb']}")
  check(alert && !alert['sources'].empty?, 'alert must cite real source reports')
  puts "PROBE_REAL_ALERT number=#{alert && alert['number']} metric=#{alert && alert['metric']} " \
       "value_kb=#{alert && alert['value_kb']} sources=#{alert && (alert['sources'] || []).size} " \
       "action_taken=#{alert && alert['action_taken']}"

  long_ids.each do |id|
    check(pid_alive?(stream_pids[id]), "long download pid #{stream_pids[id]} survives the alert action")
  end
  response, = http_get(port, '/ping', timeout: 5)
  check(response.code == '200', 'server stays healthy after the alert action')

  before_actions = read_json(status_path)['action_count'].to_i
  sleep 2.0
  after_cooldown = read_json(status_path)['action_count'].to_i
  check(after_cooldown == before_actions,
        "cooldown must bound actions (before=#{before_actions}, after=#{after_cooldown})")

  File.write(caliber_path, JSON.generate(metric: 'shared', limit_kb: 10_000_000))
  sleep 1.0

  step 'releasing the remaining downloads and joining clients'
  File.write(File.join(workdir, 'release-all'), '')
  long_ids.each do |id|
    result = stream_clients[id].value
    if result.is_a?(StandardError)
      check(false, "stream #{id} client errored: #{result.class} #{result.message}")
    else
      check(result.body.to_s.include?("FINAL-DOWNLOAD-#{id}"), "stream #{id} completes with its final marker")
    end
  end

  wait_until('remaining stream-done markers', timeout: 10) do
    long_ids.all? { |id| File.exist?(File.join(workdir, "stream-done-#{id}")) }
  end

  step 'waiting for generation-0 state to be cleaned up'
  wait_until('generation 0 reports removed', timeout: 30) do
    data = read_json(status_path)
    data && data['reports'].none? { |r| r['generation'] == 0 } &&
      long_ids.none? { |id| data['reports'].any? { |r| r['pid'] == stream_pids[id] } }
  end
  long_ids.each do |id|
    wait_until("stream pid #{stream_pids[id]} exited", timeout: 10) { !pid_alive?(stream_pids[id]) }
  end
  final_ledger = read_json(status_path)
  puts "PROBE_CLEANUP ledger_size=#{final_ledger['ledger_size']} generations=#{final_ledger['generations'].keys.inspect} " \
       "withdrawn=#{final_ledger['withdrawn_count']} removed=#{final_ledger['removed_count']}"
  check(final_ledger['reports'].none? { |r| r['generation'] == 0 }, 'no old-generation state may remain')

  step 'measuring monitor CPU over a quiet 8s window'
  sleep 2.0
  ticks_before = proc_cpu_ticks(monitor_pid).sum
  cpu_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  traffic = Thread.new { 60.times { http_get(port, '/ping', timeout: 5) rescue nil } }
  sleep 8.0
  ticks_after = proc_cpu_ticks(monitor_pid).sum
  cpu_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - cpu_started
  traffic.join(5)
  clk_tck = Etc.sysconf(Etc::SC_CLK_TCK) || 100
  cores_used = ((ticks_after - ticks_before) / clk_tck.to_f) / cpu_elapsed
  puts "PROBE_MONITOR_CPU cores_used=#{cores_used.round(4)} (#{(cores_used * 100).round(2)}% of one core)"
  check(cores_used < 0.05, "monitor CPU #{(cores_used * 100).round(2)}% exceeds 5% budget")

  step 'graceful shutdown'
  Process.kill('QUIT', monitor_pid)
  _pid, status = Process.wait2(monitor_pid)
  server_exited = true
  check(status.success?, "monitor exits successfully after QUIT (status=#{status.inspect})")

  stderr_text = File.read(stderr_log)
  check(!stderr_text.include?('monitor loop error'), 'stderr has no monitor loop errors')
  check(!stderr_text.include?('memory monitor error'), 'stderr has no memory monitor errors')
  puts "PROBE_MEMORY_LOG_LINES #{stderr_text.lines.grep(/memory alert|memory caliber/).map(&:strip).first(6).inspect}"
rescue => error
  warn "PROBE_EXCEPTION #{error.class}: #{error.message}"
  begin
    debug_dir = File.join(ROOT, '.lab')
    FileUtils.mkdir_p(debug_dir)
    %w[stderr.log stdout.log memory-status.json].each do |name|
      source = File.join(workdir, name)
      FileUtils.cp(source, File.join(debug_dir, "probe4-#{name}")) if File.exist?(source)
    end
    warn '----- server stderr tail -----'
    warn File.read(File.join(workdir, 'stderr.log')).lines.last(100).join
  rescue StandardError => dump_error
    warn "debug dump failed: #{dump_error.class} #{dump_error.message}"
  end
  raise
ensure
  unless server_exited
    begin
      Process.kill('QUIT', monitor_pid)
      Process.wait(monitor_pid, Process::WNOHANG)
      sleep 1
      Process.kill('KILL', monitor_pid) rescue nil
      Process.wait(monitor_pid) rescue nil
    rescue Errno::ESRCH, Errno::ECHILD
    end
  end
  FileUtils.rm_rf(workdir) if ENV['KEEP_PROBE_DIR'].nil?
end

if FAILURES.empty?
  puts "LIVE_MEMORY_PROBE_OK checks=#{$probe_checks}"
  exit 0
else
  warn "LIVE_MEMORY_PROBE_FAILED failures=#{FAILURES.size}"
  FAILURES.each { |message| warn " - #{message}" }
  exit 1
end
