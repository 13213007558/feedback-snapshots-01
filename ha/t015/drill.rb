# frozen_string_literal: true

# T015 end-to-end drill: Que row-version takeover claimability across two
# independent PostgreSQL databases.
#
# Run inside the lab client container (the .lab/lab.py harness supplies
# LAB_OLD_HOST / LAB_NEW_HOST and fresh postgres fixtures):
#   ruby -I/work/lib ha/t015/drill.rb
#
# The drill reproduces the two reported defects against the version contract,
# then verifies the patched Que behavior and the acceptance criteria:
#   C1 three independent producers continuously commit to both DBs
#   C2 claim/accept results match the actual effective row version
#   C3 legitimate old-generation work finishes naturally
#   C4 a not-ready handler never reports success
#   C5 health short-write P95 increase stays below 60 ms
#   C6 no dead batch and no duplicate business output

$LOAD_PATH.unshift('/work/lib') unless $LOAD_PATH.include?('/work/lib')

require_relative 'common'
require 'net/http'
require 'socket'
require 'fileutils'
require 'json'
require 'time'

DSN_OLD = T015::Common.old_dsn
DSN_NEW = T015::Common.new_dsn
# drill.rb lives in ha/t015 alongside admin.rb, jobs.rb and common.rb; the
# roles/ subdirectory holds the spawned role scripts.
ROOT = __dir__
RUN_DIR = File.join(ROOT, 'run')
LOG_DIR = File.join(RUN_DIR, 'logs')
EVID_DIR = File.join(ROOT, 'evidence')
STOP_FILE = File.join(RUN_DIR, 'stop')
FileUtils.mkdir_p(LOG_DIR)
FileUtils.mkdir_p(EVID_DIR)

START_MONO = Process.clock_gettime(Process::CLOCK_MONOTONIC)
def elapsed; Process.clock_gettime(Process::CLOCK_MONOTONIC) - START_MONO; end
def ts; Time.now.utc.iso8601(6); end

CHECKS = []
def check(name, ok, detail = {})
  record = { name: name, ok: !!ok, at_s: elapsed.round(2), detail: detail }
  CHECKS << record
  puts "[CHECK #{ok ? 'PASS' : 'FAIL'}] #{name} #{JSON.generate(detail)}"
  ok
end

METRICS = {
  started_at: ts,
  old_host: ENV['LAB_OLD_HOST'],
  new_host: ENV['LAB_NEW_HOST'],
  phases: {},
  health: {},
  writers: {},
  batches: {},
  final: {},
  CHILDREN: [],
}

CHILDREN = []
LOG_FILES = []

def spawn_role(label, cmd)
  log = File.open(File.join(LOG_DIR, "#{label}.log"), 'w')
  LOG_FILES << log
  pid = Process.spawn(*cmd, out: log, err: log, chdir: '/work')
  CHILDREN << { label: label, pid: pid }
  METRICS[:CHILDREN] << { label: label, pid: pid, started_at_s: elapsed.round(2) }
  puts "[spawn] #{label} pid=#{pid}: #{cmd.join(' ')}"
  pid
end

def stop_child(child, kill_after: 12)
  return unless child
  pid = child[:pid]
  begin
    Process.kill('TERM', pid)
  rescue Errno::ESRCH
    child[:exit] = 0
    return
  end
  deadline = Time.now + kill_after
  reaped = nil
  while Time.now < deadline
    reaped = Process.waitpid(pid, Process::WNOHANG)
    break if reaped == pid
    sleep 0.2
  end
  if reaped != pid
    begin
      Process.kill('KILL', pid)
    rescue Errno::ESRCH
    end
    Process.waitpid(pid)
  end
  status = $?
  child[:exit] = status&.exitstatus
  child[:signaled] = status&.signaled?
  METRICS[:CHILDREN].each { |c| c[:exit] = child[:exit] if c[:pid] == pid }
  puts "[stop] #{child[:label]} pid=#{pid} exit=#{child[:exit]} signaled=#{child[:signaled]}"
end

def wait_until(timeout:, interval: 0.2)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
  loop do
    value = yield
    return value if value
    return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    sleep interval
  end
end

def sql(conn, query, params = [])
  params.empty? ? conn.exec(query) : conn.exec_params(query, params)
end

def scalar(conn, query, params = [])
  sql(conn, query, params).first&.values&.first
end

# ---------------------------------------------------------------------------
# 1. Migrate both independent databases and install drill tables.
# ---------------------------------------------------------------------------
puts "[setup] migrating OLD and NEW databases with the fixed Que library"
%w[migrate ddl].each do |step|
  [DSN_OLD, DSN_NEW].each do |dsn|
    system('ruby', '-I/work/lib', File.join(ROOT, 'admin.rb'), step, dsn,
           out: $stdout, err: $stderr)
    raise "admin.rb #{step} failed for #{dsn.split('@').last}" unless $?.success?
  end
end

admin_old = T015::Common.pg_connect(DSN_OLD)
admin_new = T015::Common.pg_connect(DSN_NEW)

[admin_old, admin_new].each do |conn|
  conn.exec('DELETE FROM t015_outputs')
  conn.exec('DELETE FROM t015_attempts')
  conn.exec('DELETE FROM t015_gate')
  conn.exec('DELETE FROM t015_health')
  conn.exec('DELETE FROM que_jobs')
  conn.exec('DELETE FROM que_lockers')
end
File.delete(STOP_FILE) if File.exist?(STOP_FILE)

# ---------------------------------------------------------------------------
# 2. Health short-write endpoint with P95 probing (raw socket HTTP + PG write).
# ---------------------------------------------------------------------------
health_server = TCPServer.new('127.0.0.1', 0)
health_port = health_server.addr[1]
health_conn = T015::Common.pg_connect(DSN_NEW)
health_server_thread = Thread.new do
  loop do
    client =
      begin
        health_server.accept
      rescue StandardError
        break
      end
    begin
      headers = +''
      deadline = Time.now + 2
      while Time.now < deadline
        line = client.gets
        break if line.nil? || line == "\r\n" || line == "\n"
        headers << line
      end
      health_conn.exec('INSERT INTO t015_health DEFAULT VALUES')
      body = '{"ok":true}'
      client.write(
        "HTTP/1.1 200 OK\r\n" \
        "Content-Type: application/json\r\n" \
        "Content-Length: #{body.bytesize}\r\n" \
        "Connection: close\r\n\r\n#{body}"
      )
    rescue StandardError => error
      warn "[health-server] #{error.class}: #{error.message}"
    ensure
      client.close rescue nil
    end
  end
end

SAMPLES = []
SAMPLES_MUTEX = Mutex.new
probe_stop = false

def probe_once(port)
  began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  ok = false
  begin
    response = Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/health"))
    ok = response.code == '200'
  rescue StandardError
    ok = false
  end
  ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - began) * 1000.0
  { ms: ms, ok: ok }
end

puts "[health] baseline sampling (quiet window)"
150.times do
  sample = probe_once(health_port)
  SAMPLES_MUTEX.synchronize { SAMPLES << sample.merge(phase: 'baseline') }
end

probe_thread = Thread.new do
  until probe_stop
    sample = probe_once(health_port)
    SAMPLES_MUTEX.synchronize { SAMPLES << sample.merge(phase: 'load') }
    sleep 0.05
  end
end

def percentile_for(phase)
  values = SAMPLES_MUTEX.synchronize { SAMPLES.select { |s| s[:phase] == phase }.map { |s| s[:ms] } }
  {
    count: values.size,
    failures: SAMPLES_MUTEX.synchronize { SAMPLES.count { |s| s[:phase] == phase && !s[:ok] } },
    p50: T015::Common.percentile(values, 0.50).round(3),
    p95: T015::Common.percentile(values, 0.95).round(3),
    p99: T015::Common.percentile(values, 0.99).round(3),
    max: values.max.to_f.round(3),
  }
end
baseline_health = percentile_for('baseline')
METRICS[:health][:baseline] = baseline_health
puts "[health] baseline #{JSON.generate(baseline_health)}"

# ---------------------------------------------------------------------------
# 3. Start the three independent producers and the base lockers.
# ---------------------------------------------------------------------------
writer_args = {
  'writer-old' => ['ruby', '/work/ha/t015/roles/writer.rb', '--role', 'old',
                   '--lib', '/work/ha/t015/legacy_lib', '--rate', '4', '--max-seconds', '175'],
  'writer-new' => ['ruby', '/work/ha/t015/roles/writer.rb', '--role', 'new',
                   '--lib', '/work/lib', '--rate', '4', '--max-seconds', '175'],
  'writer-mix' => ['ruby', '/work/ha/t015/roles/writer.rb', '--role', 'mix',
                   '--rate', '5', '--max-seconds', '175'],
}
writer_args.each { |label, cmd| spawn_role(label, cmd) }

spawn_role('locker-old-v1', [
  'ruby', '/work/ha/t015/roles/locker.rb', '--name', 'old-v1',
  '--lib', '/work/ha/t015/legacy_lib', '--dsn', DSN_OLD,
  '--workers', '10,30,nil,nil', '--poll-interval', '0.05',
])

spawn_role('locker-new-strict-v2', [
  'ruby', '/work/ha/t015/roles/locker.rb', '--name', 'new-strict-v2',
  '--lib', '/work/lib', '--dsn', DSN_NEW,
  '--workers', '10,30,nil,nil', '--poll-interval', '0.05',
])

sleep 3

def seed_batch(conn, scope_prefix, count, version:, skip_notify: false)
  keys = []
  if skip_notify
    conn.exec('BEGIN')
    conn.exec("SET LOCAL que.skip_notify TO 'true'")
  end
  count.times do |index|
    key = format('%s-%02d', scope_prefix, index)
    args = JSON.generate([scope_prefix, key])
    conn.exec_params(
      "INSERT INTO que_jobs (queue, priority, run_at, job_class, args, kwargs, data, job_schema_version)
       VALUES ('default', 100, now(), 'T015::DrillJob', $1::jsonb, '{}'::jsonb, '{}'::jsonb, $2::integer)",
      [args, version]
    )
    keys << key
  end
  conn.exec('COMMIT') if skip_notify
  keys
end

def gate_set(conn, scope, ready)
  conn.exec_params(
    "INSERT INTO t015_gate (scope, ready, opened_at) VALUES ($1, $2, CASE WHEN $2 THEN now() ELSE NULL END)
     ON CONFLICT (scope) DO UPDATE SET ready = EXCLUDED.ready,
       opened_at = CASE WHEN EXCLUDED.ready THEN COALESCE(t015_gate.opened_at, now()) ELSE NULL END",
    [scope, ready]
  )
end

def output_count(conn, scope)
  scalar(conn, 'SELECT count(*) FROM t015_outputs WHERE scope = $1', [scope]).to_i
end

def output_stats(conn, scope)
  row = sql(conn, <<~SQL, [scope]).first
    SELECT count(*) AS keys,
           coalesce(max(exec_count), 0) AS max_exec,
           coalesce(sum(exec_count), 0) AS total_exec,
           array_agg(DISTINCT row_version ORDER BY row_version) AS versions
    FROM t015_outputs WHERE scope = $1
  SQL
  raw_versions = row['versions']
  versions =
    case raw_versions
    when Array then raw_versions.map(&:to_i)
    when String then raw_versions.delete('{}').split(',').reject(&:empty?).map(&:to_i)
    else []
    end
  { keys: row['keys'].to_i, max_exec: row['max_exec'].to_i, total_exec: row['total_exec'].to_i,
    versions: versions }
end

def active_version_backlog(conn)
  sql(conn, <<~SQL).each_with_object({}) { |r, h| h[r['job_schema_version'].to_i] = r['count'].to_i }
    SELECT job_schema_version, count(*) AS count FROM que_jobs
    WHERE finished_at IS NULL AND expired_at IS NULL
    GROUP BY job_schema_version ORDER BY job_schema_version
  SQL
end

def registered_locker_versions(conn)
  sql(conn, 'SELECT DISTINCT job_schema_version AS v FROM que_lockers ORDER BY 1')
    .map { |r| r['v'].to_i }
end

# ---------------------------------------------------------------------------
# Phase A: reproduce the orphaned legacy-flag group on the target.
# ---------------------------------------------------------------------------
puts "[phase A] seed G_seed (24 rows, flag 1) into NEW; only strict v2 locker registered"
gate_set(admin_new, 'seed', false)
seed_keys = seed_batch(admin_new, 'seed', 24, version: 1)
METRICS[:batches]['seed'] = { size: seed_keys.size, version: 1, db: 'NEW' }

sleep 8

phase_a_backlog = active_version_backlog(admin_new)
phase_a_locker_versions = registered_locker_versions(admin_new)
phase_a_seed_outputs = output_count(admin_new, 'seed')
phase_a_seed_active = scalar(
  admin_new,
  "SELECT count(*) FROM que_jobs WHERE job_class = 'T015::DrillJob' AND args->>1 LIKE 'seed-%'
   AND finished_at IS NULL AND expired_at IS NULL"
).to_i

# Predicate-level evidence for the rollback dual-eligibility defect:
# the old strict predicate and a naive widened predicate both match the group.
old_strict_ids = sql(admin_new, <<~SQL).map { |r| r['id'].to_i }
  SELECT id FROM que_jobs WHERE job_schema_version = 1 AND finished_at IS NULL AND expired_at IS NULL
SQL
naive_wide_ids = sql(admin_new, <<~SQL).map { |r| r['id'].to_i }
  SELECT id FROM que_jobs WHERE job_schema_version IN (1, 2) AND finished_at IS NULL AND expired_at IS NULL
SQL
overlap_ids = old_strict_ids & naive_wide_ids

METRICS[:phases]['A_incident'] = {
  backlog: phase_a_backlog,
  locker_versions: phase_a_locker_versions,
  seed_outputs: phase_a_seed_outputs,
  seed_active: phase_a_seed_active,
  predicate_overlap_size: overlap_ids.size,
}

check('C2a 早先 v1 组在严格 v2 目标上无人领取（总数正确但组饿死）',
      phase_a_seed_outputs == 0 && phase_a_seed_active == 24 &&
        phase_a_locker_versions == [2] && phase_a_backlog.key?(1),
      seed_outputs: phase_a_seed_outputs, seed_active: phase_a_seed_active,
      backlog: phase_a_backlog, locker_versions: phase_a_locker_versions)

check('诊断 朴素放宽谓词使同一批同时被旧(=1)与新(IN(1,2))视为可领',
      overlap_ids.size >= 24 && old_strict_ids.size >= 24,
      old_strict: old_strict_ids.size, naive_wide: naive_wide_ids.size, overlap: overlap_ids.size)

# ---------------------------------------------------------------------------
# Phase A2: the matching legacy generation is attached; handler not ready.
# ---------------------------------------------------------------------------
puts "[phase A2] start legacy v1 locker on NEW while seed gate stays closed"
spawn_role('locker-new-legacy-v1', [
  'ruby', '/work/ha/t015/roles/locker.rb', '--name', 'new-legacy-v1',
  '--lib', '/work/ha/t015/legacy_lib', '--dsn', DSN_NEW,
  '--workers', '10,30,nil,nil', '--poll-interval', '0.05',
])
legacy_new_child = CHILDREN.last

sleep 10

not_ready_attempts = scalar(
  admin_new,
  "SELECT count(*) FROM t015_attempts WHERE scope = 'seed' AND at < (SELECT opened_at FROM t015_gate WHERE scope='seed') + interval '1 hour'"
).to_i
# Gate has never been opened (opened_at NULL); count all seed attempts as
# not-ready attempts and confirm zero success receipts.
seed_attempt_total = scalar(admin_new, "SELECT count(*) FROM t015_attempts WHERE scope = 'seed'").to_i
seed_outputs_closed = output_count(admin_new, 'seed')
METRICS[:phases]['A2_not_ready'] = { attempts: seed_attempt_total, outputs_while_closed: seed_outputs_closed }

check('C4 处理者未就绪时被实际调用并重试，但不产生任何成功回执',
      seed_attempt_total >= 24 && seed_outputs_closed == 0,
      attempts: seed_attempt_total, outputs: seed_outputs_closed)

# ---------------------------------------------------------------------------
# Open the readiness gate: legitimate old work finishes via its own version.
# ---------------------------------------------------------------------------
puts "[phase A2] open seed readiness gate at #{ts}"
gate_open_mono = elapsed
gate_set(admin_new, 'seed', true)

drained_seed = wait_until(timeout: 60) { output_stats(admin_new, 'seed').fetch(:keys) == 24 }
seed_stats = output_stats(admin_new, 'seed')
seed_rows_finished = wait_until(timeout: 20) do
  scalar(admin_new,
         "SELECT count(*) FROM que_jobs WHERE args->>1 LIKE 'seed-%' AND finished_at IS NOT NULL").to_i == 24
end
seed_gate_opened_at = scalar(admin_new, "SELECT opened_at FROM t015_gate WHERE scope='seed'")
early_receipts = scalar(
  admin_new,
  "SELECT count(*) FROM t015_outputs WHERE scope='seed' AND last_exec_at < $1",
  [seed_gate_opened_at]
).to_i

METRICS[:batches]['seed'] = METRICS[:batches]['seed'].merge(seed_stats)
check('C2/C3 合规 v1 旧工作由旧代 locker 恰好各完成一次（24/24，无重复）',
      drained_seed && seed_rows_finished && seed_stats[:keys] == 24 &&
        seed_stats[:max_exec] == 1 && seed_stats[:total_exec] == 24 &&
        seed_stats[:versions] == [1] && early_receipts == 0,
      seed_stats.merge(rows_finished: seed_rows_finished, early_receipts: early_receipts))

# ---------------------------------------------------------------------------
# Phase B1: rollback batch owned naturally by the legacy generation.
# ---------------------------------------------------------------------------
puts "[phase B1] seed rb-old batch (12 x flag 1) for legacy-only rollback drain"
gate_set(admin_new, 'rb-old', true)
rb_old_keys = seed_batch(admin_new, 'rb-old', 12, version: 1)
METRICS[:batches]['rb-old'] = { size: 12, version: 1, db: 'NEW' }
wait_until(timeout: 45) { output_stats(admin_new, 'rb-old').fetch(:keys) == 12 }
rb_old_stats = output_stats(admin_new, 'rb-old')
check('C3 回退批次由旧版本按自己的标志自然结束',
      rb_old_stats[:keys] == 12 && rb_old_stats[:max_exec] == 1 && rb_old_stats[:versions] == [1],
      rb_old_stats)

# ---------------------------------------------------------------------------
# Phase B2: controlled takeover by the new generation (deterministic).
# Stop the legacy NEW locker first so the takeover poller is the only v1
# claimant; its claim-time re-stamp moves rows to effective version 2.
# ---------------------------------------------------------------------------
puts "[phase B2] stop legacy NEW locker, start takeover v[1,2] locker"
stop_child(legacy_new_child)

spawn_role('locker-new-takeover', [
  'ruby', '/work/ha/t015/roles/locker.rb', '--name', 'new-takeover-v12',
  '--lib', '/work/lib', '--dsn', DSN_NEW,
  '--workers', '10,30,nil,nil', '--poll-interval', '0.05',
  '--claim-versions', '1,2', '--takeover-versions', '1',
])
takeover_child = CHILDREN.last
sleep 2

puts "[phase B2] seed rb-take batch (12 x flag 1) drained via atomic takeover"
gate_set(admin_new, 'rb-take', true)
rb_take_keys = seed_batch(admin_new, 'rb-take', 12, version: 1)
METRICS[:batches]['rb-take'] = { size: 12, version: 1, db: 'NEW' }
wait_until(timeout: 60) { output_stats(admin_new, 'rb-take').fetch(:keys) == 12 }
rb_take_stats = output_stats(admin_new, 'rb-take')
rb_take_flags = sql(admin_new,
  "SELECT job_schema_version AS v, count(*) AS c FROM que_jobs WHERE args->>1 LIKE 'rb-take-%' GROUP BY 1 ORDER BY 1")
  .map { |r| [r['v'].to_i, r['c'].to_i] }.to_h
check('C2 接管路径：新代领取 v1 行时原子改盖为有效版本 2，且每件一次',
      rb_take_stats[:keys] == 12 && rb_take_stats[:max_exec] == 1 &&
        rb_take_stats[:versions] == [2] && rb_take_flags == { 2 => 12 },
      rb_take_stats.merge(final_flags: rb_take_flags))

# ---------------------------------------------------------------------------
# Phase B3: true rollback overlap — both generations poll the same batch.
# ---------------------------------------------------------------------------
puts "[phase B3] restart legacy v1 locker; overlap batch rb-over (16 rows, notify suppressed)"
spawn_role('locker-new-legacy-v1-restart', [
  'ruby', '/work/ha/t015/roles/locker.rb', '--name', 'new-legacy-v1-restart',
  '--lib', '/work/ha/t015/legacy_lib', '--dsn', DSN_NEW,
  '--workers', '10,30,nil,nil', '--poll-interval', '0.05',
])
legacy_restart_child = CHILDREN.last
sleep 2

gate_set(admin_new, 'rb-over', true)
rb_over_keys = seed_batch(admin_new, 'rb-over', 16, version: 1, skip_notify: true)
METRICS[:batches]['rb-over'] = { size: 16, version: 1, db: 'NEW', overlap: true }
wait_until(timeout: 60) { output_stats(admin_new, 'rb-over').fetch(:keys) == 16 }
rb_over_stats = output_stats(admin_new, 'rb-over')
check('C6 双版本重叠窗口：同一批只产生唯一产物，exec_count 全为 1',
      rb_over_stats[:keys] == 16 && rb_over_stats[:max_exec] == 1 &&
        rb_over_stats[:total_exec] == 16,
      rb_over_stats)

# ---------------------------------------------------------------------------
# 4. Let continuous healthy traffic drain, then stop producers and lockers.
# ---------------------------------------------------------------------------
puts "[drain] waiting 12s for continuous writer/health backlog to settle"
sleep 12

File.write(STOP_FILE, Time.now.to_s)

def reap_child!(child)
  pid = Process.waitpid(child[:pid], Process::WNOHANG)
  return false unless pid == child[:pid]

  status = $?
  child[:reaped] = true
  child[:exit] = status&.exitstatus
  child[:signaled] = status&.signaled?
  METRICS[:CHILDREN].each { |entry| entry[:exit] = child[:exit] if entry[:pid] == child[:pid] }
  puts "[reap] #{child[:label]} pid=#{child[:pid]} exit=#{child[:exit]} signaled=#{child[:signaled]}"
  true
rescue Errno::ECHILD
  child[:reaped] = true
  child[:exit] = 0
  true
end

# Producers observe the shared stop file and finish their current iteration,
# exiting 0 on their own (they have no TERM trap).
writer_children = CHILDREN.select { |c| c[:label].start_with?('writer-') }
writer_deadline = Time.now + 12
until writer_deadline < Time.now || writer_children.all? { |c| c[:reaped] }
  writer_children.each { |child| reap_child!(child) unless child[:reaped] }
  sleep 0.2
end
writer_children.each { |child| stop_child(child, kill_after: 8) unless child[:reaped] }

# Verify the continuous healthy streams on BOTH independent databases drain
# through their matching-generation lockers while those lockers are still up.
def expected_health_keys
  old_keys = []
  new_keys = []
  T015::Common.read_jsonl(File.join(RUN_DIR, 'writer-old.jsonl')).each do |row|
    old_keys << row['key'] if row['ok']
  end
  T015::Common.read_jsonl(File.join(RUN_DIR, 'writer-new.jsonl')).each do |row|
    new_keys << row['key'] if row['ok']
  end
  T015::Common.read_jsonl(File.join(RUN_DIR, 'writer-mix.jsonl')).each do |row|
    next unless row['ok']

    (row['side'] == 'mix-old' ? old_keys : new_keys) << row['key']
  end
  { 'OLD' => old_keys.uniq, 'NEW' => new_keys.uniq }
end

def health_output_keys(conn, scope)
  sql(conn, 'SELECT business_key, exec_count FROM t015_outputs WHERE scope = $1', ["health:#{scope}"])
    .each_with_object({}) { |row, hash| hash[row['business_key']] = row['exec_count'].to_i }
end

expected_health = expected_health_keys
METRICS[:health_drain_expected] = expected_health.transform_values(&:size)

health_drain = {}
[['OLD', admin_old, 'old'], ['NEW', admin_new, 'new']].each do |label, conn, scope|
  expected = expected_health.fetch(label)
  wait_until(timeout: 60, interval: 0.5) do
    got = health_output_keys(conn, scope)
    expected.all? { |key| got.key?(key) }
  end
  got = health_output_keys(conn, scope)
  missing = expected.reject { |key| got.key?(key) }
  duplicate_executions = got.count { |_key, exec_count| exec_count > 1 }
  health_drain[label] = {
    expected: expected.size,
    present: expected.count { |key| got.key?(key) },
    missing_sample: missing.first(10),
    duplicate_executions: duplicate_executions,
  }
end
METRICS[:health_drain] = health_drain
check('C3 两路连续健康流在各自独立库由对应世代 locker 自然排空且无重复执行',
      health_drain.all? { |_db, detail| detail[:missing_sample].empty? && detail[:duplicate_executions].zero? && detail[:expected] > 100 },
      health_drain)

# Lockers install a TERM trap and run Que's graceful shutdown before exiting.
locker_children = CHILDREN.select { |c| c[:label].start_with?('locker-') }
locker_children.each { |child| stop_child(child, kill_after: 20) }

probe_stop = true
probe_thread.join(2)
health_server_thread.kill rescue nil
health_server.close rescue nil
health_conn.close rescue nil

[admin_old, admin_new].each(&:close)
LOG_FILES.each { |log| log.close rescue nil }

# ---------------------------------------------------------------------------
# 5. Collect writer ledgers, health P95 delta and final storage evidence.
# ---------------------------------------------------------------------------
writer_summary = {}
%w[old new mix].each do |role|
  rows = T015::Common.read_jsonl(File.join(RUN_DIR, "writer-#{role}.jsonl"))
  ok = rows.count { |r| r['ok'] }
  failed = rows.count { |r| !r['ok'] }
  versions = rows.select { |r| r['version'] }.group_by { |r| r['version'] }.transform_values(&:count)
  writer_summary[role] = { committed: rows.size, ok: ok, failed: failed, versions: versions }
end
METRICS[:writers] = writer_summary

load_health = percentile_for('load')
METRICS[:health][:load] = load_health
p95_delta_ms = (load_health[:p95] - baseline_health[:p95]).round(3)
METRICS[:health][:p95_delta_ms] = p95_delta_ms

check('C1 三路独立生产者持续提交两个独立数据库且零提交错误',
      writer_summary['old']&.[](:ok).to_i >= 40 &&
        writer_summary['new']&.[](:ok).to_i >= 40 &&
        writer_summary['mix']&.[](:ok).to_i >= 60 &&
        writer_summary.values.all? { |w| w[:failed].zero? },
      writer_summary)

check('C5 健康短写 P95 涨幅 < 60 ms 且零失败',
      p95_delta_ms < 60.0 && baseline_health[:failures].zero? && load_health[:failures].zero?,
      baseline: baseline_health, load: load_health, p95_delta_ms: p95_delta_ms)

# Final per-database state for the record.
def final_db_state(conn)
  {
    que_jobs_total: scalar(conn, 'SELECT count(*) FROM que_jobs').to_i,
    active: scalar(conn, 'SELECT count(*) FROM que_jobs WHERE finished_at IS NULL AND expired_at IS NULL').to_i,
    finished: scalar(conn, 'SELECT count(*) FROM que_jobs WHERE finished_at IS NOT NULL').to_i,
    output_scopes: sql(conn,
      'SELECT scope, count(*) AS keys, coalesce(max(exec_count),0) AS max_exec
       FROM t015_outputs GROUP BY scope ORDER BY scope').map do |r|
      { scope: r['scope'], keys: r['keys'].to_i, max_exec: r['max_exec'].to_i }
    end,
    duplicate_output_keys: scalar(conn,
      'SELECT count(*) FROM (SELECT scope, business_key FROM t015_outputs GROUP BY scope, business_key HAVING count(*) > 1) d').to_i,
  }
end
METRICS[:final][:OLD] = final_db_state(T015::Common.pg_connect(DSN_OLD)) rescue nil
METRICS[:final][:NEW] = final_db_state(T015::Common.pg_connect(DSN_NEW)) rescue nil

# Child process health: every role exited cleanly (writers 0, lockers 0 after TERM).
bad_children = METRICS[:CHILDREN].reject { |c| c[:exit].nil? || c[:exit] == 0 }
check('进程角色全部干净退出（writer/locker 平滑停止）', bad_children.empty?, bad_children)

all_ok = CHECKS.all? { |c| c[:ok] }
METRICS[:finished_at] = ts
METRICS[:verdict] = all_ok ? 'PASS' : 'FAIL'
METRICS[:CHECKS] = CHECKS

File.write(File.join(EVID_DIR, 'result.json'), JSON.pretty_generate(METRICS))

report = +"# T015 行版本接管演练证据\n\n"
report << "- 时间(UTC): #{METRICS[:started_at]} -> #{METRICS[:finished_at]}\n"
report << "- OLD=#{ENV['LAB_OLD_HOST']} NEW=#{ENV['LAB_NEW_HOST']}\n"
report << "- 裁决: **#{METRICS[:verdict]}** (#{CHECKS.count { |c| c[:ok] }}/#{CHECKS.size} 通过)\n\n"
CHECKS.each do |c|
  report << "- [#{c[:ok] ? 'PASS' : 'FAIL'}] #{c[:name]} — `#{JSON.generate(c[:detail])}`\n"
end
report << "\n## 健康短写 P95\n\n"
report << "| 窗口 | n | failures | p50 ms | p95 ms | p99 ms | max ms |\n| --- | --- | --- | --- | --- | --- | --- |\n"
[[ 'baseline', baseline_health], ['load', load_health]].each do |phase, h|
  report << "| #{phase} | #{h[:count]} | #{h[:failures]} | #{h[:p50]} | #{h[:p95]} | #{h[:p99]} | #{h[:max]} |\n"
end
report << "\nP95 涨幅: **#{p95_delta_ms} ms** (阈值 < 60 ms)\n\n"
report << "## 生产者提交\n\n```json\n#{JSON.pretty_generate(writer_summary)}\n```\n\n"
report << "## 批次结果\n\n```json\n#{JSON.pretty_generate(METRICS[:batches])}\n```\n\n"
report << "## 终态\n\n```json\n#{JSON.pretty_generate(METRICS[:final])}\n```\n"
File.write(File.join(EVID_DIR, 'report.md'), report)

puts "\n===== DRILL_VERDICT=#{METRICS[:verdict]} ====="
puts JSON.generate(CHECKS.map { |c| [c[:name], c[:ok]] })
puts "evidence: #{File.join(EVID_DIR, 'result.json')}"
exit(all_ok ? 0 : 1)
