# Solid Queue dual-DB migration lab.
#
# SCENARIO=broken  reproduces the incident: identical queue names in both DBs,
#                  dual-write without a fence, an old worker reloaded onto the
#                  new DB picks up the other format, shared pools let one
#                  report class block the other.
# SCENARIO=fixed   demonstrates the migration design: per-class queues,
#                  dedicated claim loops, dedup fence for exactly-once under
#                  dual-write, rolling reload with in-flight drain.
#
# Claim semantics mirror SolidQueue::ReadyExecution.claim:
#   ORDER BY priority, job_id ... FOR UPDATE SKIP LOCKED, then insert into
#   claimed_executions (unique job_id) and delete from ready_executions.
#
# Peers: 0 = producer + monitor + reporter, 1 = worker container 1 (reloads
# mid-run), 2 = worker container 2. All metric timestamps come from the NEW
# database clock so cross-container latency math is consistent.

require "active_record"
require "json"
require "set"

SCENARIO   = ENV.fetch("SCENARIO") # broken | fixed
PEER       = ENV.fetch("LAB_PEER", "0").to_i
USER       = ENV.fetch("LAB_USER")
PASSWORD   = ENV.fetch("LAB_PASSWORD")
DB         = ENV.fetch("LAB_DB")
OLD_HOST   = ENV.fetch("LAB_OLD_HOST")
OLD_PORT   = ENV.fetch("LAB_OLD_PORT")
NEW_HOST   = ENV.fetch("LAB_NEW_HOST")
NEW_PORT   = ENV.fetch("LAB_NEW_PORT")

POLL          = 0.03   # claim poll interval (s); keep <= 0.05 so worst-case wait stays under 100ms
BATCH         = 10
ENQUEUE_SECS  = 25
RELOAD_AT_SEC = 10
DRAIN_SECS    = 45
REPORT_SECS   = 55
SLOW_SECS     = 0.6    # slow class-B report render time
FAST_SECS     = 0.002
SLOW_EVERY    = 6      # every 6th class-B job is slow
RATE_PER_TICK = 6      # jobs per class per tick
TICK          = 0.2    # -> 30 jobs/s/class

class OldBase < ActiveRecord::Base; self.abstract_class = true; end
class NewBase < ActiveRecord::Base; self.abstract_class = true; end

OldBase.establish_connection(adapter: "postgresql", host: OLD_HOST, port: OLD_PORT,
                             username: USER, password: PASSWORD, database: DB, pool: 30)
NewBase.establish_connection(adapter: "postgresql", host: NEW_HOST, port: NEW_PORT,
                             username: USER, password: PASSWORD, database: DB, pool: 30)

POOLS = { old: OldBase.connection_pool, new: NewBase.connection_pool }
def with_db(side, &blk) = POOLS.fetch(side).with_connection(&blk)

def newdb_now = with_db(:new) { |c| c.select_value("SELECT now()") }
def ts(t) = t.getutc.strftime("%Y-%m-%d %H:%M:%S.%6N")

QUEUE_SCHEMA = <<~SQL
  CREATE TABLE solid_queue_jobs (
    id bigserial PRIMARY KEY, queue_name varchar NOT NULL, class_name varchar NOT NULL,
    arguments text, priority integer NOT NULL DEFAULT 0, active_job_id varchar,
    scheduled_at timestamp(6), finished_at timestamp(6), concurrency_key varchar,
    created_at timestamp(6) NOT NULL, updated_at timestamp(6) NOT NULL);
  CREATE INDEX index_solid_queue_jobs_for_filtering ON solid_queue_jobs (queue_name, finished_at);
  CREATE TABLE solid_queue_ready_executions (
    id bigserial PRIMARY KEY, job_id bigint NOT NULL, queue_name varchar NOT NULL,
    priority integer NOT NULL DEFAULT 0, created_at timestamp(6) NOT NULL);
  CREATE UNIQUE INDEX index_solid_queue_ready_executions_on_job_id ON solid_queue_ready_executions (job_id);
  CREATE INDEX index_solid_queue_poll_all ON solid_queue_ready_executions (priority, job_id);
  CREATE INDEX index_solid_queue_poll_by_queue ON solid_queue_ready_executions (queue_name, priority, job_id);
  CREATE TABLE solid_queue_claimed_executions (
    id bigserial PRIMARY KEY, job_id bigint NOT NULL, process_id bigint, created_at timestamp(6) NOT NULL);
  CREATE UNIQUE INDEX index_solid_queue_claimed_executions_on_job_id ON solid_queue_claimed_executions (job_id);
  CREATE TABLE solid_queue_failed_executions (
    id bigserial PRIMARY KEY, job_id bigint NOT NULL, error text, created_at timestamp(6) NOT NULL);
  CREATE UNIQUE INDEX index_solid_queue_failed_executions_on_job_id ON solid_queue_failed_executions (job_id);
SQL

LAB_SCHEMA = <<~SQL
  CREATE TABLE report_results (
    id bigserial PRIMARY KEY, dedup_key varchar NOT NULL, class_name varchar NOT NULL,
    format varchar NOT NULL, worker varchar NOT NULL, side varchar NOT NULL,
    readable boolean NOT NULL, slow boolean NOT NULL, error text,
    enqueued_at timestamp(6) NOT NULL, claimed_at timestamp(6) NOT NULL, finished_at timestamp(6) NOT NULL);
  CREATE TABLE migration_fences (
    dedup_key varchar PRIMARY KEY, worker varchar NOT NULL, created_at timestamp(6) NOT NULL);
  CREATE TABLE lab_control (key varchar PRIMARY KEY, value text, updated_at timestamp(6) NOT NULL);
  CREATE TABLE lab_workers (
    name varchar PRIMARY KEY, covers text NOT NULL, state varchar NOT NULL, heartbeat_at timestamp(6) NOT NULL);
  CREATE TABLE lab_metrics (
    id bigserial PRIMARY KEY, peer integer, kind varchar NOT NULL, klass varchar,
    value_num double precision, extra text, created_at timestamp(6) NOT NULL);
SQL

def setup_databases
  with_db(:old) do |c|
    %w[solid_queue_jobs solid_queue_ready_executions solid_queue_claimed_executions
       solid_queue_failed_executions].each { |t| c.execute("DROP TABLE IF EXISTS #{t} CASCADE") }
    QUEUE_SCHEMA.split(";").each { |s| c.execute(s) unless s.strip.empty? }
  end
  with_db(:new) do |c|
    %w[solid_queue_jobs solid_queue_ready_executions solid_queue_claimed_executions
       solid_queue_failed_executions report_results migration_fences lab_control
       lab_workers lab_metrics].each { |t| c.execute("DROP TABLE IF EXISTS #{t} CASCADE") }
    (QUEUE_SCHEMA + LAB_SCHEMA).split(";").each { |s| c.execute(s) unless s.strip.empty? }
    if SCENARIO == "fixed"
      c.execute("CREATE UNIQUE INDEX index_report_results_dedup ON report_results (dedup_key)")
    end
  end
end

def ctrl_set(key, value)
  with_db(:new) do |c|
    v, t = c.quote(value.to_s), c.quote(ts(newdb_now))
    c.execute("INSERT INTO lab_control (key, value, updated_at) VALUES (#{c.quote(key)}, #{v}, #{t})
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at")
  end
end

def ctrl_get(key)
  with_db(:new) { |c| c.select_value("SELECT value FROM lab_control WHERE key = #{c.quote(key)}") }
rescue ActiveRecord::StatementInvalid
  nil
end

def metric(kind, klass: nil, value: nil, extra: nil)
  with_db(:new) do |c|
    c.execute("INSERT INTO lab_metrics (peer, kind, klass, value_num, extra, created_at)
               VALUES (#{PEER}, #{c.quote(kind)}, #{c.quote(klass)}, #{value.nil? ? "NULL" : value},
                       #{c.quote(extra)}, #{c.quote(ts(newdb_now))})")
  end
end

# --- Solid Queue claim, mirroring ReadyExecution.claim / select_and_lock ---
def claim_batch(conn, queue, limit, process_id, at)
  claimed = []
  conn.transaction do
    rows = conn.select_all(
      "SELECT job_id, priority FROM solid_queue_ready_executions
       WHERE queue_name = #{conn.quote(queue)}
       ORDER BY priority ASC, job_id ASC LIMIT #{limit.to_i} FOR UPDATE SKIP LOCKED").to_a
    if rows.any?
      ids = rows.map { |r| r["job_id"] }
      values = ids.map { |i| "(#{i}, #{process_id}, #{conn.quote(ts(at))})" }.join(",")
      conn.execute("INSERT INTO solid_queue_claimed_executions (job_id, process_id, created_at) VALUES #{values}")
      conn.execute("DELETE FROM solid_queue_ready_executions WHERE job_id IN (#{ids.join(',')})")
      claimed = rows
    end
  end
  claimed
end

$claimed_seen = Hash.new { |h, k| h[k] = Set.new }
$claimed_mu = Mutex.new
$inflight = Set.new
$inflight_mu = Mutex.new
$fence_discards = 0
$discard_mu = Mutex.new

def check_order_and_uniqueness(side, queue, batch)
  keys = batch.map { |r| [r["priority"].to_i, r["job_id"].to_i] }
  metric("order_violation", extra: keys.inspect) if keys != keys.sort
  $claimed_mu.synchronize do
    batch.each do |r|
      k = [side, r["job_id"].to_i]
      metric("double_claim", extra: k.inspect) if $claimed_seen[side].include?(r["job_id"].to_i)
      $claimed_seen[side] << r["job_id"].to_i
    end
  end
end

def execute_job(side, conn, job_id, formats, worker_name)
  job = conn.select_one("SELECT * FROM solid_queue_jobs WHERE id = #{job_id.to_i}")
  return unless job
  payload = JSON.parse(job["arguments"] || "{}")
  dedup = payload["dedup"]
  claimed_at = newdb_now

  if SCENARIO == "fixed"
    won = begin
      with_db(:new) do |nc|
        nc.execute("INSERT INTO migration_fences (dedup_key, worker, created_at)
                    VALUES (#{nc.quote(dedup)}, #{nc.quote(worker_name)}, #{nc.quote(ts(claimed_at))})")
      end
      true
    rescue ActiveRecord::RecordNotUnique
      false
    end
    unless won # dual-written copy already executed elsewhere: drop silently
      conn.execute("DELETE FROM solid_queue_claimed_executions WHERE job_id = #{job_id.to_i}")
      conn.execute("UPDATE solid_queue_jobs SET finished_at = #{conn.quote(ts(newdb_now))} WHERE id = #{job_id.to_i}")
      $discard_mu.synchronize { $fence_discards += 1 }
      return
    end
  end

  $inflight_mu.synchronize { $inflight << dedup }
  begin
    readable = formats.include?(payload["format"])
    if SCENARIO == "fixed" && !readable
      # defensive guard: never render a foreign format; park it as failed
      conn.execute("INSERT INTO solid_queue_failed_executions (job_id, error, created_at)
                    VALUES (#{job_id.to_i}, #{conn.quote("format guard: #{payload['format']} not handled by #{worker_name}")},
                            #{conn.quote(ts(newdb_now))})")
      conn.execute("DELETE FROM solid_queue_claimed_executions WHERE job_id = #{job_id.to_i}")
      metric("format_guard_hit", klass: payload["format"])
      return
    end
    sleep(payload["slow"] ? SLOW_SECS : (payload["format"] == "A" ? 0.02 : FAST_SECS))
    finished = newdb_now
    with_db(:new) do |nc|
      nc.execute("INSERT INTO report_results
                  (dedup_key, class_name, format, worker, side, readable, slow, error,
                   enqueued_at, claimed_at, finished_at)
                  VALUES (#{nc.quote(dedup)}, #{nc.quote(payload["class"])}, #{nc.quote(payload["format"])},
                          #{nc.quote(worker_name)}, #{nc.quote(side.to_s)}, #{readable},
                          #{payload["slow"] ? "true" : "false"},
                          #{readable ? "NULL" : nc.quote("legacy renderer cannot parse format #{payload['format']}")},
                          #{nc.quote(ts(job["created_at"]))}, #{nc.quote(ts(claimed_at))}, #{nc.quote(ts(finished))})")
    end
    conn.execute("DELETE FROM solid_queue_claimed_executions WHERE job_id = #{job_id.to_i}")
    conn.execute("UPDATE solid_queue_jobs SET finished_at = #{conn.quote(ts(finished))} WHERE id = #{job_id.to_i}")
  ensure
    $inflight_mu.synchronize { $inflight.delete(dedup) }
  end
end

$groups = [] # {side:, queue:, stop:}
$groups_mu = Mutex.new

def worker_loop(side, queue, formats, worker_name, process_id, stop, empty_exit: nil)
  with_db(side) do |conn|
    empty_streak = 0
    until stop[:stop]
      batch = claim_batch(conn, queue, BATCH, process_id, newdb_now)
      if batch.empty?
        if empty_exit && newdb_now > empty_exit[:after]
          if queue_depth(side, queue) == 0
            empty_streak += 1
            break if empty_streak >= 10
          else
            empty_streak = 0
          end
        end
        sleep POLL
        next
      end
      empty_streak = 0
      check_order_and_uniqueness(side, queue, batch)
      batch.each { |row| execute_job(side, conn, row["job_id"], formats, worker_name) }
    end
  end
end

def queue_depth(side, queue)
  with_db(side) do |c|
    q = c.quote(queue)
    c.select_value("SELECT (SELECT count(*) FROM solid_queue_ready_executions WHERE queue_name = #{q}) +
                           (SELECT count(*) FROM solid_queue_claimed_executions ce
                              JOIN solid_queue_jobs j ON j.id = ce.job_id WHERE j.queue_name = #{q})").to_i
  end
end

def start_workers(side, queue, formats, worker_name, n, pid_base)
  stop = { stop: false }
  threads = n.times.map do |i|
    Thread.new { worker_loop(side, queue, formats, worker_name, pid_base + i, stop, empty_exit: $empty_exit) }
  end
  $groups_mu.synchronize { $groups << { side: side, queue: queue, stop: stop } }
  { threads: threads, stop: stop }
end

def heartbeat_loop(name)
  Thread.new do
    until $heartbeat_stop
      covers = $groups_mu.synchronize { $groups.reject { |g| g[:stop][:stop] }.map { |g| [g[:side], g[:queue]] } }
      with_db(:new) do |c|
        c.execute("INSERT INTO lab_workers (name, covers, state, heartbeat_at)
                   VALUES (#{c.quote(name)}, #{c.quote(covers.to_json)}, #{c.quote($draining ? "draining" : "running")},
                           #{c.quote(ts(newdb_now))})
                   ON CONFLICT (name) DO UPDATE SET covers = EXCLUDED.covers,
                     state = EXCLUDED.state, heartbeat_at = EXCLUDED.heartbeat_at")
      end
      sleep 0.2
    end
  end
end

def mark_stopped(name)
  with_db(:new) do |c|
    c.execute("UPDATE lab_workers SET state = 'stopped', heartbeat_at = #{c.quote(ts(newdb_now))}
               WHERE name = #{c.quote(name)}")
  end
end

def wait_until(t)
  sleep 0.05 while newdb_now < t
end

def snapshot_inflight
  40.times do
    break if $inflight_mu.synchronize { !$inflight.empty? }
    sleep 0.05
  end
  $inflight_mu.synchronize { ctrl_set("reload_inflight", $inflight.to_a.to_json) }
end

# ---------------------------------------------------------------- run ------
if PEER == 0
  setup_databases
  ctrl_set("t0", (newdb_now.to_f + 5).to_s)
  ctrl_set("phase", "run")
end
boot = newdb_now.to_f - 5 # ignore stale control rows from a previous run
deadline = Time.now + 120
loop do
  break if ctrl_get("phase") == "run" && (ctrl_get("t0") || "0").to_f > boot
  raise "timed out waiting for setup" if Time.now > deadline
  sleep 0.2
end
t0 = Time.at(ctrl_get("t0").to_f)
enqueue_until = t0 + ENQUEUE_SECS
reload_at     = t0 + RELOAD_AT_SEC
drain_until   = t0 + DRAIN_SECS
$empty_exit   = { after: enqueue_until }
$draining     = false
$heartbeat_stop = false

if PEER == 0
  # ---------------- producer + monitor + reporter ----------------
  producer = Thread.new do
    wait_until(t0)
    seq = Hash.new(0)
    while newdb_now < enqueue_until
      t = newdb_now
      %w[A B].each do |klass|
        RATE_PER_TICK.times do
          seq[klass] += 1
          n = seq[klass]
          payload = {
            dedup: "#{SCENARIO}-#{klass}-#{n}", class: "Report#{klass}", format: klass,
            slow: klass == "B" && (n % SLOW_EVERY).zero?, seq: n
          }
          payload[klass == "A" ? "title" : "header"] = "report #{n}"
          queue = SCENARIO == "fixed" ? "reports_#{klass.downcase}" : "reports"
          priority = (n % 15).zero? ? -1 : 0
          %i[old new].each do |side|
            with_db(side) do |c|
              c.execute(<<~SQL)
                WITH j AS (
                  INSERT INTO solid_queue_jobs (queue_name, class_name, arguments, priority,
                                                scheduled_at, created_at, updated_at)
                  VALUES (#{c.quote(queue)}, #{c.quote("Report#{klass}")}, #{c.quote(payload.to_json)},
                          #{priority}, #{c.quote(ts(t))}, #{c.quote(ts(t))}, #{c.quote(ts(t))})
                  RETURNING id, queue_name, priority)
                INSERT INTO solid_queue_ready_executions (job_id, queue_name, priority, created_at)
                SELECT id, queue_name, priority, #{c.quote(ts(t))} FROM j
              SQL
            end
          end
        end
      end
      sleep TICK
    end
    ctrl_set("enqueued", seq.to_json)
    $draining = true
  end

  monitor = Thread.new do
    queues = SCENARIO == "fixed" ? %w[reports_a reports_b] : %w[reports]
    until $monitor_stop
      now = newdb_now
      covers = with_db(:new) do |c|
        c.select_all("SELECT covers FROM lab_workers
                      WHERE state != 'stopped' AND heartbeat_at > #{c.quote(ts(now - 1.0))}")
         .to_a.flat_map { |r| JSON.parse(r["covers"]) }
      end
      queues.each do |q|
        %i[old new].each do |side|
          depth = with_db(side) do |c|
            c.select_value("SELECT count(*) FROM solid_queue_ready_executions WHERE queue_name = #{c.quote(q)}").to_i
          end
          if depth > 0 && !covers.include?([side.to_s, q])
            metric("coverage_violation", klass: q, value: depth, extra: side.to_s)
          end
        end
      end
      sleep 0.05
    end
  end

  producer.join
  # wait for workers to drain and stop
  loop do
    states = with_db(:new) { |c| c.select_all("SELECT name, state FROM lab_workers").to_a }
    break if states.size >= 2 && states.all? { |r| r["state"] == "stopped" }
    break if newdb_now > drain_until + 10
    sleep 0.5
  end
  $monitor_stop = true
  monitor.join

  # ---------------- report ----------------
  enqueued = JSON.parse(ctrl_get("enqueued") || "{}")
  rows = with_db(:new) do |c|
    { totals: c.select_all("SELECT class_name, count(*) AS n, count(DISTINCT dedup_key) AS uniq,
                            count(*) FILTER (WHERE NOT readable) AS unreadable
                            FROM report_results GROUP BY class_name").to_a,
      dup_keys: c.select_value("SELECT count(*) FROM (SELECT dedup_key FROM report_results
                                GROUP BY dedup_key HAVING count(*) > 1) d").to_i,
      extra_rows: c.select_value("SELECT coalesce(sum(n - 1), 0) FROM (SELECT count(*) AS n
                                  FROM report_results GROUP BY dedup_key) d").to_i,
      uniq_results: c.select_value("SELECT count(DISTINCT dedup_key) FROM report_results").to_i,
      lats: c.select_all("SELECT class_name, slow,
                           EXTRACT(EPOCH FROM (claimed_at - enqueued_at)) AS claim,
                           EXTRACT(EPOCH FROM (finished_at - enqueued_at)) AS e2e,
                           claimed_at, finished_at FROM report_results").to_a,
      metrics: c.select_all("SELECT kind, klass, count(*) AS n FROM lab_metrics GROUP BY kind, klass").to_a,
      discards: c.select_value("SELECT coalesce(sum(value_num), 0) FROM lab_metrics WHERE kind = 'fence_discard'").to_i,
      leftovers_old: nil }
  end
  leftovers = with_db(:old) { |c| c.select_value("SELECT count(*) FROM solid_queue_ready_executions").to_i }
  inflight = JSON.parse(ctrl_get("reload_inflight") || "[]")
  done_keys = with_db(:new) do |c|
    c.select_value("SELECT count(DISTINCT dedup_key) FROM report_results WHERE dedup_key IN
                    (#{inflight.map { |d| c.quote(d) }.join(',')})").to_i
  rescue StandardError
    0
  end
  done_keys = inflight.count if inflight.empty?

  p99 = ->(a) { a.empty? ? 0.0 : a.sort[((a.size - 1) * 0.99).ceil] }
  by_class = rows[:lats].group_by { |r| r["class_name"] }
  slow_b = rows[:lats].select { |r| r["class_name"] == "ReportB" && r["slow"] }
           .map { |r| [r["claimed_at"], r["finished_at"]] }
  interfered = rows[:lats].select do |r|
    r["class_name"] == "ReportA" && slow_b.any? { |s, f| r["claimed_at"] >= s && r["claimed_at"] <= f }
  end

  total_enq = enqueued.values.sum
  lost = total_enq - rows[:uniq_results]
  puts "\n================ SCENARIO: #{SCENARIO} ================"
  puts "enqueued logical jobs: #{total_enq} (#{enqueued.inspect})"
  puts "ledger: unique results=#{rows[:uniq_results]} lost=#{lost}"
  puts "duplicates: #{rows[:dup_keys]} keys, #{rows[:extra_rows]} extra result rows"
  puts "unreadable results: #{rows[:totals].sum { |r| r['unreadable'].to_i }}"
  puts "fence discards (deduped dual-write copies): #{rows[:discards]}"
  puts "old-DB ready leftovers: #{leftovers}"
  puts "reload in-flight finished: #{done_keys}/#{inflight.size}"
  rows[:metrics].each { |m| puts "metric #{m['kind']}/#{m['klass']}: #{m['n']}" }
  with_db(:new) do |c|
    c.select_all("SELECT klass, value_num, extra,
                  EXTRACT(EPOCH FROM (created_at - #{c.quote(ts(t0))})) AS at_s
                  FROM lab_metrics WHERE kind = 'coverage_violation' ORDER BY id LIMIT 10").to_a
     .each { |v| puts "  coverage_violation #{v['klass']}@#{v['extra']} depth=#{v['value_num']} t=+#{v['at_s'].to_f.round(1)}s" }
  end
  by_class.each do |klass, rs|
    puts "#{klass}: claim P99=#{(p99.call(rs.map { |r| r['claim'].to_f }) * 1000).round(1)}ms " \
         "e2e P99=#{(p99.call(rs.map { |r| r['e2e'].to_f }) * 1000).round(1)}ms n=#{rs.size}"
  end
  iw = interfered.map { |r| r["claim"].to_f }
  puts "class-A claim latency while class-B slow jobs running: P99=#{(p99.call(iw) * 1000).round(1)}ms " \
       "max=#{((iw.max || 0) * 1000).round(1)}ms n=#{iw.size}"

  if SCENARIO == "fixed"
    violations = rows[:metrics].select { |m| %w[coverage_violation order_violation double_claim format_guard_hit].include?(m["kind"]) }
    checks = {
      "no lost jobs" => lost == 0,
      "no duplicate results" => rows[:extra_rows] == 0,
      "all results readable" => rows[:totals].all? { |r| r["unreadable"].to_i == 0 },
      "no coverage gaps" => violations.none? { |m| m["kind"] == "coverage_violation" },
      "claim order preserved" => violations.none? { |m| m["kind"] == "order_violation" },
      "no double claims" => violations.none? { |m| m["kind"] == "double_claim" },
      "format guard never needed" => violations.none? { |m| m["kind"] == "format_guard_hit" },
      "reload in-flight drained" => done_keys == inflight.size,
      "old DB drained" => leftovers == 0,
      "healthy class (A) claim P99 <= 100ms" => p99.call(by_class["ReportA"].map { |r| r["claim"].to_f }) <= 0.1,
      "no cross-class wait > 100ms" => p99.call(iw) <= 0.1
    }
    checks.each { |k, ok| puts "#{ok ? 'PASS' : 'FAIL'}: #{k}" }
    ctrl_set("phase", checks.values.all? ? "report:PASS" : "report:FAIL")
    exit(checks.values.all? ? 0 : 1)
  else
    ctrl_set("phase", "report:done")
  end
else
  # ---------------- worker containers ----------------
  name = SCENARIO == "fixed" ? (PEER == 1 ? "c1-classA" : "c2-classB") : (PEER == 1 ? "c1-old" : "c2-new")
  hb = heartbeat_loop(name)

  if SCENARIO == "broken"
    if PEER == 1
      g = start_workers(:old, "reports", %w[A], name, 3, 1000)
      wait_until(reload_at)
      snapshot_inflight
      g[:stop][:stop] = true
      g[:threads].each(&:join) # in-flight jobs finish before the switch
      # reloaded config points at the NEW database, but the code is still old
      g2 = start_workers(:new, "reports", %w[A], name, 3, 2000)
      g2[:threads].each(&:join)
    else
      groups = [start_workers(:old, "reports", %w[A B], name, 3, 3000),
                start_workers(:new, "reports", %w[A B], name, 3, 4000)]
      groups.each { |g| g[:threads].each(&:join) }
    end
  else
    klass = PEER == 1 ? "a" : "b"
    n = PEER == 1 ? 2 : 4
    groups = [start_workers(:old, "reports_#{klass}", [klass.upcase], name, n, PEER * 1000),
              start_workers(:new, "reports_#{klass}", [klass.upcase], name, n, PEER * 1000 + 500)]
    if PEER == 1
      wait_until(reload_at)
      snapshot_inflight
      # rolling reload: replacement claims first, then old threads drain in-flight
      repl = [start_workers(:old, "reports_#{klass}", [klass.upcase], name, n, 9100),
              start_workers(:new, "reports_#{klass}", [klass.upcase], name, n, 9600)]
      groups.each { |g| g[:stop][:stop] = true }
      groups.each { |g| g[:threads].each(&:join) }
      groups = repl
    end
    groups.each { |g| g[:threads].each(&:join) }
  end

  metric("fence_discard", value: $fence_discards) if SCENARIO == "fixed"
  $heartbeat_stop = true
  hb.join
  mark_stopped(name)
  # wait for the report so the lab run does not finish early
  deadline = Time.now + 90
  sleep 1 until (ctrl_get("phase") || "").start_with?("report") || Time.now > deadline
end
