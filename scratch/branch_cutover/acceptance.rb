# frozen_string_literal: true

# End-to-end acceptance for cross-format branch-library concurrency identity.
#
# Runs as the SAME command in N lab peer containers (`python3 .lab/lab.py --peers 4`).
# Each peer gets LAB_PEER=0..3 and shares the per-request old/new PostgreSQL
# fixtures (LAB_OLD_HOST / LAB_NEW_HOST). The cutover arena is the NEW database:
# it holds one already-granted OLD-format branch report when the NEW-format flood
# starts. The OLD database keeps receiving real GoodJob traffic and heartbeats.
#
# SCENARIO_MODE=fixed (default) uses the new `identity:` + `aliases:` rule so the
# two identifier formats of one branch share one quota while same-named but
# distinct branches stay isolated. SCENARIO_MODE=baseline omits the identity
# group to reproduce the over-admission incident; the verdict must be FAIL.

ENV["RAILS_ENV"] ||= "test"

require "json"
require "erb"
require "time"
require "active_record"
require "active_job"
require "active_support/all"
require "zeitwerk"
require "pg"
require "concurrent"

PEER = Integer(ENV.fetch("LAB_PEER", "0"))
PEERS = Integer(ENV.fetch("LAB_PEERS", "1"))
MODE = ENV.fetch("SCENARIO_MODE", "fixed")
ROOT = ENV.fetch("GOODJOB_ROOT", "/work")
MONO = Process.const_get(:CLOCK_MONOTONIC)
BOOT_MONO = Process.clock_gettime(MONO)
OVERALL_DEADLINE = BOOT_MONO + 190

def now_mono
  Process.clock_gettime(MONO)
end

def elapsed_ms
  ((now_mono - BOOT_MONO) * 1000).round
end

def deadline_reached?
  now_mono >= OVERALL_DEADLINE
end

def log(msg)
  puts "[p#{PEER} +#{elapsed_ms}ms] #{msg}"
end

$LOAD_PATH.unshift(File.join(ROOT, "lib"))
require "good_job"

# Boot a minimal real Rails application so GoodJob's dequeue/configuration path
# has Rails.application.config and the engine's notifications are attached.
require File.expand_path("rails_root/config/environment", __dir__)

GoodJob.configuration = GoodJob::Configuration.new(
  { lock_strategy: :advisory, enable_listen_notify: false }
)
GoodJob.preserve_job_records = true
GoodJob.on_thread_error = lambda do |error|
  puts "[p#{PEER} +#{elapsed_ms}ms] GOODJOB_THREAD_ERROR #{error.class}: #{error.message}\n#{error.backtrace.first(14).join("\n")}"
end
ActiveJob::Base.queue_adapter = GoodJob::Adapter.new(execution_mode: :external)

group_available = defined?(GoodJob::ActiveJobExtensions::Concurrency::ConcurrencyGroup) ? true : false
log("boot good_job=#{GoodJob::VERSION} identity_group=#{group_available} mode=#{MODE} ruby=#{RUBY_VERSION} peers=#{PEERS}")
raise "patched GoodJob ConcurrencyGroup not loaded from #{ROOT}/lib" unless group_available || MODE == "baseline"

# Model autoloading is provided by the booted Rails application and the GoodJob
# engine (whose app/models root is the loaded GOODJOB_ROOT); a second Zeitwerk
# loader on the same directories would conflict.

def pg_config(side, pool:)
  {
    adapter: "postgresql",
    host: ENV.fetch("LAB_#{side}_HOST"),
    port: Integer(ENV.fetch("LAB_#{side}_PORT", "5432")),
    database: ENV.fetch("LAB_DB", "lab"),
    username: ENV.fetch("LAB_USER", "lab"),
    password: ENV.fetch("LAB_PASSWORD", "lab"),
    pool: pool,
    prepared_statements: false,
    connect_timeout: 8,
    variables: { statement_timeout: "120000" },
  }
end

OLD_CONFIG = pg_config("OLD", pool: 8)
NEW_CONFIG = pg_config("NEW", pool: 24)

# Phase 1 starts with GoodJob's default ActiveRecord connection on the OLD store.
ActiveRecord::Base.establish_connection(OLD_CONFIG)

class OldHeartbeatBase < ActiveRecord::Base
  self.abstract_class = true
  establish_connection(OLD_CONFIG)
end

class LegacyEvent < OldHeartbeatBase
  self.table_name = "legacy_events"
end

class BranchResult < ActiveRecord::Base
  self.table_name = "branch_results"
end

class ScenarioBarrier < ActiveRecord::Base
  self.table_name = "scenario_barrier"
end

MIGRATION_LOCK_KEY = 778_230_099

def render_install_migration
  path = File.join(ROOT, "lib/generators/good_job/templates/install/migrations/create_good_jobs.rb.erb")
  binder = Class.new { define_method(:migration_version) { "[8.1]" } }.new
  ERB.new(File.read(path), trim_mode: "-").result(binder.instance_eval { binding })
end

def ensure_good_job_schema!
  conn = ActiveRecord::Base.connection
  conn.execute("SELECT pg_advisory_lock(#{MIGRATION_LOCK_KEY})")
  begin
    unless ActiveRecord::Base.connection.table_exists?(:good_jobs)
      ActiveRecord::Migration.verbose = false
      eval(render_install_migration, TOPLEVEL_BINDING, "good_job_install_migration.rb") # rubocop:disable Security/Eval
      CreateGoodJobs.new.migrate(:up)
      log("GoodJob schema created on #{ActiveRecord::Base.connection.current_database}")
    else
      log("GoodJob schema already present on #{ActiveRecord::Base.connection.current_database}")
    end
  ensure
    conn.execute("SELECT pg_advisory_unlock(#{MIGRATION_LOCK_KEY})")
  end
end

def create_scenario_tables!
  conn = ActiveRecord::Base.connection
  conn.execute("SELECT pg_advisory_lock(#{MIGRATION_LOCK_KEY + 1})")
  begin
    conn.execute(<<~SQL)
      CREATE TABLE IF NOT EXISTS branch_results (
        id BIGSERIAL PRIMARY KEY,
        biz_id TEXT NOT NULL UNIQUE,
        branch_code TEXT NOT NULL,
        branch_name TEXT NOT NULL,
        "window" TEXT NOT NULL,
        fmt TEXT NOT NULL,
        peer INTEGER NOT NULL,
        worker TEXT,
        enqueued_at DOUBLE PRECISION,
        started_at TIMESTAMPTZ NOT NULL,
        finished_at TIMESTAMPTZ NOT NULL,
        wait_ms DOUBLE PRECISION,
        hold_ms INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )
    SQL
    conn.execute(<<~SQL)
      CREATE TABLE IF NOT EXISTS scenario_barrier (
        id BIGSERIAL PRIMARY KEY,
        phase TEXT NOT NULL,
        peer INTEGER NOT NULL,
        reached_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        UNIQUE (phase, peer)
      )
    SQL
    conn.execute(<<~SQL)
      CREATE TABLE IF NOT EXISTS legacy_events (
        id BIGSERIAL PRIMARY KEY,
        peer INTEGER NOT NULL,
        seq BIGINT NOT NULL,
        branch TEXT,
        at TIMESTAMPTZ NOT NULL DEFAULT now(),
        note TEXT
      )
    SQL
  ensure
    conn.execute("SELECT pg_advisory_unlock(#{MIGRATION_LOCK_KEY + 1})")
  end
end

def insert_result!(attrs)
  sql = ActiveRecord::Base.sanitize_sql_array([
    <<~SQL,
      INSERT INTO branch_results
        (biz_id, branch_code, branch_name, "window", fmt, peer, worker, enqueued_at,
         started_at, finished_at, wait_ms, hold_ms, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, now())
      ON CONFLICT (biz_id) DO NOTHING
    SQL
    attrs[:biz_id], attrs[:branch_code], attrs[:branch_name], attrs[:window], attrs[:fmt],
    PEER, Thread.current[:cutover_worker].to_s, attrs[:enqueued_at],
    attrs[:started_at], attrs[:finished_at], attrs[:wait_ms], attrs[:hold_ms],
  ])
  BranchResult.connection.execute(sql)
end

# ---------------------------------------------------------------------------
# Job classes. Keyword arguments are serialized by Active Job and restored in
# the worker process; rule procs execute against the deserialized job.
# ---------------------------------------------------------------------------

class ScenarioReportJob < ActiveJob::Base
  include GoodJob::ActiveJobExtensions::Concurrency

  if MODE == "fixed"
    good_job_concurrency_rule(
      perform_limit: -> { arguments.first[:limit] || arguments.first["limit"] || 2 },
      label: -> { "branch-label:#{(arguments.first[:label] || arguments.first["label"])}" },
      apply_label: true,
      identity: -> { "branch-code:#{(arguments.first[:code] || arguments.first["code"])}" },
      aliases: -> { Array(arguments.first[:alias_labels] || arguments.first["alias_labels"]) }
    )
  else
    # Incident reproduction: each identifier style is its own concurrency key.
    good_job_concurrency_rule(
      perform_limit: -> { arguments.first[:limit] || arguments.first["limit"] || 2 },
      label: -> { "branch-label:#{(arguments.first[:label] || arguments.first["label"])}" },
      apply_label: true
    )
  end

  def perform(**payload)
    started = Time.current
    hold_ms = Integer(payload[:hold_ms] || 0)
    sleep(hold_ms / 1000.0) if hold_ms.positive?
    finished = Time.current
    wait_ms = payload[:enqueued_at] ? ((started.to_f - Float(payload[:enqueued_at])) * 1000.0).round(2) : nil
    insert_result!(
      biz_id: payload[:biz_id], branch_code: payload[:code], branch_name: payload[:name],
      window: payload[:window], fmt: payload[:fmt] || "new", enqueued_at: payload[:enqueued_at],
      started_at: started, finished_at: finished, wait_ms: wait_ms, hold_ms: hold_ms
    )
  end
end

class LegacyOldReportJob < ActiveJob::Base
  include GoodJob::ActiveJobExtensions::Concurrency

  good_job_concurrency_rule(
    perform_limit: 2,
    label: -> { "old-label:#{(arguments.first[:branch] || arguments.first["branch"])}" },
    apply_label: true
  )

  def perform(**payload)
    started = Time.current
    hold_ms = Integer(payload[:hold_ms] || 100)
    sleep(hold_ms / 1000.0)
    finished = Time.current
    insert_result!(
      biz_id: payload[:biz_id], branch_code: payload[:branch], branch_name: payload[:branch],
      window: "old", fmt: "old-format", enqueued_at: payload[:enqueued_at],
      started_at: started, finished_at: finished, wait_ms: nil, hold_ms: hold_ms
    )
  end
end

HOLDER_ENTERED = Queue.new
HOLDER_GATE = Queue.new

# The one already-claimed OLD-format report at trial cutover. Its rule deliberately
# has no identity group: it writes the historical `label:branch-label:A-OLD` claim
# that the new identity group must converge and count.
class SeededLegacyHolderJob < ActiveJob::Base
  include GoodJob::ActiveJobExtensions::Concurrency

  good_job_concurrency_rule(perform_limit: 2, label: "branch-label:A-OLD", apply_label: true)

  def perform
    started = Time.current
    HOLDER_ENTERED << Process.pid
    release_deadline = now_mono + 30
    loop do
      begin
        HOLDER_GATE.pop(true)
        break
      rescue ThreadError
        sleep(0.2)
      end
      break if now_mono > release_deadline
    end
    finished = Time.current
    insert_result!(
      biz_id: "seed-legacy-A", branch_code: "BR-A", branch_name: "市总馆",
      window: "a-seed", fmt: "old-format", enqueued_at: nil,
      started_at: started, finished_at: finished, wait_ms: nil,
      hold_ms: ((finished - started) * 1000).round
    )
  end
end

# ---------------------------------------------------------------------------
# Worker group: the production GoodJob Scheduler + JobPerformer driver (the same
# claim/perform path as `good_job start` and the repository specs). The scheduler
# wraps every claim in the Rails reloader/executor and manages its own pool.
# Jobs for a wave are enqueued BEFORE the group is started.
# ---------------------------------------------------------------------------

class WorkerGroup
  def initialize(name, queue:, size:)
    @name = name
    @performer = GoodJob::JobPerformer.new(queue)
    @scheduler = GoodJob::Scheduler.new(@performer, max_threads: size)
    @running = Concurrent::AtomicBoolean.new(true)
    size.times { @scheduler.create_thread }
    # Replenish polling tasks so workers keep claiming after an empty poll
    # (the Scheduler only re-arms after a non-nil execution result).
    @supervisor = Thread.new do
      while @running.value
        begin
          @scheduler.create_thread
        rescue StandardError
          nil
        end
        sleep(0.25)
      end
    end
    log("worker group #{name} started queue=#{queue} threads=#{size}")
  end

  def stop(timeout: 25)
    @running.make_false
    @supervisor.join(2)
    @scheduler.shutdown(timeout: timeout)
    log("worker group #{@name} stopped shutdown?=#{@scheduler.shutdown?} stats=#{@performer.stats.inspect[0, 240]}")
  end
end

class GrantedSampler
  def initialize
    @stop = Concurrent::AtomicBoolean.new(false)
    @peak = Hash.new(0)
    @mutex = Mutex.new
    @thread = Thread.new do
      while !@stop.value
        begin
          GoodJob::ConcurrencyClaim.granted.group(:key).count.each do |key, count|
            @mutex.synchronize { @peak[key] = [@peak[key], count].max }
          end
        rescue StandardError
          nil
        end
        sleep(0.15)
      end
    end
  end

  def stop
    @stop.make_true
    @thread.join(3)
    @mutex.synchronize { @peak.dup }
  end
end

def wait_for_count(relation, expected, timeout, label)
  deadline = now_mono + timeout
  loop do
    count = relation.count
    return count if count >= expected
    raise "timed out waiting for #{label}: #{count}/#{expected} (t=#{elapsed_ms}ms)" if now_mono > deadline || deadline_reached?

    sleep(0.25)
  end
end

def barrier(name, timeout: 150)
  ScenarioBarrier.create!(phase: name, peer: PEER)
rescue ActiveRecord::RecordNotUnique
  nil
ensure
  deadline = now_mono + timeout
  until ScenarioBarrier.where(phase: name).distinct.count(:peer) >= PEERS
    raise "barrier #{name} timed out at t=#{elapsed_ms}ms" if now_mono > deadline || deadline_reached?

    sleep(0.2)
  end
  log("barrier #{name} reached by #{PEERS} peers")
end

def max_overlap(intervals)
  events = []
  intervals.each do |started, finished|
    events << [started, 1]
    events << [finished, -1]
  end
  current = peak = 0
  events.sort_by { |time, delta| [time, delta] }.each do |_time, delta|
    current += delta
    peak = [peak, current].max
  end
  peak
end

def percentile(values, percentile)
  return nil if values.empty?

  sorted = values.sort
  index = (sorted.length * percentile).ceil - 1
  sorted[[index, 0].max]
end

def old_store_scalar(sql)
  LegacyEvent.connection.select_value(sql)
end

def dump_diagnostics!(label)
  begin
    jobs = GoodJob::Job.where(job_class: %w[LegacyOldReportJob ScenarioReportJob SeededLegacyHolderJob])
                       .order(:created_at).pluck(:job_class, :queue_name, :locked_by_id, :performed_at, :finished_at, :error, :labels)
    exec_errors = GoodJob::Execution.where.not(error: nil).pluck(:active_job_id, :error).first(10)
    claims = GoodJob::ConcurrencyClaim.pluck(:key, :state, :job_id)
    log("DIAGNOSTICS[#{label}] good_jobs=#{jobs.size} claims=#{claims.size} exec_errors=#{exec_errors.size}")
    jobs.first(20).each_with_index do |row, index|
      klass, queue, locked, performed, finished, error, labels = row
      log("DIAG job##{index} class=#{klass} queue=#{queue} locked=#{!locked.nil?} performed=#{!performed.nil?} finished=#{!finished.nil?} labels=#{labels.inspect} error=#{error.to_s[0, 300]}")
    end
    exec_errors.each { |ajid, err| log("DIAG exec_error #{ajid[0, 8]}: #{err.to_s[0, 400]}") }
    claims.first(30).each { |key, state, jid| log("DIAG claim key=#{key} state=#{state} job=#{jid.to_s[0, 8]}") }
  rescue StandardError => e
    log("DIAG dump failed: #{e.class}: #{e.message}\n#{e.backtrace.first(8).join("\n")}")
  end
end

# ---------------------------------------------------------------------------
# Heartbeat: every peer keeps writing the independent OLD store throughout the
# cutover so both PostgreSQL instances are continuously active.
# ---------------------------------------------------------------------------

heartbeat_stop = Concurrent::AtomicBoolean.new(false)
heartbeat_seq = 0
heartbeat_thread = nil
start_heartbeat = lambda do
  heartbeat_thread = Thread.new do
    while !heartbeat_stop.value
      heartbeat_seq += 1
      begin
        LegacyEvent.create!(peer: PEER, seq: heartbeat_seq, branch: "old-library", note: "continuous-write")
      rescue StandardError => e
        warn "[heartbeat p#{PEER}] #{e.class}: #{e.message[0, 120]}"
      end
      sleep(0.25)
    end
  end
end

# ---------------------------------------------------------------------------
# Phase 1: OLD database, old-format raw-label reports across all four containers.
# ---------------------------------------------------------------------------

ensure_good_job_schema!
create_scenario_tables!
start_heartbeat.call

OLD_BRANCHES = %w[old-A old-C old-D].freeze
OLD_JOBS_PER_BRANCH_PER_PEER = 3
OLD_EXPECTED_TOTAL = OLD_BRANCHES.length * OLD_JOBS_PER_BRANCH_PER_PEER * PEERS

OLD_BRANCHES.each do |branch|
  OLD_JOBS_PER_BRANCH_PER_PEER.times do |index|
    LegacyOldReportJob.perform_later(
      biz_id: "old-#{branch}-p#{PEER}-#{index}",
      branch: branch,
      hold_ms: 90 + ((PEER * 7 + index * 13) % 60),
      enqueued_at: Time.now.to_f
    )
  end
end

old_workers = WorkerGroup.new("old-p#{PEER}", queue: "default", size: 3)
begin
  wait_for_count(BranchResult.where(window: "old"), OLD_EXPECTED_TOTAL, 35, "old-phase results")
rescue StandardError
  dump_diagnostics!("old-phase")
  old_workers.stop
  raise
end
old_workers.stop

log("OLD phase complete: #{BranchResult.where(window: 'old').count} details")

# ---------------------------------------------------------------------------
# Reload/cutover: point GoodJob's default connection at the independent NEW store.
# Worker threads from the old generation are stopped; the claim ledger in PG is
# what carries over.
# ---------------------------------------------------------------------------

ActiveRecord::Base.connection_handler.clear_all_connections!
ActiveRecord::Base.establish_connection(NEW_CONFIG)
ensure_good_job_schema!
create_scenario_tables!

barrier("new-ready")

# ---------------------------------------------------------------------------
# Phase 2a: healthy branch D baseline (quiet system, identity-group path).
# ---------------------------------------------------------------------------

D_BASE_PER_PEER = 60
D_STORM1_PER_PEER = 60
D_STORM2_PER_PEER = 60
D_QUEUE = "healthy-d"
D_WORKERS = 8
D_PACE_SECONDS = 0.008
A_W1_PER_PEER = 5
A_W2_PER_PEER = 4
C_W1_PER_PEER = 3
C_W2_PER_PEER = 2

D_LABEL = "D-HEALTHY"
D_OLD_LABEL = "D-HEALTHY-LEGACY"
A_NEW_LABEL = "A-NEW"
A_OLD_LABEL = "A-OLD"
C_NEW_LABEL = "C-NEW"
C_OLD_LABEL = "C-OLD"

D_BASE_TOTAL = D_BASE_PER_PEER * PEERS
D_STORM1_TOTAL = D_STORM1_PER_PEER * PEERS
D_STORM2_TOTAL = D_STORM2_PER_PEER * PEERS
D_LIMIT = 64
A_W1_TOTAL = A_W1_PER_PEER * PEERS
A_W2_TOTAL = A_W2_PER_PEER * PEERS
C_W1_TOTAL = C_W1_PER_PEER * PEERS
C_W2_TOTAL = C_W2_PER_PEER * PEERS
A_NEW_TOTAL = A_W1_TOTAL + A_W2_TOTAL
C_TOTAL = C_W1_TOTAL + C_W2_TOTAL
D_TOTAL = D_BASE_TOTAL + D_STORM1_TOTAL + D_STORM2_TOTAL

dbase_workers = WorkerGroup.new("dbase-p#{PEER}", queue: D_QUEUE, size: D_WORKERS)
D_BASE_PER_PEER.times do |index|
  ScenarioReportJob.set(queue: D_QUEUE).perform_later(
    biz_id: "D-base-p#{PEER}-#{index}", code: "BR-D", name: "健康分馆",
    window: "d-baseline", fmt: "new", label: D_LABEL, alias_labels: ["branch-label:#{D_OLD_LABEL}"],
    limit: D_LIMIT, hold_ms: 5 + (index % 6) * 2, enqueued_at: Time.now.to_f
  )
  sleep(D_PACE_SECONDS)
end
wait_for_count(BranchResult.where(window: "d-baseline"), D_BASE_TOTAL, 60, "D baseline")
dbase_workers.stop
log("D baseline complete: #{BranchResult.where(window: 'd-baseline').count} details")

# ---------------------------------------------------------------------------
# Phase 2b: seed the one already-granted OLD-format holder on peer 0.
# ---------------------------------------------------------------------------

holder_job_id = nil
holder_workers = nil
if PEER.zero?
  holder = SeededLegacyHolderJob.set(queue: "cutover_holder").perform_later
  holder_job_id = holder.job_id
  holder_workers = WorkerGroup.new("holder-p0", queue: "cutover_holder", size: 1)
  entered = false
  100.times do
    begin
      HOLDER_ENTERED.pop(true)
      entered = true
      break
    rescue ThreadError
      sleep(0.1)
    end
  end
  raise "legacy holder never entered perform" unless entered

  sleep(0.4)
  legacy_claim = GoodJob::ConcurrencyClaim.find_by(key: "label:branch-label:#{A_OLD_LABEL}", job_id: holder_job_id)
  log("legacy holder granted claim=#{legacy_claim&.state.inspect} key=label:branch-label:#{A_OLD_LABEL} job=#{holder_job_id}")
  raise "expected pre-cutover GRANTED legacy claim" unless legacy_claim&.state == GoodJob::ConcurrencyClaim::GRANTED
end

barrier("storm-ready")

sampler = GrantedSampler.new

# Wave 1: migrated branch A flood + same-named branch C + healthy D storm.
A_W1_PER_PEER.times do |index|
  ScenarioReportJob.perform_later(
    biz_id: "A-w1-p#{PEER}-#{index}", code: "BR-A", name: "市总馆",
    window: "a-w1", fmt: "new", label: A_NEW_LABEL, alias_labels: ["branch-label:#{A_OLD_LABEL}"],
    limit: 2, hold_ms: 200 + ((PEER * 17 + index * 29) % 90), enqueued_at: Time.now.to_f
  )
end
C_W1_PER_PEER.times do |index|
  ScenarioReportJob.perform_later(
    biz_id: "C-w1-p#{PEER}-#{index}", code: "BR-C", name: "市总馆",
    window: "c-w1", fmt: "new", label: C_NEW_LABEL, alias_labels: ["branch-label:#{C_OLD_LABEL}"],
    limit: 2, hold_ms: 190 + ((PEER * 11 + index * 23) % 70), enqueued_at: Time.now.to_f
  )
end
d_storm1_workers = WorkerGroup.new("d-s1-p#{PEER}", queue: D_QUEUE, size: D_WORKERS)
D_STORM1_PER_PEER.times do |index|
  ScenarioReportJob.set(queue: D_QUEUE).perform_later(
    biz_id: "D-s1-p#{PEER}-#{index}", code: "BR-D", name: "健康分馆",
    window: "d-storm1", fmt: "new", label: D_LABEL, alias_labels: ["branch-label:#{D_OLD_LABEL}"],
    limit: D_LIMIT, hold_ms: 5 + (index % 6) * 2, enqueued_at: Time.now.to_f
  )
  sleep(D_PACE_SECONDS)
end

storm1_workers = WorkerGroup.new("storm1-p#{PEER}", queue: "default", size: 4)

# Let wave 1 accumulate against the persisted legacy claim.
sleep(7)

# ---------------------------------------------------------------------------
# Reload boundary: stop this worker generation and start a fresh one after the
# barrier. Persisted claims/rows in PostgreSQL carry across the reload.
# ---------------------------------------------------------------------------

storm1_workers.stop
barrier("reloaded")

# Release the old-format holder after the reload so its slot promotion exercises
# the converged canonical claim queue.
if PEER.zero?
  HOLDER_GATE << :release
  log("legacy holder gate released")
end

# Wave 2 after reload.
A_W2_PER_PEER.times do |index|
  ScenarioReportJob.perform_later(
    biz_id: "A-w2-p#{PEER}-#{index}", code: "BR-A", name: "市总馆",
    window: "a-w2", fmt: "new", label: A_NEW_LABEL, alias_labels: ["branch-label:#{A_OLD_LABEL}"],
    limit: 2, hold_ms: 190 + ((PEER * 13 + index * 31) % 80), enqueued_at: Time.now.to_f
  )
end
C_W2_PER_PEER.times do |index|
  ScenarioReportJob.perform_later(
    biz_id: "C-w2-p#{PEER}-#{index}", code: "BR-C", name: "市总馆",
    window: "c-w2", fmt: "new", label: C_NEW_LABEL, alias_labels: ["branch-label:#{C_OLD_LABEL}"],
    limit: 2, hold_ms: 180 + ((PEER * 9 + index * 19) % 60), enqueued_at: Time.now.to_f
  )
end
d_storm2_workers = WorkerGroup.new("d-s2-p#{PEER}", queue: D_QUEUE, size: D_WORKERS)
D_STORM2_PER_PEER.times do |index|
  ScenarioReportJob.set(queue: D_QUEUE).perform_later(
    biz_id: "D-s2-p#{PEER}-#{index}", code: "BR-D", name: "健康分馆",
    window: "d-storm2", fmt: "new", label: D_LABEL, alias_labels: ["branch-label:#{D_OLD_LABEL}"],
    limit: D_LIMIT, hold_ms: 5 + (index % 6) * 2, enqueued_at: Time.now.to_f
  )
  sleep(D_PACE_SECONDS)
end

# Fresh worker generation after the reload; it drains remaining wave-1 waiters
# (including promotions from the released legacy holder) and wave 2.
storm2_workers = WorkerGroup.new("storm2-p#{PEER}", queue: "default", size: 4)

# ---------------------------------------------------------------------------
# Drain and reconcile.
# ---------------------------------------------------------------------------

wait_for_count(BranchResult.where('"window" LIKE \'a-%\''), A_NEW_TOTAL + 1, 120, "A details incl seed")
wait_for_count(BranchResult.where(window: "c-w1").or(BranchResult.where(window: "c-w2")), C_TOTAL, 120, "C details")
wait_for_count(BranchResult.where('"window" LIKE \'d-%\''), D_TOTAL, 120, "D details")

sampler_peak = sampler.stop
storm2_workers.stop
d_storm2_workers.stop
d_storm1_workers.stop

if PEER.zero? && holder_workers
  holder_workers.stop(timeout: 30)
end

heartbeat_stop.make_true
heartbeat_thread.join(3)

# Give GoodJob's completion path a moment to release/delete claims.
claims_drained = false
12.times do
  sleep(1)
  remaining = GoodJob::ConcurrencyClaim.count
  if remaining.zero?
    claims_drained = true
    break
  end
end
claims_remaining = GoodJob::ConcurrencyClaim.count

barrier("all-done")

# ---------------------------------------------------------------------------
# Verdict (every peer computes the same shared-database result; peer 0 prints).
# ---------------------------------------------------------------------------

def intervals_for(code)
  BranchResult.where(branch_code: code).pluck(:started_at, :finished_at).map do |started, finished|
    [started.to_f, finished.to_f]
  end
end

a_intervals = intervals_for("BR-A")
c_intervals = intervals_for("BR-C")
d_intervals = intervals_for("BR-D")

a_peak = max_overlap(a_intervals)
c_peak = max_overlap(c_intervals)
d_peak = max_overlap(d_intervals)

d_baseline_p99 = percentile(BranchResult.where(window: "d-baseline").pluck(:wait_ms).compact, 0.99)
d_storm_values = BranchResult.where(window: "d-storm1").or(BranchResult.where(window: "d-storm2")).pluck(:wait_ms).compact
d_storm_p99 = percentile(d_storm_values, 0.99)
d_p99_delta = if d_baseline_p99 && d_storm_p99
                (d_storm_p99 - d_baseline_p99).round(2)
              end

a_count = BranchResult.where(branch_code: "BR-A").count
c_count = BranchResult.where(branch_code: "BR-C").count
d_count = BranchResult.where(branch_code: "BR-D").count

new_goodjob_finished = GoodJob::Job.where(job_class: %w[ScenarioReportJob SeededLegacyHolderJob]).where.not(finished_at: nil).where(error: nil).count
new_goodjob_total = GoodJob::Job.where(job_class: %w[ScenarioReportJob SeededLegacyHolderJob]).count

old_result_count = old_store_scalar("SELECT count(*) FROM branch_results WHERE \"window\" = 'old'").to_i
old_heartbeat_peers = old_store_scalar("SELECT count(DISTINCT peer) FROM legacy_events").to_i
old_heartbeat_rows = old_store_scalar("SELECT count(*) FROM legacy_events").to_i
old_goodjob_ok = old_store_scalar("SELECT count(*) FROM good_jobs WHERE job_class = 'LegacyOldReportJob' AND finished_at IS NOT NULL AND error IS NULL").to_i
old_pg_ok = begin
  LegacyEvent.connection.select_value("SELECT 1").to_i == 1
rescue StandardError
  false
end
new_pg_ok = begin
  ActiveRecord::Base.connection.select_value("SELECT 1").to_i == 1
rescue StandardError
  false
end

checks = {
  "new_pg_active" => new_pg_ok,
  "old_pg_active" => old_pg_ok,
  "old_phase_details_match" => old_result_count == OLD_EXPECTED_TOTAL,
  "old_goodjob_completions_match" => old_goodjob_ok == OLD_EXPECTED_TOTAL,
  "old_heartbeat_peers_and_writes" => old_heartbeat_peers == PEERS && old_heartbeat_rows >= 20 * PEERS,
  "a_details_match" => a_count == (A_NEW_TOTAL + 1),
  "c_details_match" => c_count == C_TOTAL,
  "d_details_match" => d_count == D_TOTAL,
  "a_peak_within_limit" => a_peak <= 2,
  "c_peak_within_limit" => c_peak <= 2,
  "d_peak_within_limit" => d_peak <= D_LIMIT,
  "claims_drained_after_reload" => claims_drained,
  "new_goodjob_rows_finished_clean" => new_goodjob_finished == new_goodjob_total && new_goodjob_total == (A_NEW_TOTAL + 1 + C_TOTAL + D_TOTAL),
  "healthy_d_p99_delta_under_80ms" => d_p99_delta && d_p99_delta < 80.0,
}

verdict = {
  mode: MODE, peer: PEER, peers: PEERS, elapsed_ms: elapsed_ms,
  checks: checks,
  metrics: {
    a_count: a_count, a_peak_overlap: a_peak, a_limit: 2,
    c_count: c_count, c_peak_overlap: c_peak, c_limit: 2,
    d_count: d_count, d_peak_overlap: d_peak, d_limit: D_LIMIT,
    d_baseline_p99_ms: d_baseline_p99, d_storm_p99_ms: d_storm_p99, d_p99_delta_ms: d_p99_delta,
    claims_remaining: claims_remaining,
    sampler_granted_peak: sampler_peak,
    new_goodjob_total: new_goodjob_total, new_goodjob_finished_clean: new_goodjob_finished,
    old_result_count: old_result_count, old_goodjob_ok: old_goodjob_ok,
    old_heartbeat_peers: old_heartbeat_peers, old_heartbeat_rows: old_heartbeat_rows,
    old_pg_ok: old_pg_ok, new_pg_ok: new_pg_ok,
  },
}

passed = checks.values.all?
verdict[:verdict] = passed ? "PASS" : "FAIL"

if PEER.zero?
  puts "ACCEPTANCE_VERDICT #{JSON.generate(verdict)}"
else
  puts "PEER_VERDICT_CODE peer=#{PEER} verdict=#{verdict[:verdict]} a_peak=#{a_peak} c_peak=#{c_peak} d_p99_delta=#{d_p99_delta} claims_left=#{claims_remaining}"
end

heartbeat_stop.make_true
exit(passed ? 0 : 1)
