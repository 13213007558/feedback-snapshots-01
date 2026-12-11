#!/usr/bin/env ruby
# frozen_string_literal: true

# T011 entrypoint for the isolated Linux lab.
#
# Roles:
#   smoke                       stack/connectivity self-check
#   schema --side old|new       apply the pinned GoodJob schema + load table
#   enqueue --side S --spec K:KIND:DUR [--spec ...] [--out PATH]
#   worker --side S --tag T [--shutdown-timeout N] [--threads N]
#   recover --side old --dead-lock-id UUID
#   snapshot --side S --phase PHASE
#   load [--wait-ready] [--seconds N] [--rate N]
#   report [--run TAG]          rebuild verdict/REPORT from a run directory
#   orchestrate                 full incident reconstruction (single container)
#   (no command; LAB_PEER=1)    independent load peer in a --peers 2 request
#   (no command; LAB_PEER=0)    orchestrate with external load peer

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))

early_args = ARGV.dup
if (run_index = early_args.index('--run'))
  run_tag = early_args[run_index + 1]
  ENV['T011_RUN_ID'] = run_tag if run_tag && !run_tag.start_with?('--')
  early_args.delete_at(run_index + 1)
  early_args.delete_at(run_index)
  ARGV.replace(early_args)
end

require 't011_bootstrap'
require 't011_report'

module T011
  def self.parse_flags(argv, value_flags: [], multi_flags: [])
    flags = { positional: [], values: {}, multi: Hash.new { |hash, key| hash[key] = [] } }
    index = 0
    while index < argv.length
      token = argv[index]
      if token.start_with?('--')
        name, inline = token[2..].split('=', 2)
        if multi_flags.include?(name)
          value = inline || argv[index + 1]
          flags[:multi][name] << value
          index += inline ? 1 : 2
        elsif value_flags.include?(name)
          value = inline || argv[index + 1]
          flags[:values][name] = value
          index += inline ? 1 : 2
        else
          flags[:values][name] = true
          index += 1
        end
      else
        flags[:positional] << token
        index += 1
      end
    end
    flags
  end

  def self.mono
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def self.sleep_until(deadline)
    remaining = deadline - mono
    sleep(remaining) if remaining.positive?
  end

  def self.reap_nonblock(pid)
    Process.waitpid2(pid, Process::WNOHANG)
  rescue Errno::ECHILD
    nil
  end

  def self.reap_blocking(pid, timeout:, label:)
    deadline = mono + timeout
    loop do
      result = reap_nonblock(pid)
      return result[1] if result

      raise "#{label} did not exit within #{timeout}s" if mono > deadline

      sleep 0.2
    end
  end

  def self.tail_log(path, lines: 40)
    return '(no log)' unless path && File.file?(path)

    File.readlines(path).last(lines).join
  end
end

# ---------------------------------------------------------------------------
# Individual roles
# ---------------------------------------------------------------------------

def role_smoke(_options)
  T011.dirs
  puts "ruby=#{RUBY_VERSION} platform=#{RUBY_PLATFORM}"
  T011.boot_good_job!(side: 'old')
  require_relative '../lib/business_jobs'
  puts "rails=#{Rails.version} active_record=#{ActiveRecord::VERSION::STRING} good_job=#{GoodJob::VERSION}"
  puts "good_job_gem_spec=#{Gem.loaded_specs['good_job']&.full_gem_path || 'not-activated'}"
  puts "good_job_capsule_source=#{GoodJob::Capsule.instance_method(:start).source_location&.join(':')}"
  puts "good_job_adapter_source=#{GoodJob::Adapter.instance_method(:enqueue).source_location&.join(':')}"

  new_connection = T011.pg_connection('new')
  new_ready = new_connection.exec('SELECT 1').first['?column?']
  new_connection.close
  old_connection = ActiveRecord::Base.connection
  old_ready = old_connection.raw_connection.exec('SELECT 1').first.values.first
  puts "db_old_select=#{old_ready} db_new_select=#{new_ready}"

  configuration = GoodJob.configuration
  capsule = GoodJob::Capsule.new(configuration: configuration)
  capsule.start
  sleep 1.5
  rss_kb = File.readlines("/proc/#{Process.pid}/status").find { |line| line.start_with?('VmRSS:') }&.split&.[](1)
  ready = T011.write_json_atomic(File.join(T011::COORD_DIR, 'smoke.ready'), { pid: Process.pid, lock_id: capsule.process_id, rss_kb: rss_kb })
  puts "capsule_started=#{capsule.running?} lock_id=#{capsule.process_id} rss_kb=#{rss_kb} ready=#{ready}"
  capsule.shutdown(timeout: 3)
  sleep 0.5
  puts "capsule_shutdown=#{capsule.shutdown?}"
  puts 'SMOKE_OK'
end

def role_schema(options)
  side = options[:values]['side'] || raise('schema requires --side')
  T011.dirs
  T011.boot_good_job!(side: side)
  T011.ensure_good_job_schema!(side)
  tables = ActiveRecord::Base.connection.exec_query(
    "SELECT table_name FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name"
  ).rows.flatten
  puts JSON.generate({ role: 'schema', side: side, tables: tables })
  T011.event("schema-#{side}", 'schema-applied', tables: tables.length)
end

def role_enqueue(options)
  side = options[:values]['side'] || raise('enqueue requires --side')
  specs = options[:multi]['spec']
  raise('enqueue requires at least one --spec KEY:KIND:DURATION') if specs.empty?

  T011.dirs
  T011.boot_good_job!(side: side, options: { execution_mode: :external })
  require_relative '../lib/business_jobs'
  ActiveJob::Base.queue_adapter = GoodJob::Adapter.new(execution_mode: :external)

  items = []
  specs.each do |spec|
    key, kind, duration, queue = spec.split(':')
    raise "bad spec #{spec.inspect}" unless key && kind && duration
    queue ||= 't011'
    job = T011::Jobs::BusinessJob.set(queue: queue).perform_later(
      'business_key' => key, 'kind' => kind, 'duration' => duration.to_i
    )
    items << {
      business_key: key, kind: kind, duration_s: duration.to_i, queue: queue,
      active_job_id: job.job_id, good_job_id: job.provider_job_id
    }
    T011.event('enqueue', 'enqueued', side: side, business_key: key, queue: queue,
               active_job_id: job.job_id, good_job_id: job.provider_job_id)
  end

  out_path = options[:values]['out'] || File.join(T011::COORD_DIR, "enqueue-#{side}.json")
  T011.write_json_atomic(out_path, { side: side, at: Time.now.utc.iso8601(3), items: items })
  puts JSON.generate({ enqueued: items.length, out: out_path })
end

def role_worker(options)
  side = options[:values]['side'] || raise('worker requires --side')
  tag = options[:values]['tag'] || raise('worker requires --tag')
  timeout = (options[:values]['shutdown-timeout'] || ENV['T011_SHUTDOWN_TIMEOUT'] || '-1').to_f
  threads = (options[:values]['threads'] || ENV['T011_THREADS'] || '3').to_i
  hard_limit = (options[:values]['hard-limit'] || ENV['T011_WORKER_HARD_LIMIT'] || '210').to_f

  ENV['T011_SIDE'] = side
  ENV['T011_WORKER_TAG'] = tag
  T011.dirs
  worker_options = { threads: threads, shutdown_timeout: timeout }
  worker_options[:queues] = options[:values]['queues'] if options[:values]['queues']
  T011.boot_good_job!(side: side, options: worker_options)
  require_relative '../lib/business_jobs'

  capsule = GoodJob::Capsule.new(configuration: GoodJob.configuration)
  capsule.start
  ready = {
    tag: tag, side: side, pid: Process.pid, lock_id: capsule.process_id,
    started_at: Time.now.utc.iso8601(3), threads: threads, shutdown_timeout: timeout
  }
  T011.write_json_atomic(File.join(T011::COORD_DIR, "#{tag}.ready"), ready)
  T011.event("worker:#{tag}", 'ready', pid: Process.pid, lock_id: capsule.process_id, side: side, threads: threads)
  puts "[worker #{tag}] ready pid=#{Process.pid} lock=#{capsule.process_id}"

  stopping = false
  Signal.trap('TERM') do
    next if stopping

    stopping = true
    T011.event("worker:#{tag}", 'sigterm', timeout: timeout)
    Thread.new do
      begin
        capsule.shutdown(timeout: timeout)
      rescue StandardError => error
        T011.event("worker:#{tag}", 'shutdown-error', error: "#{error.class}: #{error.message}")
      end
    end
  end
  Signal.trap('INT') { Process.kill('TERM', Process.pid) }

  hard_deadline = T011.mono + hard_limit
  loop do
    sleep 0.25
    if stopping && capsule.shutdown?
      T011.event("worker:#{tag}", 'stopped')
      puts "[worker #{tag}] stopped"
      break
    end
    if T011.mono > hard_deadline
      T011.event("worker:#{tag}", 'hard-limit', hard_limit_s: hard_limit)
      capsule.shutdown(timeout: 5)
      break
    end
  end
  exit 0
end

def role_recover(options)
  dead_lock_id = options[:values]['dead-lock-id'] || raise('recover requires --dead-lock-id')
  T011.dirs
  T011.boot_good_job!(side: 'old')

  locked_jobs = GoodJob::Job.where(locked_by_id: dead_lock_id).to_a
  before = locked_jobs.map do |job|
    {
      good_job_id: job.id, active_job_id: job.active_job_id, job_class: job.job_class,
      finished_at: job.finished_at, locked_at: job.locked_at,
      serialized_params: job.serialized_params
    }
  end

  released = GoodJob::Job.release_process(dead_lock_id)
  concurrency_released = 0
  if GoodJob::ConcurrencyClaim.table_exists?
    concurrency_released = GoodJob::ConcurrencyClaim.release_process(dead_lock_id)
  end
  process_row = GoodJob::Process.find_by(id: dead_lock_id)
  process_deleted = false
  if process_row
    process_row.delete
    process_deleted = true
  end

  after = GoodJob::Job.where(id: before.map { |row| row['good_job_id'] }).pluck(:id, :locked_by_id, :locked_at, :finished_at).map do |row|
    { good_job_id: row[0], locked_by_id: row[1], locked_at: row[2], finished_at: row[3] }
  end

  record = {
    dead_lock_id: dead_lock_id,
    at: Time.now.utc.iso8601(3),
    locked_jobs_before: before,
    jobs_released: released,
    concurrency_claims_released: concurrency_released,
    process_row_deleted: process_deleted,
    rows_after: after
  }
  T011.write_json_atomic(File.join(T011::COORD_DIR, 'recovery-reclaim.json'), record)
  T011.event('recover', 'stale-lock-reclaimed', dead_lock_id: dead_lock_id, jobs: before.length, released: released)
  puts JSON.generate({ recovered: true, dead_lock_id: dead_lock_id, locked_jobs: before.length })
end

def role_snapshot(options)
  side = options[:values]['side'] || raise('snapshot requires --side')
  phase = options[:values]['phase'] || raise('snapshot requires --phase')
  path = T011.snapshot!(side, phase)
  puts JSON.generate({ snapshot: path })
end

def role_load(options)
  wait_ready = options[:values]['wait-ready'] == true || ARGV.include?('--wait-ready')
  fast_profile = ENV['T011_TIMING'] == 'fast'
  default_seconds = fast_profile ? '20' : '90'
  default_rate = fast_profile ? '10' : '15'
  seconds = (options[:values]['seconds'] || ENV['T011_LOAD_SECONDS'] || default_seconds).to_f
  rate = (options[:values]['rate'] || ENV['T011_LOAD_RATE'] || default_rate).to_f

  if wait_ready
    ready_path = T011.wait_for_file(File.join('coord', 'schema-ready.json'), timeout: 90)
    raise 'schema-ready barrier timed out' unless ready_path
    T011.event('load', 'schema-barrier-seen')
  end

  ENV['T011_WORKER_TAG'] = 'load-peer'
  T011.dirs
  load_started_at = Time.now.utc.iso8601(3)
  T011.boot_good_job!(side: 'new', options: { execution_mode: :external })
  require_relative '../lib/business_jobs'
  ActiveJob::Base.queue_adapter = GoodJob::Adapter.new(execution_mode: :external)
  raw_connection = T011.pg_connection('new')

  start_mono = T011.mono
  deadline = start_mono + seconds
  enqueue_latencies = []
  raw_latencies = []
  failures = []
  enqueue_failures = 0
  raw_failures = 0
  sequence = 0
  next_tick = start_mono
  interval = 1.0 / rate

  while T011.mono < deadline
    sequence += 1

    enqueue_started = T011.mono
    begin
      T011::Jobs::LoadPingJob.set(queue: 't011_load').perform_later('seq' => sequence)
      enqueue_latencies << ((T011.mono - enqueue_started) * 1000.0)
    rescue StandardError => error
      enqueue_failures += 1
      failures << { 'channel' => 'goodjob-enqueue', 'seq' => sequence, 'error' => "#{error.class}: #{error.message}" }
    end

    raw_started = T011.mono
    begin
      raw_connection.exec_params(
        'INSERT INTO t011_load_health (latency_ms, tag) VALUES ($1, $2)',
        [((T011.mono - raw_started) * 1000.0).round(3), 'load-peer']
      )
      raw_latencies << ((T011.mono - raw_started) * 1000.0)
    rescue StandardError => error
      raw_failures += 1
      failures << { 'channel' => 'raw-insert', 'seq' => sequence, 'error' => "#{error.class}: #{error.message}" }
    end

    next_tick += interval
    sleep([next_tick - T011.mono, 0.0].max)
  end
  raw_connection.close

  stats = {
    run_id: T011::RUN_ID,
    role: 'independent-load-container',
    side: 'new',
    started_at: load_started_at,
    ended_at: Time.now.utc.iso8601(3),
    duration_s: seconds,
    target_rate_per_s: rate,
    enqueued: sequence,
    enqueue_failures: enqueue_failures,
    enqueue_latency_ms: T011.stats_for(enqueue_latencies),
    raw_writes: raw_latencies.length,
    raw_failures: raw_failures,
    raw_write_latency_ms: T011.stats_for(raw_latencies),
    sample_failures: failures.first(10)
  }
  T011.write_json_atomic(File.join(T011::RUN_DIR, 'load-stats.json'), stats)
  T011.event('load', 'done', enqueued: sequence,
             enqueue_p99: stats[:enqueue_latency_ms][:p99_ms], raw_p99: stats[:raw_write_latency_ms][:p99_ms],
             failures: enqueue_failures + raw_failures)
  puts JSON.generate({ load_done: true, enqueued: sequence, p99_ms: stats[:enqueue_latency_ms][:p99_ms] })
end

# Dedicated NEW-side GoodJob worker in the --peers 3 topology (peer 1).
def role_new_worker(options)
  seconds = (options[:values]['seconds'] || ENV['T011_NEW_WORKER_SECONDS'] ||
             (ENV['T011_TIMING'] == 'fast' ? '70' : '210')).to_f
  threads = (options[:values]['threads'] || ENV['T011_THREADS'] || '3').to_i
  queues = options[:values]['queues'] || '*'

  ready_barrier = T011.wait_for_file(File.join('coord', 'schema-ready.json'), timeout: 90)
  raise 'schema-ready barrier timed out for new-worker' unless ready_barrier

  ENV['T011_SIDE'] = 'new'
  ENV['T011_WORKER_TAG'] = 'new-primary'
  T011.dirs
  T011.boot_good_job!(side: 'new', options: { threads: threads, poll_interval: 1, queues: queues, shutdown_timeout: -1 })
  require_relative '../lib/business_jobs'

  GoodJob.on_thread_error = lambda do |error|
    T011.event('worker:new-primary', 'thread-error', error: "#{error.class}: #{error.message}",
               backtrace: error.backtrace.first(10))
    warn "[new-primary] THREAD_ERROR #{error.class}: #{error.message}"
  end if GoodJob.respond_to?(:on_thread_error=)

  capsule = GoodJob::Capsule.new(configuration: GoodJob.configuration)
  capsule.start
  rss_kb = File.readlines("/proc/#{Process.pid}/status").find { |line| line.start_with?('VmRSS:') }&.split&.[](1)
  ready = { tag: 'new-primary', side: 'new', pid: Process.pid, lock_id: capsule.process_id,
            rss_kb: rss_kb, queues: queues, threads: threads, started_at: Time.now.utc.iso8601(3) }
  T011.write_json_atomic(File.join(T011::COORD_DIR, 'new-primary.ready'), ready)
  T011.event('worker:new-primary', 'ready', pid: Process.pid, lock_id: capsule.process_id, rss_kb: rss_kb)
  puts "[new-worker] ready pid=#{Process.pid} lock=#{capsule.process_id} rss_kb=#{rss_kb}"

  stopping = false
  Signal.trap('TERM') do
    next if stopping

    stopping = true
    T011.event('worker:new-primary', 'sigterm')
    Thread.new { capsule.shutdown(timeout: -1) }
  end
  Signal.trap('INT') { Process.kill('TERM', Process.pid) }

  stop_file = File.join(T011::COORD_DIR, 'stop-new-worker')
  deadline = T011.mono + seconds
  last_heartbeat = 0.0
  loop do
    sleep 0.5
    now = T011.mono
    if now - last_heartbeat > 5
      last_heartbeat = now
      rss = File.readlines("/proc/#{Process.pid}/status").find { |line| line.start_with?('VmRSS:') }&.split&.[](1)
      T011.write_json_atomic(File.join(T011::COORD_DIR, 'new-worker-heartbeat.json'),
                             { at: Time.now.utc.iso8601(3), pid: Process.pid, rss_kb: rss,
                               schedulers: GoodJob::Scheduler.instances.map(&:stats) })
    end
    if File.file?(stop_file) || now > deadline
      T011.event('worker:new-primary', 'stop-requested', via: File.file?(stop_file) ? 'file' : 'lifetime')
      capsule.shutdown(timeout: -1)
      break
    end
    break if stopping && capsule.shutdown?
  end
  T011.write_json_atomic(File.join(T011::COORD_DIR, 'new-worker-stopped.json'),
                         { at: Time.now.utc.iso8601(3), pid: Process.pid,
                           schedulers: GoodJob::Scheduler.instances.map(&:stats),
                           shutdown: capsule.shutdown? })
  T011.event('worker:new-primary', 'stopped')
  puts '[new-worker] stopped'
  exit 0
end

def role_report(_options)
  verdict = T011::Report.build
  puts JSON.generate({
    overall_pass: verdict[:overall_pass],
    passed: verdict[:passed_checks],
    total: verdict[:total_checks],
    report: File.join(T011::RUN_DIR, 'REPORT.md')
  })
  exit(verdict[:overall_pass] ? 0 : 5)
end

# ---------------------------------------------------------------------------
# Full orchestration timeline
# ---------------------------------------------------------------------------

class T011::Orchestrator
  TIMING = if ENV['T011_TIMING'] == 'fast'
             { long: 6, inflight: 4, aborted: 4, dup_duration: 1, term_delay: 2.0, receipt_wait: 3.0,
               kill_delay: 2.5, dup_delay: 3.0, checkpoint1: 5.0, old_exit_deadline: 25.0,
               recover_result_timeout: 45, load_seconds: 20, load_rate: 10, drain_deadline: 25 }
           else
             { long: 18, inflight: 13, aborted: 12, dup_duration: 1, term_delay: 5.0, receipt_wait: 6.0,
               kill_delay: 6.0, dup_delay: 5.0, checkpoint1: 12.0, old_exit_deadline: 45.0,
               recover_result_timeout: 70, load_seconds: 90, load_rate: 15, drain_deadline: 45 }
           end

  def initialize
    @client_stop = false
    @seen_results = {}
    @children = []
  end

  def run
    T011.dirs
    T011.event('orchestrator', 'start', timing_profile: ENV['T011_TIMING'] || 'full',
               lab_peers: ENV['LAB_PEERS'], lab_peer: ENV['LAB_PEER'], run_id: T011::RUN_ID)

    @multi_peer = ENV['LAB_PEERS'].to_i >= 3
    @external_load = ENV['LAB_PEERS'].to_i >= 2
    run_schema_phase!
    start_client_watcher!
    @load_handle = start_load!
    @workers = start_workers!
    wait_for_external_new_worker! if @multi_peer
    enqueue_old!
    wait_for_claims!
    run_incident_window!
    run_recovery!
    wait_for_load!
    drain_new_pings!
    stop_external_new_worker! if @multi_peer
    stop_workers!
    final_snapshots!
    stop_client_watcher!
    verdict = T011::Report.build
    summary = {
      run_id: T011::RUN_ID, overall_pass: verdict[:overall_pass],
      passed_checks: verdict[:passed_checks], total_checks: verdict[:total_checks],
      run_dir: T011::RUN_DIR, report: File.join(T011::RUN_DIR, 'REPORT.md'),
      verdict: File.join(T011::RUN_DIR, 'verdict.json')
    }
    T011.write_json_atomic(File.join(T011::RUN_DIR, 'orchestrate-result.json'), summary)
    T011.event('orchestrator', 'done', overall_pass: verdict[:overall_pass],
               passed: verdict[:passed_checks], total: verdict[:total_checks])
    puts JSON.generate(summary)
    exit(verdict[:overall_pass] ? 0 : 4)
  rescue StandardError => error
    T011.event('orchestrator', 'fatal', error: "#{error.class}: #{error.message}",
               backtrace: error.backtrace.first(15))
    T011.write_json_atomic(File.join(T011::RUN_DIR, 'orchestrate-error.json'), {
      error: "#{error.class}: #{error.message}", backtrace: error.backtrace.first(30)
    })
    warn error.full_message
    exit 1
  end

  private

  def timing
    TIMING
  end

  def spawn(tag, *arguments, env_extra: {})
    handle = T011.spawn_role!(tag, *arguments, env_extra: env_extra)
    @children << handle
    handle
  end

  def run_child_sync(handle, timeout:, label:)
    status = T011.reap_blocking(handle[:pid], timeout: timeout, label: label)
    unless status.exitstatus.to_i.zero?
      raise "#{label} exited #{status.exitstatus}: #{T011.tail_log(handle[:log])}"
    end
    status
  end

  def run_schema_phase!
    handles = T011::SIDES.map { |side| spawn("schema-#{side}", 'schema', '--side', side) }
    handles.each do |handle|
      run_child_sync(handle, timeout: 90, label: handle[:tag])
    end
    T011.write_json_atomic(File.join(T011::COORD_DIR, 'schema-ready.json'),
                           { at: Time.now.utc.iso8601(3), sides: T011::SIDES })
    T011.event('orchestrator', 'schema-ready', sides: T011::SIDES)
  end

  def start_client_watcher!
    @client_thread = Thread.new do
      loop do
        break if @client_stop

        begin
          Dir.glob(File.join(T011::ART_DIR, 'results', '*.result.json')).each do |path|
            next if @seen_results[path]

            begin
              result = JSON.parse(File.read(path))
            rescue JSON::ParserError
              next
            end
            next unless result.is_a?(Hash) && result['business_key']

            @seen_results[path] = true
            receipt = {
              'received_at' => Time.now.utc.iso8601(3),
              'file' => path.sub(T011::RUN_DIR + '/', ''),
              'business_key' => result['business_key'],
              'side' => result['side'],
              'worker_tag' => result['worker_tag'],
              'finished_at' => result['finished_at'],
              'business_payload_sha256' => result['business_payload_sha256'],
              'product_sha256' => result['product']['sha256']
            }
            T011.append_jsonl(File.join(T011::CLIENT_DIR, 'inbox.jsonl'), receipt)
            update_client_ledger!(receipt)
            T011.event('client', 'result-received', business_key: receipt['business_key'],
                       side: receipt['side'], worker_tag: receipt['worker_tag'], file: receipt['file'])
          end
        rescue StandardError => error
          T011.event('client', 'watcher-error', error: "#{error.class}: #{error.message}",
                     backtrace: error.backtrace.first(6))
        end
        sleep 0.4
      end
    end
  end

  def update_client_ledger!(receipt)
    path = File.join(T011::CLIENT_DIR, 'ledger.json')
    ledger = T011.read_json(path) || { 'business_items' => {} }
    items = ledger['business_items']
    key = receipt['business_key']
    item = items[key] || { 'business_key' => key, 'deliveries' => [], 'authoritative' => nil }
    item['deliveries'] << receipt unless item['deliveries'].any? { |delivery| delivery['file'] == receipt['file'] }
    item['deliveries'].sort_by! { |delivery| delivery['received_at'].to_s }
    item['authoritative'] = item['deliveries'].first
    items[key] = item
    T011.write_json_atomic(path, ledger)
  end

  def stop_client_watcher!
    @client_stop = true
    @client_thread&.join(3)
  end

  def start_load!
    if @external_load
      T011.event('orchestrator', 'load-external-peer-expected', peers: ENV['LAB_PEERS'])
      { external: true }
    else
      spawn('load-new', 'load',
            env_extra: {
              'T011_LOAD_SECONDS' => timing[:load_seconds].to_s,
              'T011_LOAD_RATE' => timing[:load_rate].to_s
            })
    end
  end

  def start_workers!
    specs = [
      { tag: 'old-primary', side: 'old', args: %w[worker --side old --tag old-primary --queues t011-main --shutdown-timeout -1 --threads 3] },
      { tag: 'old-abort', side: 'old', args: %w[worker --side old --tag old-abort --queues t011-abort --shutdown-timeout 0 --threads 1] }
    ]
    unless @multi_peer
      specs << { tag: 'new-primary', side: 'new', args: %w[worker --side new --tag new-primary --queues '*' --shutdown-timeout -1 --threads 3] }
    end
    handles = specs.map { |spec| spawn(spec[:tag], *spec[:args]) }
    ready = {}
    handles.each do |handle|
      ready_data = T011.wait_for_ready(handle[:tag], timeout: 35)
      raise "worker #{handle[:tag]} not ready; log:\n#{T011.tail_log(handle[:log])}" unless ready_data

      ready[handle[:tag]] = ready_data
      T011.event('orchestrator', 'worker-ready', tag: handle[:tag], pid: handle[:pid], lock_id: ready_data['lock_id'])
    end
    handles.each_with_index do |handle, index|
      handle[:ready] = ready[specs[index][:tag]]
    end
    handles
  end

  def wait_for_external_new_worker!
    ready = T011.wait_for_ready('new-primary', timeout: 75)
    raise 'external new-primary peer did not become ready' unless ready

    @external_new_worker_ready = ready
    T011.event('orchestrator', 'external-new-worker-ready', pid: ready['pid'], lock_id: ready['lock_id'], rss_kb: ready['rss_kb'])
  end

  def stop_external_new_worker!
    stop_path = File.join(T011::COORD_DIR, 'stop-new-worker')
    T011.write_json_atomic(stop_path, { requested_at: Time.now.utc.iso8601(3) })
    stopped = T011.wait_for_file(File.join('coord', 'new-worker-stopped.json'), timeout: 75)
    T011.event('orchestrator', 'external-new-worker-stopped', seen: !stopped.nil?)
  end

  def enqueue_old!
    out = File.join(T011::COORD_DIR, 'enqueue-old.json')
    handle = spawn('enqueue-old', 'enqueue', '--side', 'old', '--out', out,
                   '--spec', "BIZ-HANDOFF-LONG:handoff_long:#{timing[:long]}:t011-main",
                   '--spec', "BIZ-INFLIGHT-002:inflight:#{timing[:inflight]}:t011-main",
                   '--spec', "BIZ-ABORTED-003:aborted:#{timing[:aborted]}:t011-abort")
    run_child_sync(handle, timeout: 70, label: 'enqueue-old')
    @enqueue_old = T011.read_json(out)
    raise 'enqueue-old produced no record' unless @enqueue_old&.dig('items')&.length == 3

    @abort_lock_id = @workers.find { |worker| worker[:tag] == 'old-abort' }[:ready]['lock_id']
    @old_primary_pid = @workers.find { |worker| worker[:tag] == 'old-primary' }[:pid]
    @old_abort_pid = @workers.find { |worker| worker[:tag] == 'old-abort' }[:pid]
    new_worker = @workers.find { |worker| worker[:tag] == 'new-primary' }
    @new_primary_pid = new_worker ? new_worker[:pid] : (@external_new_worker_ready&.dig('pid'))
    @t_enqueue = T011.mono
    T011.event('orchestrator', 'old-batch-enqueued', t_enqueue: @t_enqueue.round(3),
               items: @enqueue_old['items'].map { |item| item['business_key'] })
  end

  def wait_for_claims!
    deadline = T011.mono + 20
    while T011.mono < deadline
      claims = Dir.glob(File.join(T011::ART_DIR, 'claims', '*.claim.json')).length
      heartbeats = T011::BUSINESS_KEYS.all? { |key| File.file?(File.join(T011::ART_DIR, 'heartbeats', "#{key}.jsonl")) }
      return if claims >= 3 && heartbeats

      sleep 0.4
    end
    raise "claims not observed: #{Dir.glob(File.join(T011::ART_DIR, 'claims', '*.claim.json')).inspect}"
  end

  def run_incident_window!
    timing_profile = timing

    T011.sleep_until(@t_enqueue + 3.0)
    T011.snapshot!('old', 'checkpoint-a-pre-timeout')
    T011.snapshot!('new', 'checkpoint-a-pre-timeout')

    # Long handoff job exceeds the bounded background-exit wait: signal the old
    # primary (GoodJob's own drain timeout is -1 = wait for the active work).
    T011.sleep_until(@t_enqueue + timing_profile[:term_delay])
    Process.kill('TERM', @old_primary_pid)
    T011.event('orchestrator', 'old-primary-term-sent', pid: @old_primary_pid,
               t_offset: (T011.mono - @t_enqueue).round(3))

    # The genuinely aborted job lives on a dedicated worker that is SIGKILLed.
    T011.sleep_until(@t_enqueue + timing_profile[:kill_delay])
    Process.kill('KILL', @old_abort_pid)
    T011.reap_nonblock(@old_abort_pid)
    T011.event('orchestrator', 'abort-sigkill', business_key: 'BIZ-ABORTED-003',
               pid: @old_abort_pid, lock_id: @abort_lock_id,
               t_offset: (T011.mono - @t_enqueue).round(3))

    # Cutover path delivers the same business key into the NEW database.
    T011.sleep_until(@t_enqueue + timing_profile[:dup_delay])
    @enqueue_new_handle = spawn('enqueue-new', 'enqueue', '--side', 'new',
                                '--out', File.join(T011::COORD_DIR, 'enqueue-new.json'),
                                '--spec', "BIZ-HANDOFF-LONG:handoff_long:#{timing_profile[:dup_duration]}:t011-main")

    # The duty/on-call receipt: the bounded exit wait elapsed and the handover
    # is recorded as complete at the control plane. We capture the TRUE state
    # alongside the receipt instead of trusting the receipt alone.
    receipt_deadline = @t_enqueue + timing_profile[:term_delay] + timing_profile[:receipt_wait]
    T011.sleep_until(receipt_deadline)
    old_alive = T011.process_alive?(@old_primary_pid)
    running_rows = query_running_business_rows('old')
    receipt = {
      receipt_id: "duty-handoff-#{T011::RUN_ID}",
      issued_at: Time.now.utc.iso8601(3),
      window: 'pre-cutover-old-pg -> new-pg',
      signal: 'SIGTERM',
      exit_wait_seconds: timing_profile[:receipt_wait],
      handoff_receipt_issued: true,
      handoff_statement: '值班回执：旧后台退出等待超时，交棒流程显示已完成',
      old_primary_pid: @old_primary_pid,
      old_primary_alive_at_receipt: old_alive,
      observed_truth: {
        note: '退出等待到时不等于作业退出；GoodJob shutdown_timeout=-1 仍在等待长期执行完成',
        running_business_rows: running_rows
      }
    }
    T011.write_json_atomic(File.join(T011::COORD_DIR, 'duty-receipt.json'), receipt)
    T011.event('orchestrator', 'duty-receipt-issued', old_alive: old_alive, running: running_rows.length)

    T011.sleep_until(@t_enqueue + timing_profile[:checkpoint1])
    T011.snapshot!('old', 'checkpoint-1-window')
    T011.snapshot!('new', 'checkpoint-1-window')

    run_child_sync(@enqueue_new_handle, timeout: 60, label: 'enqueue-new')
    @enqueue_new = T011.read_json(File.join(T011::COORD_DIR, 'enqueue-new.json'))

    # Wait for the old primary to drain the long/inflight jobs and exit.
    old_exit_deadline = @t_enqueue + timing_profile[:old_exit_deadline]
    while T011.mono < old_exit_deadline
      result = T011.reap_nonblock(@old_primary_pid)
      if result
        T011.event('orchestrator', 'old-primary-exited', pid: @old_primary_pid,
                   exitstatus: result[1].exitstatus, t_offset: (T011.mono - @t_enqueue).round(3))
        break
      end
      sleep 0.5
    end
    if T011.process_alive?(@old_primary_pid)
      Process.kill('KILL', @old_primary_pid) rescue nil
      T011.event('orchestrator', 'old-primary-force-killed-after-deadline')
    end

    wait_for_result!('BIZ-HANDOFF-LONG', 'old', 'old-primary', timeout: 25)
    wait_for_result!('BIZ-INFLIGHT-002', 'old', 'old-primary', timeout: 25)

    T011.snapshot!('old', 'checkpoint-2-after-drain')
    T011.snapshot!('new', 'checkpoint-2-after-drain')
  end

  def run_recovery!
    recover_handle = spawn('recover-old', 'recover', '--side', 'old', '--dead-lock-id', @abort_lock_id)
    run_child_sync(recover_handle, timeout: 60, label: 'recover-old')
    recovery = T011.read_json(File.join(T011::COORD_DIR, 'recovery-reclaim.json'))
    T011.event('orchestrator', 'recovery-reclaimed', jobs: recovery&.dig('jobs_released'))

    recovery_worker = spawn('old-recovery', 'worker', '--side', 'old', '--tag', 'old-recovery',
                            '--queues', 't011-abort', '--shutdown-timeout', '-1', '--threads', '1')
    @recovery_handle = recovery_worker
    ready = T011.wait_for_ready('old-recovery', timeout: 35)
    raise "old-recovery not ready: #{T011.tail_log(recovery_worker[:log])}" unless ready

    wait_for_result!('BIZ-ABORTED-003', 'old', 'old-recovery', timeout: timing[:recover_result_timeout])
    T011.event('orchestrator', 'aborted-business-completed-by-recovery', pid: ready['pid'])
  end

  def wait_for_load!
    if @external_load
      path = T011.wait_for_file('load-stats.json', timeout: 150)
      raise 'external load peer did not produce load-stats.json' unless path

      T011.event('orchestrator', 'external-load-stats-seen')
    else
      handle = @load_handle
      status = T011.reap_blocking(handle[:pid], timeout: timing[:load_seconds] + 60, label: 'load-new')
      unless status.exitstatus.to_i.zero?
        raise "load-new exited #{status.exitstatus}: #{T011.tail_log(handle[:log])}"
      end
      raise 'load-stats missing' unless T011.read_json(File.join(T011::RUN_DIR, 'load-stats.json'))
    end
  end

  def drain_new_pings!
    connection = T011.pg_connection('new')
    deadline = T011.mono + timing[:drain_deadline]
    begin
      loop do
        row = connection.exec_params(
          "SELECT count(*) AS unfinished FROM good_jobs WHERE job_class = $1 AND finished_at IS NULL",
          ['T011::Jobs::LoadPingJob']
        ).first
        break if row['unfinished'].to_i.zero? || T011.mono > deadline

        sleep 0.5
      end
      count_row = connection.exec_params(
        'SELECT count(*) AS total, count(finished_at) AS finished FROM good_jobs WHERE job_class = $1',
        ['T011::Jobs::LoadPingJob']
      ).first
      T011.event('orchestrator', 'new-ping-drain', total: count_row['total'], finished: count_row['finished'])
    ensure
      connection.close
    end
  end

  def stop_workers!
    local_new_primary = @workers&.find { |worker| worker[:tag] == 'new-primary' }
    targets = []
    targets << { tag: 'new-primary', pid: local_new_primary[:pid] } if local_new_primary
    targets << { tag: 'old-recovery', pid: @recovery_handle&.dig(:pid) || T011.read_json(File.join(T011::COORD_DIR, 'old-recovery.ready'))&.dig('pid') }
    targets.each do |target|
      pid = target[:pid]
      next if pid.nil?

      begin
        Process.kill('TERM', pid)
      rescue Errno::ESRCH
        next
      end
      deadline = T011.mono + 30
      while T011.mono < deadline
        result = T011.reap_nonblock(pid)
        break if result
        break if !T011.process_alive?(pid)

        sleep 0.3
      end
      T011.reap_nonblock(pid)
      T011.event('orchestrator', 'worker-stopped', tag: target[:tag], pid: pid)
    end
  end

  def final_snapshots!
    T011.snapshot!('old', 'final')
    T011.snapshot!('new', 'final')
  end

  def wait_for_result!(business_key, side, worker_tag, timeout:)
    pattern = File.join(T011::ART_DIR, 'results', "#{business_key}.#{side}.#{worker_tag}.result.json")
    deadline = T011.mono + timeout
    while T011.mono < deadline
      return T011.read_json(pattern) if File.file?(pattern)
      sleep 0.4
    end
    raise "timed out waiting for result #{pattern}"
  end

  def query_running_business_rows(side)
    connection = T011.pg_connection(side)
    begin
      result = connection.exec(<<~SQL)
        SELECT id, active_job_id, job_class, locked_by_id, locked_at, created_at
        FROM good_jobs
        WHERE finished_at IS NULL
        ORDER BY created_at
      SQL
      result.map { |row| row.transform_values { |value| value.is_a?(String) && value.length > 60 ? value[0, 60] + '…' : value } }
    ensure
      connection.close
    end
  end
end

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

options = T011.parse_flags(ARGV,
                          value_flags: %w[side tag out phase seconds rate shutdown-timeout threads dead-lock-id run queues],
                          multi_flags: %w[spec])
command = options[:positional].first

ROLES = %w[smoke schema enqueue worker new-worker recover snapshot load report].freeze

if command.nil?
  peer_index = ENV['LAB_PEER'].to_i
  peer_count = ENV['LAB_PEERS'].to_i
  if peer_count >= 3 && peer_index == 1
    role_new_worker(options)
  elsif peer_count >= 3 && peer_index == 2
    options[:values]['wait-ready'] = true
    role_load(options)
  elsif peer_index == 1
    options[:values]['wait-ready'] = true
    role_load(options)
  else
    T011::Orchestrator.new.run
  end
elsif command == 'orchestrate'
  T011::Orchestrator.new.run
elsif ROLES.include?(command)
  send("role_#{command}", options)
else
  warn "unknown role: #{command}"
  exit 2
end
