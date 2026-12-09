#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end cutover drill for Redis::DeviceCatalog against TWO independent
# Redis instances.
#
# The drill reproduces the incident from FB-20261209-SS-T07: a device catalog
# lives in Redis, a Ruby indexer consumes keyspace notifications, and the
# catalog moves from an OLD instance to a second, independent NEW instance while
# both notification connections stay healthy and both Redis keep accepting
# independent producers. It then verifies the contracted observable state:
#
#   * every effective commit ends with exactly ONE local index change;
#   * lost notifications (a pub/sub gap) are recovered by reconciliation and
#     reported as the distinguishable state +gap_recovered+;
#   * mirrored/redelivered notifications are reported as +duplicate+ and never
#     add another index change;
#   * writes from healthy producers never fail;
#   * every normal index change is queryable in the local index within 500ms;
#   * the index authority hands over old -> new behind a catch-up barrier, and
#     independent writes still landing on the demoted old instance are
#     recorded as +non_authoritative+ without corrupting the index.
#
# Run inside the .feedback Linux laboratory (the worker injects the endpoints):
#
#   python3 .feedback/lab.py --seconds 240 -- \
#     ruby examples/device_catalog_cutover.rb
#
# Or against any two Redis endpoints for local development:
#
#   DC_OLD_HOST=127.0.0.1 DC_OLD_PORT=6379 \
#   DC_NEW_HOST=127.0.0.1 DC_NEW_PORT=6380 \
#     bash .feedback/ruby-env.sh examples/device_catalog_cutover.rb
#
# The script prints progress on stderr and a single DC_CUTOVER_VERDICT JSON line
# plus DC_CUTOVER_OK / DC_CUTOVER_FAILED on stdout; it exits non-zero when any
# acceptance check fails.

require "json"
require "redis"
require_relative "../lib/redis/device_catalog"

DC = Redis::DeviceCatalog
SLA_MS = 500

module DeviceCatalogDrill
  module_function

  def log(message)
    warn "[#{Time.now.strftime("%H:%M:%S.%L")}] #{message}"
  end

  def endpoint(side)
    upper = side.to_s.upcase
    host = ENV["LAB_#{upper}_HOST"] || ENV["DC_#{upper}_HOST"] || "127.0.0.1"
    default_port = side == :old ? 6379 : 6380
    port = Integer(ENV["LAB_#{upper}_PORT"] || ENV["DC_#{upper}_PORT"] || default_port)
    [host, port]
  end

  def redis_client(host, port)
    Redis.new(host: host, port: port, timeout: 5, connect_timeout: 5, reconnect_attempts: 2)
  end

  def wait_for_ping(client, name, deadline_s: 20)
    deadline = Time.now + deadline_s
    loop do
      begin
        return true if client.ping == "PONG"
      rescue StandardError
        raise if Time.now >= deadline

        sleep 0.2
      end
    end
  end
end

# Collects write successes/failures across all producer threads/clients.
class WriteStats
  def initialize
    @mutex = Mutex.new
    @success = 0
    @failures = []
    @by_side = Hash.new(0)
  end

  def record(side, ok, error = nil)
    @mutex.synchronize do
      if ok
        @success += 1
        @by_side[side.to_s] += 1
      else
        @failures << { side: side.to_s, error: "#{error.class}: #{error.message}" }
      end
    end
  end

  def success_count
    @mutex.synchronize { @success }
  end

  def failure_count
    @mutex.synchronize { @failures.length }
  end

  def failures
    @mutex.synchronize { @failures.dup }
  end

  def by_side
    @mutex.synchronize { @by_side.dup }
  end
end

# Runs the full scenario and evaluates the acceptance checks.
class CutoverDrill
  def initialize(quick: false, json_file: nil)
    @quick = quick
    @json_file = json_file
    @checks = []
    @stats = WriteStats.new
    @clients = []
    @query_threads = []
    @stop_queries = false
    @visibility_samples = []
    @effective_commits = []
    @stray_ids = []
    @version = 0
    @devices = Array.new(8) { |index| format("dev-%02d", index) }
    @prefix = ENV["DC_PREFIX"] || "dc_t07_#{Process.pid}_#{Time.now.to_i}"
  end

  def run
    start_time = Time.now
    DeviceCatalogDrill.log "drill start prefix=#{@prefix} quick=#{@quick}"

    old_host, old_port = DeviceCatalogDrill.endpoint(:old)
    new_host, new_port = DeviceCatalogDrill.endpoint(:new)
    DeviceCatalogDrill.log "old=#{old_host}:#{old_port} new=#{new_host}:#{new_port}"

    old_command_client = make_client(old_host, old_port)
    new_command_client = make_client(new_host, new_port)
    @clients << old_command_client << new_command_client
    DeviceCatalogDrill.wait_for_ping(old_command_client, "old")
    DeviceCatalogDrill.wait_for_ping(new_command_client, "new")
    check("both_redis_instances_reachable", true)

    # Dedicated producer clients (independent connections per workload role).
    @old_writer = DC::CatalogWriter.new(make_client(old_host, old_port), prefix: @prefix, tag: "old-producer")
    @new_writer = DC::CatalogWriter.new(make_client(new_host, new_port), prefix: @prefix, tag: "new-producer")
    @stray_writer = DC::CatalogWriter.new(make_client(old_host, old_port), prefix: @prefix, tag: "old-stray-producer")
    @clients.concat([@old_writer.redis, @new_writer.redis, @stray_writer.redis])

    # Source connections: each owns its notification manager + command client.
    @old_source = make_source("old", old_host, old_port, [0.5, 1, 2, 4, 8, 16, 30, 30])
    # A widened first backoff makes the injected pub/sub gap deterministic.
    @new_source = make_source("new", new_host, new_port, [1.2, 0.5, 1, 2, 4, 8, 16, 30])
    @clients << @old_source.command << @new_source.command

    @old_source.enable_notifications!("KEA")
    @new_source.enable_notifications!("KEA")

    @syncer = DC::CutoverSynchronizer.new(
      prefix: @prefix, authority: "old", reconcile_interval: 1.0,
      error_handler: ->(error) { DeviceCatalogDrill.log "background error: #{error.class}: #{error.message}" }
    )
    @syncer.start
    @syncer.add_source(@old_source)
    DeviceCatalogDrill.log "old source subscribed; authority=old"

    start_query_threads

    counts = phase_counts
    run_phase_a_old_only(counts[:a])

    # Bring the NEW notification connection up and wait for its subscription
    # acknowledgment BEFORE the snapshot reload, so the migration writes are
    # observed as mirror notifications on the second healthy connection.
    @syncer.add_source(@new_source)
    DeviceCatalogDrill.log "new source subscribed; overlap window open"

    migrate_old_to_new
    @syncer.reconcile_source("new", timeout: 20)
    drain_duplicates("migration")

    run_phase_b_dual_write(counts[:b])
    @syncer.barrier(timeout: 20)
    drain_duplicates("dual-write")

    handover = @syncer.handover!("new", timeout: 20)
    DeviceCatalogDrill.log "authority handover #{handover.from} -> #{handover.to} (#{handover.barrier_ms}ms)"
    check("handover_old_to_new", handover.from == "old" && handover.to == "new", handover.to_h)

    stray_thread = start_old_stray_producer(counts[:s])
    run_phase_c_new_live(counts[:c])
    run_phase_mirror_after_handover(counts[:m])
    # The fault phase runs last among measured phases so its gap-recovery
    # latency never enters the healthy 500ms freshness samples.
    gap_ids = run_phase_gap_loss(counts[:g])
    stray_thread.join(10)

    @stop_queries = true
    @query_threads.each { |thread| thread.join(5) }

    @syncer.reconcile_all(timeout: 20)
    sleep 0.3
    @syncer.barrier(timeout: 20)
    sleep 0.2
    report = @syncer.report
    evaluate(report, gap_ids, start_time)

    verdict = build_verdict(report, start_time)
    output_verdict(verdict)
    @syncer.close
    @clients.each { |client| client.close rescue nil }
    verdict[:ok] ? 0 : 1
  rescue StandardError => error
    DeviceCatalogDrill.log "DRILL ERROR #{error.class}: #{error.message}\n#{error.backtrace.first(12).join("\n")}"
    verdict = {
      ok: false, error: "#{error.class}: #{error.message}", prefix: @prefix,
      checks: @checks, write_failures: @stats.failures
    }
    output_verdict(verdict)
    @syncer&.close rescue nil
    @clients.each { |client| client.close rescue nil }
    1
  end

  private

  # Factory seams over the real Redis driver; offline verification subclasses
  # override these to inject in-memory doubles.
  def make_client(host, port)
    DeviceCatalogDrill.redis_client(host, port)
  end

  def make_source(name, host, port, reconnect_attempts)
    DC::Source.connect(name, host: host, port: port, prefix: @prefix,
                       reconnect_attempts: reconnect_attempts)
  end

  def phase_counts
    if @quick
      { a: 6, b: 8, c: 4, g: 2, m: 2, s: 3 }
    else
      { a: 24, b: 32, c: 16, g: 4, m: 4, s: 8 }
    end
  end

  # Monotonic version + deterministic device rotation for the scheduler stream.
  def next_commit(id:, state:)
    @version += 1
    device = @devices[(@version - 1) % @devices.size]
    @effective_commits << DC::Commit.new(
      id: id, device_id: device, version: @version, state: state,
      payload: { seq: @version, run: @prefix }, written_at: Time.now.to_f
    )
    @effective_commits.last
  end

  def safe_write(stats_side, writer, commit)
    writer.write(commit)
    @stats.record(stats_side, true)
    commit
  rescue StandardError => error
    @stats.record(stats_side, false, error)
    raise
  end

  def timed_visibility(commit)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    change = @syncer.wait_for_commit(commit.id, timeout: 5)
    elapsed_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round(2)
    @visibility_samples << elapsed_ms if change
    { change: change, visible_ms: elapsed_ms }
  end

  # Phase A: the initial catalog lives only on OLD; every commit must apply
  # through the live notification path with sub-500ms visibility.
  def run_phase_a_old_only(count)
    DeviceCatalogDrill.log "phase A: #{count} old-only commits"
    count.times do |index|
      commit = next_commit(id: format("A%03d", index + 1), state: "online-a#{index % 3}")
      safe_write("old", @old_writer, commit)
      result = timed_visibility(commit)
      raise "phase A commit #{commit.id} not visible" unless result[:change]
    end
  end

  # Smooth reload: copy every catalog key from OLD to the independent NEW
  # instance before its subscription carries the cutover stream.
  def migrate_old_to_new
    DeviceCatalogDrill.log "migration: copying catalog snapshot old -> new"
    migrated = 0
    old_scan = @old_source.command.scan_each(match: "#{@prefix}:*", count: 256).to_a
    new_client = make_client(*DeviceCatalogDrill.endpoint(:new))
    @clients << new_client
    old_scan.each do |key|
      raw = @old_source.command.get(key)
      next if raw.nil?

      new_client.set(key, raw)
      migrated += 1
    rescue StandardError => error
      @stats.record("migration", false, error)
    end
    DeviceCatalogDrill.log "migration copied #{migrated} keys"
    check("migration_copy_zero_failures", @stats.failure_count.zero?)
  end

  # Phase B: the same effective commits are dual-written to BOTH independent
  # Redis while both notification connections are healthy.
  def run_phase_b_dual_write(count)
    DeviceCatalogDrill.log "phase B: #{count} dual-written mirror commits"
    count.times do |index|
      commit = next_commit(id: format("B%03d", index + 1), state: "dual-b#{index % 4}")
      safe_write("old", @old_writer, commit)
      safe_write("new", @new_writer, commit)
      result = timed_visibility(commit)
      raise "phase B commit #{commit.id} not visible" unless result[:change]
    end
  end

  def drain_duplicates(label)
    @syncer.barrier(timeout: 20)
    report = @syncer.report
    DeviceCatalogDrill.log "#{label}: index_changes=#{report[:index_changes]} " \
                            "duplicate_notifications=#{report[:duplicate_notifications].length} " \
                            "outcomes=#{report[:outcome_counts].inspect}"
  end

  # Phase C: after the handover NEW is authoritative; normal live writes.
  def run_phase_c_new_live(count)
    DeviceCatalogDrill.log "phase C: #{count} new-authoritative live commits"
    count.times do |index|
      commit = next_commit(id: format("C%03d", index + 1), state: "live-c#{index % 3}")
      safe_write("new", @new_writer, commit)
      result = timed_visibility(commit)
      raise "phase C commit #{commit.id} not visible" unless result[:change]
      if result[:change].latency_ms && result[:change].latency_ms >= SLA_MS
        check("freshness_#{commit.id}", false, "latency #{result[:change].latency_ms}ms")
      end
    end
  end

  # Phase G: kill NEW's pub/sub connection and write during the reconnect gap;
  # the notifications are lost and reconciliation must recover the commits
  # with the distinguishable gap_recovered state.
  def run_phase_gap_loss(count)
    DeviceCatalogDrill.log "phase G: injecting pub/sub gap on new (#{count} commits)"
    @new_source.kill_pubsub_connections!
    gap_ids = []
    count.times do |index|
      commit = next_commit(id: format("G%02d", index + 1), state: "gap-g#{index}")
      safe_write("new", @new_writer, commit)
      gap_ids << commit.id
    end
    # Reconcile immediately (the command connection is unaffected by the
    # pub/sub kill); the applier recovers the gap commits deterministically.
    @syncer.reconcile_source("new", timeout: 20)
    gap_ids.each do |id|
      change = @syncer.wait_for_commit(id, timeout: 20)
      raise "gap commit #{id} never recovered" unless change
    end
    DeviceCatalogDrill.log "phase G recovered #{gap_ids.join(",")}"
    gap_ids
  end

  # Phase M: post-handover mirrors of NEW commits also written to OLD.
  def run_phase_mirror_after_handover(count)
    DeviceCatalogDrill.log "phase M: #{count} post-handover mirrors"
    count.times do |index|
      commit = next_commit(id: format("M%03d", index + 1), state: "mirror-m#{index % 2}")
      safe_write("new", @new_writer, commit)
      safe_write("old", @old_writer, commit)
      result = timed_visibility(commit)
      raise "phase M commit #{commit.id} not visible" unless result[:change]
    end
    @syncer.barrier(timeout: 20)
  end

  # Independent producer still writing the demoted OLD instance after handover.
  # These ids must be classified non_authoritative and never touch the index.
  def start_old_stray_producer(count)
    @stray_ids = count.times.map { |index| format("S%02d", index + 1) }
    Thread.new do
      @stray_ids.each_with_index do |id, index|
        commit = DC::Commit.new(
          id: id, device_id: format("stray-%02d", index % 3),
          version: 9000 + index + 1, state: "old-stray", written_at: Time.now.to_f
        )
        @stray_writer.write(commit)
        @stats.record("old-stray", true)
        sleep 0.05
      rescue StandardError => error
        @stats.record("old-stray", false, error)
      end
    end
  end

  def start_query_threads
    @query_stats = { queries: 0, errors: 0 }
    @query_stats_mutex = Mutex.new
    3.times do
      @query_threads << Thread.new do
        queries = 0
        errors = 0
        while !@stop_queries
          begin
            @syncer.index.get(@devices.sample)
            @syncer.index.size
            queries += 1
          rescue StandardError
            errors += 1
          end
          sleep 0.005
        end
        @query_stats_mutex.synchronize do
          @query_stats[:queries] += queries
          @query_stats[:errors] += errors
        end
      end
    end
  end

  def check(name, ok, detail = nil)
    @checks << { name: name, ok: !!ok, detail: detail.nil? ? nil : detail.to_s[0, 1200] }
    DeviceCatalogDrill.log "CHECK #{name}=#{ok ? "PASS" : "FAIL"}#{" (#{detail})" if detail && !ok}"
  end

  def evaluate(report, gap_ids, start_time)
    expected_ids = @effective_commits.map(&:id).sort
    change_ids = report[:changes].map { |change| change[:commit_id] }

    check("healthy_writes_zero_failures", @stats.failure_count.zero?, @stats.failures.first(5))
    check("write_count_positive", @stats.success_count >= expected_ids.size, @stats.by_side)

    check("exactly_one_index_change_per_effective_commit",
          change_ids.sort == expected_ids && report[:index_changes] == expected_ids.size,
          { index_changes: report[:index_changes], expected: expected_ids.size,
            missing: expected_ids - change_ids.sort, extra: change_ids.sort - expected_ids })

    stray_indexed = @stray_ids & change_ids
    check("demoted_old_stray_commits_never_indexed", stray_indexed.empty?, stray_indexed)
    check("stray_commits_distinguishable_non_authoritative",
          @stray_ids.sort == report[:non_authoritative].sort,
          { expected: @stray_ids, actual: report[:non_authoritative] })

    lost_ids = report[:lost_recovered].map { |entry| entry[:id] }
    check("lost_notifications_distinguishable_gap_recovered",
          gap_ids.all? { |id| lost_ids.include?(id) }, { gap: gap_ids, lost_recovered: lost_ids })

    duplicate_count = report[:outcome_counts]["duplicate"].to_i
    min_duplicates = phase_counts[:a] + phase_counts[:b]
    check("duplicate_notifications_distinguishable",
          duplicate_count >= min_duplicates && report[:duplicate_notifications].length == duplicate_count,
          { duplicate_outcomes: duplicate_count, events: report[:duplicate_notifications].length, min: min_duplicates })
    check("duplicate_events_carry_source_provenance",
          report[:duplicate_notifications].all? { |event| %w[old new].include?(event[:source]) })

    max_latency = report[:live_latency_ms][:max].to_f
    sample_max = @visibility_samples.max.to_f
    check("normal_change_queryable_within_500ms",
          max_latency < SLA_MS && sample_max < SLA_MS,
          { live_latency_ms: report[:live_latency_ms], visibility_sample_max_ms: sample_max.round(2),
            samples: @visibility_samples.length })

    check("authority_final_is_new", report[:authority] == "new", report[:authority])
    check("handover_recorded", report[:handovers].length == 1 &&
          report[:handovers].first[:from] == "old" && report[:handovers].first[:to] == "new",
          report[:handovers])

    query_stats = @query_stats || { queries: 0, errors: 0 }
    check("frontend_queries_thread_safe", query_stats[:errors] == 0 && query_stats[:queries] > 0, query_stats)

    # Queryable current state must equal the highest-version committed state
    # for every device in the scheduled stream.
    expected_current = {}
    @effective_commits.each do |commit|
      expected_current[commit.device_id] = commit unless
        expected_current[commit.device_id] && expected_current[commit.device_id].version > commit.version
    end
    mismatches = expected_current.filter_map do |device, commit|
      actual = @syncer.index.get(device)
      next if actual && actual.id == commit.id && actual.version == commit.version

      { device: device, expected: commit.id, actual: actual&.id }
    end
    check("index_current_state_matches_last_accepted_commit", mismatches.empty?, mismatches.first(5))

    states_present = %w[applied_live gap_recovered duplicate non_authoritative]
    states_ok = states_present.all? do |state|
      report[:commit_status].key?(state) || report[:outcome_counts].key?(state)
    end
    check("report_contains_all_distinguishable_states", states_ok,
          { commit_status: report[:commit_status], outcome_counts: report[:outcome_counts] })

    summary = report.except(:changes, :duplicate_notifications, :lost_recovered)
    DeviceCatalogDrill.log "summary #{JSON.generate(summary)[0, 2000]}"
    DeviceCatalogDrill.log "elapsed #{(Time.now - start_time).round(2)}s; checks=#{@checks.length}"
  end

  def build_verdict(report, start_time)
    {
      ok: @checks.all? { |check| check[:ok] },
      prefix: @prefix,
      elapsed_s: (Time.now - start_time).round(2),
      write_stats: { success: @stats.success_count, failures: @stats.failure_count, by_side: @stats.by_side,
                     failure_details: @stats.failures.first(10) },
      checks: @checks,
      report: report
    }
  end

  def output_verdict(verdict)
    json = JSON.generate(verdict)
    puts "DC_CUTOVER_VERDICT #{json}"
    puts verdict[:ok] ? "DC_CUTOVER_OK" : "DC_CUTOVER_FAILED"
    if @json_file
      File.write(@json_file, json)
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  quick = ARGV.include?("--quick")
  json_index = ARGV.index("--json-file")
  json_file = json_index ? ARGV[json_index + 1] : nil
  drill = CutoverDrill.new(quick: quick, json_file: json_file)
  exit(drill.run)
end
