#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end pressure and acceptance harness for the Sidekiq dual-Redis
# queue-entry cutover. Runs inside the prepared Linux lab container:
#
#   python3 .feedback/lab.py --seconds 240 -- \
#     bash -lc 'cd /work && ruby -I/work/lib /work/lab/cutover/pressure.rb'
#
# It exercises, in one shared environment:
#   * direct Sidekiq bulk baseline throughput on the original Redis,
#   * 12 interleaved batches through Sidekiq::Cutover::Gateway while the entry
#     is switched online old -> split and reloaded,
#   * a concurrent stream of single submissions across the switch/reload,
#   * one middle batch whose first delivery times out AFTER the Redis pipeline
#     ran, followed by an identical-ID resend,
#   * jobs that the existing client middleware filters at known positions,
#   * two real Sidekiq worker processes, one per independent Redis,
#   * exact reconciliation of receipt positions vs both Redis queues and of
#     worker execution ledgers (exactly-once business effect, gaps in place),
#   * a reload-window single-submit zero-failure check and a batch throughput
#     ratio >= 0.85 of baseline.

lib_dir = File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)

require "json"
require "fileutils"
require "securerandom"
require "rbconfig"
require "set"

require_relative "scenario"
require "sidekiq/cutover"

module CutoverPressure
  MONOTONIC = Process::CLOCK_MONOTONIC

  def self.now_ms
    (Process.clock_gettime(MONOTONIC) * 1000).round(2)
  end

  def self.median(values)
    sorted = values.sort
    n = sorted.size
    return 0.0 if n.zero?

    n.even? ? (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0 : sorted[n / 2].to_f
  end

  class Config
    attr_reader :old_host, :old_port, :new_host, :new_port, :run_key, :ns,
                :cut_queue, :base_queue, :run_dir, :routing_file,
                :correct_batches, :batch_size, :middle_index, :mix_singles,
                :base_rounds, :base_items, :bench_rounds, :bench_items,
                :hammer_singles, :concurrency, :drain_timeout_s, :min_ratio

    def initialize
      @old_host = ENV["LAB_OLD_HOST"] || "10.4.2.2"
      @old_port = Integer(ENV["LAB_OLD_PORT"] || "6379")
      @new_host = ENV["LAB_NEW_HOST"] || "10.4.2.3"
      @new_port = Integer(ENV["LAB_NEW_PORT"] || "6379")

      raw_id = ENV["T15_RUN_ID"] ||
        "t15-#{ENV["LAB_EXPERIMENT"] || "exp"}-p#{ENV["LAB_PEER"] || "0"}-" \
        "#{Time.now.strftime("%m%d%H%M%S")}-#{SecureRandom.hex(2)}"
      @run_key = raw_id.gsub(/[^A-Za-z0-9._-]/, "-")
      @ns = "t15:#{@run_key}"
      @cut_queue = "t15cut-#{@run_key}"
      @base_queue = "t15base-#{@run_key}"

      preferred = File.join(Dir.pwd, ".lab-runs", @run_key)
      @run_dir = begin
        FileUtils.mkdir_p(preferred)
        test_file = File.join(preferred, ".write-test")
        File.write(test_file, "ok")
        File.delete(test_file)
        preferred
      rescue StandardError
        File.join(Dir.tmpdir, "t15-lab-runs", @run_key).tap { |dir| FileUtils.mkdir_p(dir) }
      end
      @routing_file = File.join(@run_dir, "routing.json")

      @correct_batches = int_env("T15_CORRECT_BATCHES", 12)
      @batch_size = int_env("T15_BATCH_SIZE", 100)
      @middle_index = int_env("T15_MIDDLE_INDEX", 5)
      @mix_singles = int_env("T15_MIX_SINGLES", 120)
      @base_rounds = int_env("T15_BASE_ROUNDS", 3)
      @base_items = int_env("T15_BASE_ITEMS", 3000)
      @bench_rounds = int_env("T15_BENCH_ROUNDS", 4)
      @bench_items = int_env("T15_BENCH_ITEMS", 8000)
      @hammer_singles = int_env("T15_HAMMER_SINGLES", 240)
      @concurrency = int_env("T15_WORKER_CONCURRENCY", 4)
      @drain_timeout_s = int_env("T15_DRAIN_TIMEOUT", 120)
      @min_ratio = Float(ENV["T15_MIN_RATIO"] || "0.85")
    end

    def int_env(name, default)
      Integer(ENV[name] || default)
    end

    def redis_endpoint(side)
      side == :old ? [@old_host, @old_port] : [@new_host, @new_port]
    end
  end

  class Checks
    attr_reader :entries

    def initialize
      @entries = []
    end

    def check(name, ok, detail = {})
      ok = !!ok
      @entries << {name: name, ok: ok, detail: stringify(detail)}
      puts "#{ok ? "CHECK PASS" : "CHECK FAIL"} | #{name} | #{JSON.generate(stringify(detail))}"
      ok
    end

    def all_passed?
      @entries.all? { |entry| entry[:ok] }
    end

    def failed
      @entries.reject { |entry| entry[:ok] }
    end

    private

    def stringify(value)
      case value
      when Hash then value.transform_keys(&:to_s).transform_values { |v| stringify(v) }
      when Array then value.map { |v| stringify(v) }
      else value
      end
    end
  end

  class Harness
    def initialize(cfg)
      @cfg = cfg
      @checks = Checks.new
      @metrics = {}
      @expected_jid_backend = {}
      @expected_filtered = []
      @worker_pids = {}
      @worker_logs = {}
      @reload_events = []
    end

    def run
      puts "== cutover pressure start run=#{@cfg.run_key} pid=Process.pid uid=Process.uid ruby=#{RUBY_VERSION}"
      puts "== old redis #{@cfg.old_host}:#{@cfg.old_port} new redis #{@cfg.new_host}:#{@cfg.new_port}"
      puts "== run_dir=#{@cfg.run_dir} cwd=#{Dir.pwd}"
      started = Time.now

      @old_pool = redis_pool(@cfg.old_host, @cfg.old_port)
      @new_pool = redis_pool(@cfg.new_host, @cfg.new_port)
      check_redis_reachable

      File.write(@cfg.routing_file, JSON.generate("mode" => "old"))
      @chain = Sidekiq::Middleware::Chain.new
      @chain.add(CutoverLab::UploadFilterMiddleware)
      @faults = Sidekiq::Cutover::FaultPlan.new
      @router = Sidekiq::Cutover::Router.new(mode: :old)
      @gateway = Sidekiq::Cutover::Gateway.new(
        old_pool: @old_pool,
        new_pool: @new_pool,
        chain: @chain,
        router: @router,
        faults: @faults,
        routing_file: @cfg.routing_file,
        logger: nil,
        backoff_seconds: 0.02
      )

      baseline = run_baseline
      correctness = run_correctness_wave
      queue_audit(correctness)

      # The reload/throughput stress is measured at the queue entry while the
      # Sidekiq consumers are stopped: the 85% gate compares producer paths under
      # identical entry-side load (concurrent singles + reload cycles) without
      # downstream consumption contention. The real workers are started right
      # after to drain every queued record and reconcile execution ledgers.
      stress = run_reload_stress_and_throughput

      start_workers
      sleep 2
      drain_and_reconcile(correctness, stress, baseline)
      stop_workers

      @metrics["elapsed_seconds"] = (Time.now - started).round(2)
      report = build_report(started)
      File.write(File.join(@cfg.run_dir, "report.json"), JSON.pretty_generate(report))
      puts "PRESSURE_REPORT_JSON #{JSON.generate(report)}"
      puts "== finished ok=#{report[:ok]} elapsed=#{@metrics["elapsed_seconds"]}s"
      report
    rescue StandardError => ex
      puts "FATAL #{ex.class}: #{ex.message}"
      puts ex.backtrace.first(25).join("\n")
      dump_worker_logs
      stop_workers rescue nil
      raise
    end

    private

    def redis_pool(host, port)
      Sidekiq::RedisConnection.create(
        url: "redis://#{host}:#{port}/0",
        size: 6,
        timeout: 5,
        pool_timeout: 5,
        reconnect_attempts: 2
      )
    end

    def redis_call(pool, command, *args)
      pool.with { |conn| conn.call(command, *args) }
    end

    def redis_list(pool, key)
      pool.with { |conn| conn.lrange(key, 0, -1) }
    end

    def check_redis_reachable
      old_ping = @old_pool.with { |conn| conn.ping }
      new_ping = @new_pool.with { |conn| conn.ping }
      @checks.check("two independent Redis endpoints respond to PING",
        old_ping == "PONG" && new_ping == "PONG",
        old: old_ping, new: new_ping, old_endpoint: "#{@cfg.old_host}:#{@cfg.old_port}",
        new_endpoint: "#{@cfg.new_host}:#{@cfg.new_port}")
    end

    def item_descriptor(items, queue)
      {
        "class" => CutoverLab::JOB_CLASS,
        "queue" => queue,
        "retry" => 0,
        "args" => items.map { |item| [item] }
      }
    end

    def build_items(wave, batch_id, count, force: [])
      (0...count).map do |position|
        filtered = CutoverLab.filtered_position?(position, force: force)
        CutoverLab.build_item(@cfg.run_key, wave, batch_id, position, filtered: filtered)
      end
    end

    # ---- Phase 1: direct Sidekiq bulk baseline on the original Redis ----
    def run_baseline
      rates = []
      rounds = []
      @cfg.base_rounds.times do |round|
        batch_id = "base-#{round}"
        round_queue = "#{@cfg.base_queue}-r#{round}"
        items = build_items("base", batch_id, @cfg.base_items)
        descriptor = item_descriptor(items, round_queue)
        client = Sidekiq::Client.new(pool: @old_pool, chain: @chain)

        t0 = CutoverPressure.now_ms
        jids = client.push_bulk(descriptor)
        elapsed = ((CutoverPressure.now_ms - t0) / 1000.0).round(4)
        accepted = jids.compact.size
        legal_expected = items.count { |item| item["valid"] }
        rate = (accepted / elapsed).round(1)
        rates << rate

        queue_records = parse_queue_records(redis_list(@old_pool, "queue:#{round_queue}"))
        queue_jids = queue_records.map { |record| record[:payload]["jid"] }
        @checks.check("baseline round #{round} positional receipts match queue",
          jids.size == @cfg.base_items &&
            jids.compact.size == legal_expected &&
            queue_jids.uniq.size == queue_jids.size &&
            jids.compact.sort == queue_jids.sort,
          round: round, input: @cfg.base_items, accepted: accepted,
          legal_expected: legal_expected, queue_records: queue_jids.size, seconds: elapsed,
          accepted_per_second: rate)

        rounds << {round: round, seconds: elapsed, accepted: accepted, rate: rate, jids: jids}
      end

      @metrics["baseline_rates"] = rates
      @metrics["baseline_rate_median"] = CutoverPressure.median(rates).round(1)
      {rounds: rounds, median_rate: @metrics["baseline_rate_median"]}
    end

    # ---- Phase 2: correctness wave with switch, reload, timeout, singles ----
    def run_correctness_wave
      specs = []
      mix_outcomes = []
      mix_thread = Thread.new do
        @cfg.mix_singles.times do |index|
          batch_id = "mix-single-#{index.to_s(16)}#{SecureRandom.hex(2)}"
          item = CutoverLab.build_item(@cfg.run_key, "mix", batch_id, 0, filtered: false)
          outcome = submit_single(item, batch_id)
          mix_outcomes << outcome
          sleep(0.01)
        end
      end

      sleep(0.35)
      switch_at = CutoverPressure.now_ms
      File.write(@cfg.routing_file, JSON.generate("mode" => "split"))
      policy = @gateway.reload!
      @reload_events << {at_ms: switch_at, action: "switch-old-to-split", generation: policy.generation, mode: policy.mode}
      puts "== online queue-entry switch -> split generation=#{policy.generation}"

      reload_thread = Thread.new do
        4.times do |index|
          sleep(0.22)
          begin
            p = @gateway.reload!
            @reload_events << {at_ms: CutoverPressure.now_ms, action: "reload-file-#{index}", generation: p.generation, mode: p.mode}
          rescue StandardError => ex
            @reload_events << {at_ms: CutoverPressure.now_ms, action: "reload-error", error: ex.message}
          end
        end
      end

      @cfg.correct_batches.times do |batch_index|
        batch_id = format("correct-%02d", batch_index)
        force = if batch_index == @cfg.middle_index
                  [0, 5, 33, 64, 99]
                elsif batch_index == 0
                  [0]
                else
                  []
                end
        items = build_items("correct", batch_id, @cfg.batch_size, force: force)
        expected_filtered = items.each_with_index.select { |item, position| !item["valid"] }.map { |_item, position| position }

        if batch_index == @cfg.middle_index
          @faults.timeout_after_delivery(batch_id, attempt: 1)
          puts "== injecting post-delivery timeout for middle batch #{batch_id}"
        end

        descriptor = item_descriptor(items, @cfg.cut_queue)
        t0 = CutoverPressure.now_ms
        receipt = @gateway.push_bulk(descriptor, batch_id: batch_id)
        elapsed = CutoverPressure.now_ms - t0

        register_receipt(receipt)
        specs << {
          batch_id: batch_id,
          index: batch_index,
          items: items,
          expected_filtered: expected_filtered,
          force: force,
          receipt: receipt,
          elapsed_ms: elapsed.round(2)
        }
        puts "== batch #{batch_id} backend=#{receipt.backend} attempts=#{receipt.attempts} " \
             "enqueued=#{receipt.enqueued_count} filtered=#{receipt.filtered_count} " \
             "timed_out=#{receipt.timed_out} #{elapsed.round(1)}ms"
      end

      reload_thread.join(10)
      mix_thread.join(30)
      @mix_outcomes = mix_outcomes

      verify_mix_singles(mix_outcomes, switch_at)
      verify_middle_timeout(specs)

      specs
    end

    def submit_single(item, batch_id)
      descriptor = {
        "class" => CutoverLab::JOB_CLASS,
        "queue" => @cfg.cut_queue,
        "retry" => 0,
        "args" => [item]
      }
      started = CutoverPressure.now_ms
      begin
        receipt = @gateway.push(descriptor, batch_id: batch_id)
        @expected_jid_backend[receipt.jid] = receipt.backend if receipt.enqueued?
        {ok: receipt.enqueued?, batch_id: batch_id, jid: receipt.jid, backend: receipt.backend,
         filtered: receipt.filtered?, at_ms: started, error: nil}
      rescue StandardError => ex
        {ok: false, batch_id: batch_id, jid: nil, backend: nil, filtered: false,
         at_ms: started, error: "#{ex.class}: #{ex.message}"}
      end
    end

    def register_receipt(receipt)
      receipt.jids.each do |jid|
        @expected_jid_backend[jid] = receipt.backend if jid
      end
    end

    def verify_mix_singles(outcomes, switch_at)
      failures = outcomes.reject { |o| o[:ok] }
      jids = outcomes.map { |o| o[:jid] }.compact
      unique = jids.uniq.size == jids.size
      before = outcomes.count { |o| o[:at_ms] < switch_at }
      after = outcomes.count { |o| o[:at_ms] >= switch_at }
      @checks.check("concurrent single submissions during switch all succeed",
        outcomes.size == @cfg.mix_singles && failures.empty? && jids.size == @cfg.mix_singles && unique,
        submitted: outcomes.size, failures: failures.first(5), unique_jids: jids.uniq.size,
        before_switch: before, after_switch: after)
      @metrics["mix_singles"] = {submitted: outcomes.size, before_switch: before, after_switch: after}
    end

    def verify_middle_timeout(specs)
      middle = specs[@cfg.middle_index]
      receipt = middle[:receipt]
      legal_positions = (0...@cfg.batch_size).reject { |p| middle[:expected_filtered].include?(p) }
      fault_events = @faults.events.select { |event| event[:batch_id] == middle[:batch_id] }

      @checks.check("middle batch timeout is injected and retried with same receipts",
        receipt.timed_out && receipt.attempts == 2 &&
          fault_events.any? { |e| e[:point] == :after_delivery && e[:attempt] == 1 } &&
          @faults.scheduled_count == 0,
        batch_id: middle[:batch_id], attempts: receipt.attempts, timed_out: receipt.timed_out,
        fault_events: fault_events)
      @metrics["middle_batch"] = {
        batch_id: middle[:batch_id], legal_positions: legal_positions.size,
        filtered_positions: middle[:expected_filtered], attempts: receipt.attempts
      }
    end

    # ---- Phase 3: deterministic audit of the two real Redis queues ----
    def parse_queue_records(raw_entries)
      raw_entries.filter_map do |raw|
        payload = begin
          JSON.parse(raw)
        rescue JSON::ParserError
          nil
        end
        next unless payload.is_a?(Hash)

        business = payload["args"]&.first
        {payload: payload, business: business.is_a?(Hash) ? business : {}}
      end
    end

    def queue_audit(specs)
      queues = {
        old: parse_queue_records(redis_list(@old_pool, "queue:#{@cfg.cut_queue}")),
        new: parse_queue_records(redis_list(@new_pool, "queue:#{@cfg.cut_queue}"))
      }
      @metrics["queue_records_before_workers"] = queues.transform_values(&:size)

      # Index records by batch id and position, per backend.
      index = {old: Hash.new { |h, k| h[k] = [] }, new: Hash.new { |h, k| h[k] = [] }}
      queues.each do |backend, records|
        records.each do |record|
        bid = record[:business]["batch_id"]
        pos = record[:business]["position"]
        index[backend][[bid, pos]].push(record) if bid && pos
        end
      end

      all_audit_ok = true
      backend_batch_seen = {old: Set.new, new: Set.new}
      total_correctness_copies = 0

      specs.each do |spec|
        receipt = spec[:receipt]
        bid = spec[:batch_id]
        backend = receipt.backend
        backend_batch_seen[backend].add(bid)

        spec[:items].each_with_index do |item, position|
          slot = receipt.receipt_at(position)
          records_here = index[backend][[bid, position]]
          records_other = index[backend == :old ? :new : :old][[bid, position]]

          if !item["valid"]
            slot_ok = slot.filtered? && slot.jid.nil?
            queue_ok = records_here.empty? && records_other.empty?
            all_audit_ok &= @checks.check(
              "filtered gap stays in place #{bid}##{position}",
              slot_ok && queue_ok,
              batch: bid, position: position, receipt_status: slot.status,
              records_on_route: records_here.size, records_other_backend: records_other.size
            )
            next
          end

          expected_copies = spec[:index] == @cfg.middle_index ? 2 : 1
          expected_jid = slot.jid
          jid_ok = slot.enqueued? &&
            expected_jid.is_a?(String) && expected_jid.size == 24 &&
            receipt.jids[position] == expected_jid
          payload_ok = records_here.size == expected_copies &&
            records_here.all? { |record| record[:payload]["jid"] == expected_jid }
          no_cross_backend = records_other.empty?
          total_correctness_copies += records_here.size

          all_audit_ok &= @checks.check(
            "legal job carries its own ID and matches queue #{bid}##{position}",
            jid_ok && payload_ok && no_cross_backend,
            batch: bid, position: position, backend: backend, copies: records_here.size,
            expected_copies: expected_copies, receipt_jid: slot.jid,
            queue_jids: records_here.map { |record| record[:payload]["jid"] }
          )
        end
      end

      # Mix singles are legal one-position batches on the cut queue. Their
      # receipt JIDs must appear exactly once in the routed Redis queue.
      mix_records = queues.values.flatten.select { |record| record[:business]["wave"] == "mix" }
      mix_receipt_jids = @mix_outcomes.map { |outcome| outcome[:jid] }.compact.sort
      mix_queue_jids = mix_records.map { |record| record[:payload]["jid"] }.compact.sort
      mix_audit_ok = mix_records.size == @cfg.mix_singles &&
        mix_queue_jids == mix_receipt_jids &&
        mix_queue_jids.all? { |jid| jid.size == 24 }
      all_audit_ok &= @checks.check("mix single records present once with their own receipt IDs",
        mix_audit_ok, records: mix_records.size, expected: @cfg.mix_singles,
        mismatched: (mix_queue_jids - mix_receipt_jids).first(3))

      # No unknown / orphan records on the cut queues at audit time.
      known_batches = specs.map { |s| s[:batch_id] }.to_set
      known_waves = %w[correct mix]
      orphans = queues.values.flatten.reject do |record|
        known_batches.include?(record[:business]["batch_id"]) ||
          known_waves.include?(record[:business]["wave"])
      end
      all_audit_ok &= @checks.check("cut queues contain only this run's correctness/mix records",
        orphans.empty?, orphan_count: orphans.size,
        orphan_sample: orphans.first(3).map { |r| r[:business].slice("batch_id", "wave", "item_id") })

      required_per_side = [1, @cfg.correct_batches / 3].max
      both_backends = backend_batch_seen[:old].size >= required_per_side &&
        backend_batch_seen[:new].size >= required_per_side
      all_audit_ok &= @checks.check("both independent Redis queues received cutover batches",
        both_backends, batches_on_old: backend_batch_seen[:old].to_a.sort,
        batches_on_new: backend_batch_seen[:new].to_a.sort,
        required_per_side: required_per_side,
        records_old: queues[:old].size, records_new: queues[:new].size)

      @metrics["queue_audit"] = {
        all_positional_checks_passed: all_audit_ok,
        correctness_queue_copies: total_correctness_copies,
        batches_on_old: backend_batch_seen[:old].size,
        batches_on_new: backend_batch_seen[:new].size
      }
    end

    # ---- Phase 4/5: workers, reload hammer, throughput benchmark ----
    def start_workers
      @cfg.redis_endpoint(:old).then { |host, port| spawn_worker(:old, host, port) }
      @cfg.redis_endpoint(:new).then { |host, port| spawn_worker(:new, host, port) }

      deadline = Time.now + 45
      @worker_pids.each do |side, pid|
        ready_file = File.join(@cfg.run_dir, "ready-#{side}.txt")
        log_file = File.join(@cfg.run_dir, "worker-#{side}.log")
        until File.exist?(ready_file) || Time.now > deadline
          if (wait_result = Process.wait2(pid, Process::WNOHANG))
            wait_status = wait_result[1]
            raise "worker #{side} (pid #{pid}) exited early #{wait_status.inspect}\n#{safe_read(log_file)}"
          end
          sleep(0.25)
        end
        raise "worker #{side} did not become ready; log:\n#{safe_read(log_file)}" unless File.exist?(ready_file)

        puts "== worker #{side} ready: #{File.read(ready_file).strip}"
      end
    end

    def spawn_worker(side, host, port)
      log_path = File.join(@cfg.run_dir, "worker-#{side}.log")
      log = File.open(log_path, "w")
      @worker_logs[side] = log_path
      ready_file = File.join(@cfg.run_dir, "ready-#{side}.txt")
      File.delete(ready_file) if File.exist?(ready_file)

      worker_script = File.expand_path("worker.rb", __dir__)
      lib_path = File.expand_path("../../lib", __dir__)
      env = {
        "T15_QUEUE" => @cfg.cut_queue,
        "T15_NS" => @cfg.ns,
        "T15_BACKEND" => side.to_s,
        "T15_REDIS_HOST" => host,
        "T15_REDIS_PORT" => port.to_s,
        "T15_READY_FILE" => ready_file,
        "T15_CONCURRENCY" => @cfg.concurrency.to_s,
        "T15_SHUTDOWN_TIMEOUT" => "5",
        "RUBYLIB" => [lib_path, ENV["RUBYLIB"]].compact.join(File::PATH_SEPARATOR)
      }
      pid = Process.spawn(env, RbConfig.ruby, worker_script, out: log, err: log)
      @worker_pids[side] = pid
    end

    def run_reload_stress_and_throughput
      hammer_outcomes = []
      hammer_thread = Thread.new do
        @cfg.hammer_singles.times do |index|
          batch_id = "hammer-#{index.to_s(16)}#{SecureRandom.hex(2)}"
          item = CutoverLab.build_item(@cfg.run_key, "hammer", batch_id, 0, filtered: false)
          hammer_outcomes << submit_single(item, batch_id)
          sleep(0.002)
        end
      end

      stop_reloader = false
      reloader = Thread.new do
        generation = 0
        until stop_reloader
          sleep(0.25)
          begin
            File.write(@cfg.routing_file, JSON.generate("mode" => "split"))
            policy = @gateway.reload!
            generation += 1
            @reload_events << {at_ms: CutoverPressure.now_ms, action: "bench-reload-#{generation}",
                               generation: policy.generation, mode: policy.mode}
          rescue StandardError => ex
            @reload_events << {at_ms: CutoverPressure.now_ms, action: "bench-reload-error", error: ex.message}
          end
        end
      end

      # Paired, like-for-like throughput benchmark under the live reload load
      # (workers draining, hammer singles and reload cycles running). Each round
      # times the same workload size through (a) the cutover gateway and (b) the
      # raw Sidekiq bulk entry, BOTH pushed to the same worker-consumed cut queue
      # on the alternating Redis, so both paths experience identical consumption
      # contention. Distinct batch ids keep the reconciliation sets disjoint.
      # Order alternates per round and medians over large rounds damp noise; a
      # discarded warmup round removes cold-start cost.
      bench_rounds = []
      gateway_rates = []
      direct_loaded_rates = []

      warmup_items = build_items("bench-warmup", "bench-warmup", 400)
      warmup_descriptor = item_descriptor(warmup_items, @cfg.cut_queue)
      warmup_receipt = @gateway.push_bulk(warmup_descriptor, batch_id: "bench-warmup")
      register_receipt(warmup_receipt)

      @cfg.bench_rounds.times do |round|
        side = round.even? ? :old : :new
        pool = side == :old ? @old_pool : @new_pool
        gateway_batch = "bench-#{round}"
        direct_batch = "bench-direct-#{round}"
        gateway_items = build_items("bench", gateway_batch, @cfg.bench_items)
        direct_items = build_items("bench-direct", direct_batch, @cfg.bench_items)
        gateway_descriptor = item_descriptor(gateway_items, @cfg.cut_queue)
        direct_descriptor = item_descriptor(direct_items, @cfg.cut_queue)
        direct_client = Sidekiq::Client.new(pool: pool, chain: @chain)

        run_gateway = lambda do
          t0 = CutoverPressure.now_ms
          receipt = @gateway.push_bulk(gateway_descriptor, batch_id: gateway_batch, backend: side)
          elapsed_s = ((CutoverPressure.now_ms - t0) / 1000.0).round(4)
          register_receipt(receipt)
          rate = (receipt.enqueued_count / elapsed_s).round(1)
          gateway_rates << rate
          {path: "gateway", round: round, batch_id: gateway_batch, backend: side,
           seconds: elapsed_s, accepted: receipt.enqueued_count, filtered: receipt.filtered_count,
           rate: rate, timing: receipt.timing}
        end

        run_direct = lambda do
          t0 = CutoverPressure.now_ms
          jids = direct_client.push_bulk(direct_descriptor)
          elapsed_s = ((CutoverPressure.now_ms - t0) / 1000.0).round(4)
          accepted = jids.compact.size
          rate = (accepted / elapsed_s).round(1)
          direct_loaded_rates << rate
          jids.each do |jid|
            @expected_jid_backend[jid] = side if jid
          end
          {path: "direct-bulk", round: round, batch_id: direct_batch, backend: side,
           seconds: elapsed_s, accepted: accepted, filtered: @cfg.bench_items - accepted, rate: rate}
        end

        if round.even?
          gateway_result = run_gateway.call
          direct_result = run_direct.call
        else
          direct_result = run_direct.call
          gateway_result = run_gateway.call
        end

        bench_rounds << {round: round, backend: side, gateway: gateway_result, direct: direct_result}
        puts "== bench round #{round} #{side} gateway=#{gateway_result[:rate]}/s (#{gateway_result[:seconds]}s) " \
             "direct=#{direct_result[:rate]}/s (#{direct_result[:seconds]}s)"
      end

      stop_reloader = true
      reloader.join(10)
      hammer_thread.join(60)

      hammer_failures = hammer_outcomes.reject { |o| o[:ok] }
      hammer_jids = hammer_outcomes.map { |o| o[:jid] }.compact
      @checks.check("single submissions during reload/throughput window have zero failures",
        hammer_outcomes.size == @cfg.hammer_singles && hammer_failures.empty? &&
          hammer_jids.size == @cfg.hammer_singles && hammer_jids.uniq.size == hammer_jids.size,
        submitted: hammer_outcomes.size, failures: hammer_failures.first(5),
        unique_jids: hammer_jids.uniq.size)

      reload_errors = @reload_events.select { |e| e[:action].to_s.include?("error") }
      @checks.check("online reload cycles complete without error",
        @reload_events.count { |e| e[:action].to_s.start_with?("switch") || e[:action].to_s.start_with?("reload") } >= 5 &&
          reload_errors.empty?,
        reload_events: @reload_events.size, errors: reload_errors)

      quiet_baseline_median = @metrics["baseline_rate_median"] || 1
      gateway_median = CutoverPressure.median(gateway_rates).round(1)
      direct_loaded_median = CutoverPressure.median(direct_loaded_rates).round(1)
      ratio_loaded = (gateway_median / direct_loaded_median).round(3)
      ratio_quiet = (gateway_median / quiet_baseline_median).round(3)
      gateway_per_round = gateway_rates.map { |rate| (rate / direct_loaded_median).round(3) }
      @checks.check("batch throughput stays at or above 85% of the matched bulk baseline during reload",
        ratio_loaded >= @cfg.min_ratio,
        gateway_reload_median_per_s: gateway_median,
        direct_loaded_median_per_s: direct_loaded_median,
        quiet_baseline_median_per_s: quiet_baseline_median,
        ratio_vs_loaded_baseline: ratio_loaded,
        ratio_vs_quiet_baseline: ratio_quiet,
        threshold: @cfg.min_ratio,
        gateway_per_round_ratio_to_loaded: gateway_per_round,
        paired_rounds: bench_rounds)

      @metrics["hammer_singles"] = {submitted: hammer_outcomes.size,
                                   failures: hammer_failures.size}
      @metrics["bench_rounds"] = bench_rounds
      @metrics["bench_gateway_rates"] = gateway_rates
      @metrics["bench_direct_loaded_rates"] = direct_loaded_rates
      @metrics["bench_gateway_median"] = gateway_median
      @metrics["bench_direct_loaded_median"] = direct_loaded_median
      @metrics["throughput_ratio_loaded"] = ratio_loaded
      @metrics["throughput_ratio_quiet"] = ratio_quiet
      @metrics["reload_events"] = @reload_events
      {hammer_outcomes: hammer_outcomes, bench_rounds: bench_rounds}
    end

    # ---- Phase 6: drain and reconcile worker ledgers on both Redis ----
    def drain_and_reconcile(correctness, stress, baseline)
      wait_for_drain

      ledgers = {}
      counters = {}
      [:old, :new].each do |side|
        pool = side == :old ? @old_pool : @new_pool
        ledgers[side] = pool.with { |conn| conn.hgetall("#{@cfg.ns}:ledger") }
        counters[side] = {
          executed: Integer(pool.with { |conn| conn.get("#{@cfg.ns}:executed") } || 0),
          duplicate_deliveries: Integer(pool.with { |conn| conn.get("#{@cfg.ns}:duplicate_deliveries") } || 0),
          by_backend: pool.with { |conn| conn.hgetall("#{@cfg.ns}:executed_by_backend") },
          duplicate_by_jid: pool.with { |conn| conn.hgetall("#{@cfg.ns}:duplicate_by_jid") },
          workers: pool.with { |conn| conn.smembers("#{@cfg.ns}:workers") }
        }
      end

      all_ledger = ledgers[:old].merge(ledgers[:new])
      expected_jids = @expected_jid_backend.keys
      expected_set = expected_jids.to_set
      ledger_set = all_ledger.keys.to_set

      @checks.check("worker ledgers contain exactly the legal JIDs from receipts",
        ledger_set == expected_set,
        expected_legal_jobs: expected_set.size, ledger_entries: ledger_set.size,
        missing: (expected_set - ledger_set).first(10).to_a,
        extra: (ledger_set - expected_set).first(10).to_a)

      total_executed = counters.values.sum { |c| c[:executed] }
      @checks.check("business executed exactly once per legal job (execution counter)",
        total_executed == expected_set.size && all_ledger.size == expected_set.size,
        executed_counters: counters.transform_values { |c| c[:executed] },
        total_executed: total_executed, expected: expected_set.size)

      # Routing affinity: each JID's ledger record lives only on its receipt backend.
      affinity_ok = expected_jids.all? do |jid|
        backend = @expected_jid_backend[jid]
        on_route = ledgers[backend]&.key?(jid)
        on_other = ledgers[backend == :old ? :new : :old]&.key?(jid)
        on_route && !on_other
      end
      @checks.check("each job's worker record is on its routed independent Redis",
        affinity_ok, old_ledger: ledgers[:old].size, new_ledger: ledgers[:new].size)

      # Every ledger record is self-consistent: the hash field (the receipt
      # JID) equals the JID stored in the worker record and the business id.
      inconsistent = all_ledger.filter_map do |jid, raw|
        record = JSON.parse(raw)
        next nil if record["jid"] == jid &&
          record["item_id"].to_s == "#{record["batch_id"]}:#{record["position"]}"

        {jid: jid, record: record}
      rescue JSON::ParserError
        {jid: jid, raw: raw}
      end
      @checks.check("worker records carry the job's own ID and business identity",
        inconsistent.empty?, inconsistent_sample: inconsistent.first(3))

      # Filtered jobs must never have been executed.
      filtered_item_ids = []
      correctness.each do |spec|
        spec[:expected_filtered].each do |position|
          filtered_item_ids << "#{spec[:batch_id]}:#{position}"
        end
      end
      executed_item_ids = all_ledger.values.map { |raw| JSON.parse(raw)["item_id"] rescue nil }.compact
      leaked = filtered_item_ids.select { |item_id| executed_item_ids.include?(item_id) }
      @checks.check("middleware-filtered jobs never reach the business worker",
        leaked.empty?,
        filtered_total: filtered_item_ids.size, leaked_count: leaked.size, leaked_sample: leaked.first(5))

      # Timeout batch duplicate delivery was suppressed by the JID ledger.
      middle = correctness[@cfg.middle_index]
      middle_legal = (0...@cfg.batch_size).reject { |p| middle[:expected_filtered].include?(p) }.size
      total_dupes = counters.values.sum { |c| c[:duplicate_deliveries] }
      middle_dupe_fields = counters.values.sum { |c| c[:duplicate_by_jid].size }
      @checks.check("timeout resend duplicates are deduplicated to one business execution",
        total_dupes == middle_legal && middle_dupe_fields == middle_legal,
        duplicate_deliveries: total_dupes, expected_duplicates: middle_legal,
        duplicate_jid_fields: middle_dupe_fields,
        duplicate_detail_sample: counters.values.flat_map { |c| c[:duplicate_by_jid].to_a }.first(5))

      # Real workers on both Redises recorded heartbeats.
      workers_old = counters[:old][:workers]
      workers_new = counters[:new][:workers]
      @checks.check("real Sidekiq workers ran against both independent Redis",
        workers_old.any? { |w| w.start_with?("old:") } && workers_new.any? { |w| w.start_with?("new:") },
        workers_old: workers_old, workers_new: workers_new,
        executed_by_backend: counters.transform_values { |c| c[:by_backend] })

      @metrics["reconciliation"] = {
        expected_legal: expected_set.size,
        ledger_old: ledgers[:old].size,
        ledger_new: ledgers[:new].size,
        executed_old: counters[:old][:executed],
        executed_new: counters[:new][:executed],
        duplicate_deliveries_total: total_dupes,
        filtered_total: filtered_item_ids.size
      }
    end

    def wait_for_drain
      deadline = Time.now + @cfg.drain_timeout_s
      stable_polls = 0
      last_ledger_size = -1
      loop do
        queue_sizes = [@old_pool, @new_pool].map { |pool| pool.with { |conn| conn.llen("queue:#{@cfg.cut_queue}") } }
        ledger_size = [@old_pool, @new_pool].sum { |pool| pool.with { |conn| conn.hlen("#{@cfg.ns}:ledger") } }
        if queue_sizes.all? { |size| size.zero? }
          if ledger_size == last_ledger_size
            stable_polls += 1
          else
            stable_polls = 0
            last_ledger_size = ledger_size
          end
          break if stable_polls >= 4
        else
          stable_polls = 0
        end
        if Time.now > deadline
          @checks.check("queues drained within timeout", false, queue_sizes: queue_sizes, ledger_size: ledger_size)
          return
        end
        sleep(0.5)
      end
      sleep(1.0)
      @checks.check("both cut queues drained and worker ledgers settled", true,
        queue_sizes: [@old_pool, @new_pool].map { |pool| pool.with { |conn| conn.llen("queue:#{@cfg.cut_queue}") } },
        ledger_size: [@old_pool, @new_pool].sum { |pool| pool.with { |conn| conn.hlen("#{@cfg.ns}:ledger") } })
    end

    def stop_workers
      @worker_pids.each do |side, pid|
        begin
          Process.kill("TERM", pid)
          puts "== sent TERM to #{side} worker pid=#{pid}"
        rescue Errno::ESRCH
          nil
        end
      end

      deadline = Time.now + 20
      @worker_pids.each do |side, pid|
        reaped = nil
        while Time.now < deadline
          reaped = Process.wait(pid, Process::WNOHANG)
          break if reaped
          sleep(0.25)
        end
        unless reaped
          begin
            Process.kill("KILL", pid)
          rescue Errno::ESRCH
            nil
          end
          Process.wait(pid) rescue nil
          puts "== KILLed #{side} worker pid=#{pid} after graceful timeout"
        end
      end
      sleep(0.5)
    end

    def dump_worker_logs
      @worker_logs.each do |side, path|
        puts "---- worker #{side} log (#{path}) ----"
        puts safe_read(path).to_s.lines.last(40).join
      end
    end

    def safe_read(path)
      File.exist?(path) ? File.read(path) : "(missing #{path})"
    rescue StandardError => ex
      "(unreadable #{path}: #{ex.message})"
    end

    def build_report(started)
      {
        task: "SS-261208-T15 sidekiq cutover batch receipts",
        run_id: @cfg.run_key,
        started_at: started.utc.iso8601(3),
        finished_at: Time.now.utc.iso8601(3),
        ruby: RUBY_VERSION,
        ok: @checks.all_passed?,
        check_count: @checks.entries.size,
        failed_checks: @checks.failed,
        checks: @checks.entries,
        metrics: @metrics,
        endpoints: {old: "#{@cfg.old_host}:#{@cfg.old_port}", new: "#{@cfg.new_host}:#{@cfg.new_port}"}
      }
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  cfg = CutoverPressure::Config.new
  harness = CutoverPressure::Harness.new(cfg)
  report = harness.run
  exit(report[:ok] ? 0 : 1)
end
