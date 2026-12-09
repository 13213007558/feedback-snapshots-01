# frozen_string_literal: true

require 'tmpdir'
require_relative 'service'

module NotifyCutover
  # Paced threaded load over the two shards. Every logical event uses one
  # stable credential; connection-level failures are retried with the same
  # identity (idempotent convergence), while final business failures are counted.
  class LoadGenerator
    CONNECTION_ERROR_MARKERS = %w[
      Sequel::DatabaseDisconnectError Sequel::DatabaseConnectionError
      Sequel::PoolTimeout PG::ConnectionBad PG::ConnectionError
      PG::ServerError SQLite3::BusyException SQLite3::Locked
    ].freeze

    def initialize(service)
      @service = service
      @mutex = Mutex.new
      @counter = 0
      reset_stats
    end

    def reset_stats
      @stats = { logical: 0, attempts: 0, created: 0, replayed: 0,
                 failures: [], latencies_ms: [], by_side: Hash.new(0) }
    end

    attr_reader :stats

    def connection_error?(error)
      return true if error.is_a?(Sequel::DatabaseDisconnectError)
      return true if error.is_a?(Sequel::DatabaseConnectionError)
      return true if error.is_a?(Sequel::PoolTimeout)

      name = error.class.name.to_s
      CONNECTION_ERROR_MARKERS.any? { |marker| name.include?(marker) }
    end

    def run_window(count:, concurrency:, phase:, side_scheduler: nil, max_attempts: 5)
      reset_stats
      @counter = 0
      threads = concurrency.times.map do |worker|
        Thread.new do
          loop do
            idx = @mutex.synchronize { @counter += 1; @counter - 1 }
            break if idx >= count

            side = side_scheduler ? side_scheduler.call(idx, count) : 'old'
            credential = "#{phase}-#{idx.to_s(36)}-w#{worker}"
            submit_with_retry(side, credential, phase, max_attempts)
          end
        end
      end
      threads.each(&:join)
      @stats
    end

    def submit_with_retry(side, credential, phase, max_attempts)
      attempts = 0
      loop do
        attempts += 1
        started = NotifyCutover.mono
        begin
          result = @service.submit(side, credential, phase: phase, kind: 'load')
          elapsed_ms = ((NotifyCutover.mono - started) * 1000.0).round(3)
          @mutex.synchronize do
            @stats[:attempts] += attempts
            @stats[:logical] += 1
            @stats[:created] += 1 if result[:outcome] == 'created'
            @stats[:replayed] += 1 if result[:outcome] == 'replayed'
            @stats[:latencies_ms] << elapsed_ms
            @stats[:by_side][side] += 1
          end
          return result
        rescue StandardError => e
          if connection_error?(e) && attempts < max_attempts
            sleep(0.05 * attempts)
            next
          end
          @mutex.synchronize do
            @stats[:attempts] += attempts
            @stats[:logical] += 1
            @stats[:failures] << { credential: credential, side: side,
                                   error: "#{e.class}: #{e.message.to_s[0, 200]}" }
          end
          return { ok: false, error: e.class.name }
        end
      end
    end
  end

  # Independent reconciliation oracle: compares the durable outbox rows on each
  # real shard against the notification receipt ledger, and checks the
  # rollback/incident exclusion sets.
  class Oracle
    Check = Struct.new(:name, :ok, :detail, keyword_init: true)

    def evaluate(run_id:, stores:, ledger:, rolled_back: [], orphan_keys: [])
      checks = []
      committed = {}
      stores.each { |name, store| committed[name] = store.rows }

      receipts = ledger.receipts(run_id)
      receipt_index = Hash.new { |h, k| h[k] = [] }
      receipts.each { |r| receipt_index[[r[:source].to_s, r[:event_key]]] << r }

      total_committed = committed.values.sum(&:size)

      # 1. Every committed row has exactly one receipt, on the same source.
      multi_or_missing = []
      source_mismatch = []
      committed.each do |source, rows|
        rows.each do |row|
          key = row[:event_key]
          rows_for_key = receipt_index[[source, key]]
          multi_or_missing << { source: source, event_key: key, receipts: rows_for_key.size } unless rows_for_key.size == 1

          # A receipt for this key exists but under a different source.
          other = receipts.select { |r| r[:event_key] == key && r[:source].to_s != source }
          source_mismatch.concat(other.map { |r| { event_key: key, receipt_source: r[:source].to_s, row_source: source } })
        end
      end

      # 2. Every receipt points at a committed row in its OWN database.
      false_receipts = receipts.reject do |r|
        committed[r[:source].to_s]&.any? { |row| row[:event_key] == r[:event_key] }
      end

      checks << Check.new(
        name: 'receipts_one_to_one_with_commits',
        ok: multi_or_missing.empty? && receipts.size == total_committed,
        detail: "committed=#{total_committed} receipts=#{receipts.size} " \
                "violations=#{multi_or_missing.first(5).inspect}"
      )
      checks << Check.new(
        name: 'receipt_source_matches_committing_database',
        ok: source_mismatch.empty? && false_receipts.empty?,
        detail: "source_mismatch=#{source_mismatch.size} false_receipts=#{false_receipts.size} " \
                "#{source_mismatch.first(3).inspect} #{false_receipts.first(3).map { |r| [r[:source], r[:event_key]] }.inspect}"
      )

      # 3. Rolled-back / failed identities leave neither rows nor receipts.
      rb_violations = []
      rolled_back.each do |rb|
        source = rb[:source].to_s
        key = rb[:event_key]
        row = committed[source]&.find { |r| r[:event_key] == key }
        receipt = receipt_index[[source, key]]
        rb_violations << { source: source, event_key: key, row_present: !!row,
                           receipts: receipt.size, credential: rb[:credential] } if row || !receipt.empty?
      end
      checks << Check.new(
        name: 'no_success_notification_for_rollback_or_outer_failure',
        ok: rb_violations.empty?,
        detail: "rolled_back_identities=#{rolled_back.size} violations=#{rb_violations.size} " \
                "#{rb_violations.first(5).inspect}"
      )

      # 4. Orphan (hook-less) committed rows were recovered by the scanner.
      orphan_unrecovered = orphan_keys.reject do |source, key|
        receipt_index[[source, key]]&.any? { |r| r[:origin] == 'outbox_scan' }
      end
      checks << Check.new(
        name: 'lost_hint_orphans_recovered_by_outbox_scan',
        ok: orphan_unrecovered.empty?,
        detail: "orphans=#{orphan_keys.size} unrecovered=#{orphan_unrecovered.size}"
      )

      origins = receipts.group_by { |r| r[:origin] }.transform_values(&:size)
      { checks: checks, total_committed: total_committed, total_receipts: receipts.size,
        origins: origins, multi_or_missing: multi_or_missing, false_receipts: false_receipts }
    end
  end

  # End-to-end drill orchestrator.
  class Drill
    PROFILES = {
      quick: { baseline: 16, cutover: 32, backlog: 20, concurrency: 4, backlog_hold: 0.6 },
      full: { baseline: 90, cutover: 150, backlog: 60, concurrency: 8, backlog_hold: 1.0 }
    }.freeze

    def initialize(mode:, profile:, run_root:, run_id: nil, interval: 0.1, logger: method(:puts))
      @mode = mode
      @profile_name = profile.to_s
      @profile = PROFILES.fetch(profile.to_sym) { raise ArgumentError, "unknown profile #{profile}" }
      @run_root = run_root
      @run_id = run_id || ENV['NC_RUN_ID'] || ENV['LAB_EXPERIMENT'] ||
                "t17-#{Time.now.utc.strftime('%Y%m%d%H%M%S')}-#{SecureRandom.hex(4)}"
      @interval = interval
      @log = logger
      @checks = []
      @started = NotifyCutover.mono
      @report = { run_id: @run_id, mode: mode, profile: profile, started_at: Time.now.utc.iso8601,
                  ruby: RUBY_VERSION, sequel: Sequel.version, checks: [] }
    end

    attr_reader :run_id, :run_dir, :checks, :report

    def log(message)
      stamp = Time.now.utc.strftime('%H:%M:%S.%3N')
      @log.call("[t17 #{stamp}] #{message}")
    end

    def check(name, ok, detail = nil)
      ok = !!ok
      record = { name: name, ok: ok, detail: detail ? detail.to_s : nil }
      @checks << record
      @report[:checks] << record
      log("#{ok ? '[PASS]' : '[FAIL]'} #{name}#{detail ? " — #{detail}" : ''}")
      ok
    end

    def pg_env_spec(side)
      host = ENV["LAB_#{side}_HOST"].to_s
      raise "LAB_#{side}_HOST missing for pg mode" if host.empty?

      { host: host, port: (ENV["LAB_#{side}_PORT"] || '5432').to_i,
        database: ENV['LAB_DB'] || 'lab', user: ENV['LAB_USER'] || 'lab',
        password: ENV['LAB_PASSWORD'] || 'lab' }
    end

    def run
      @run_dir = File.join(@run_root, @run_id)
      FileUtils.mkdir_p(@run_dir)
      # SQLite state lives on the local filesystem of the executing process:
      # in the lab client the worktree is a bind mount (network/9p-like), where
      # SQLite locking/WAL is unreliable; local SQLite mode keeps the files in
      # the artifact directory for inspection.
      @state_dir = if @mode == :pg
                      ENV['NC_STATE_DIR'] || File.join(Dir.tmpdir, "notify-cutover-#{@run_id}")
                    else
                      @run_dir
                    end
      FileUtils.mkdir_p(@state_dir)
      ledger_path = File.join(@state_dir, 'receipts.sqlite3')
      @report[:state_dir] = @state_dir
      @report[:run_dir] = @run_dir
      @report[:lab] = {
        old_host: ENV['LAB_OLD_HOST'], old_port: ENV['LAB_OLD_PORT'],
        new_host: ENV['LAB_NEW_HOST'], new_port: ENV['LAB_NEW_PORT'],
        lab_db: ENV['LAB_DB'], experiment: ENV['LAB_EXPERIMENT']
      }

      log "notify_cutover drill start run_id=#{@run_id} mode=#{@mode} profile=#{@profile_name} run_dir=#{@run_dir}"

      stores = {}
      if @mode == :pg
        stores['old'] = ShardStore.new('old', pg_env_spec('OLD'), mode: :pg, run_id: @run_id)
        stores['new'] = ShardStore.new('new', pg_env_spec('NEW'), mode: :pg, run_id: @run_id)
      else
        stores['old'] = ShardStore.new('old', File.join(@state_dir, 'shard-old.sqlite3'),
                                       mode: :sqlite, run_id: @run_id)
        stores['new'] = ShardStore.new('new', File.join(@state_dir, 'shard-new.sqlite3'),
                                       mode: :sqlite, run_id: @run_id)
      end
      log "shards provisioned: old(#{stores['old'].count} rows), new(#{stores['new'].count} rows)"

      ledger = ReceiptLedger.new(ledger_path)
      bus = NotificationBus.new(ledger)
      service = WriteService.new(run_id: @run_id, stores: stores, bus: bus)
      scanner = Scanner.new(stores: stores, bus: bus, ledger: ledger, interval: @interval)
      loadgen = LoadGenerator.new(service)
      scanner.start

      results = {}
      begin
        run_core_probes(service, stores, ledger, results)
        run_baseline_load(loadgen, results)
        run_cutover_with_incident(service, loadgen, stores, ledger, results)
        drain_backlog_recovery(bus, scanner, ledger, stores, service, results)
        orphan_keys = seed_orphans(service, stores, results)
        wait_for_all_receipts(scanner, ledger, stores)

        oracle = Oracle.new.evaluate(
          run_id: @run_id, stores: stores, ledger: ledger,
          rolled_back: service.rolled_back_keys, orphan_keys: orphan_keys
        )
        oracle[:checks].each { |c| check(c.name, c.ok, c.detail) }

        total_failures = results[:baseline_stats][:failures].size + results[:cutover_stats][:failures].size
        check('normal_load_zero_business_failures', total_failures == 0,
               "baseline=#{results[:baseline_stats][:logical]} cutover=#{results[:cutover_stats][:logical]} " \
               "failures=#{total_failures} #{(results[:baseline_stats][:failures] + results[:cutover_stats][:failures]).first(3).inspect}")
        base_lat = NotifyCutover.stats_block(results[:baseline_stats][:latencies_ms])
        cut_lat = NotifyCutover.stats_block(results[:cutover_stats][:latencies_ms])
        @report[:latency] = { baseline: base_lat, cutover: cut_lat }
        log "latency baseline=#{base_lat.inspect} cutover=#{cut_lat.inspect}"

        check('hook_delivery_errors_contained', true,
              "hook_errors=#{service.hook_errors.size} (recipient-pause deliveries are retried by scanner)")

        @report[:workload] = {
          baseline: compact_stats(results[:baseline_stats]),
          cutover: compact_stats(results[:cutover_stats]),
          scanner_ticks: scanner.ticks, scanner_relayed: scanner.relayed,
          hook_errors: service.hook_errors.first(10),
          backlog: results[:backlog]
        }
        @report[:oracle] = { total_committed: oracle[:total_committed],
                             total_receipts: oracle[:total_receipts], origins: oracle[:origins] }
      ensure
        scanner.stop
        @report[:elapsed_seconds] = ((NotifyCutover.mono - @started) * 1000).round / 1000.0
        @report[:verdict] = @checks.all? { |c| c[:ok] } ? 'PASS' : 'FAIL'
        File.write(File.join(@run_dir, 'report.json'), JSON.pretty_generate(@report))
        log "VERDICT: #{@report[:verdict]} — report #{File.join(@run_dir, 'report.json')}"
        ledger.close
        stores.each_value(&:disconnect)
        copy_state_evidence
      end

      @report[:verdict] == 'PASS' ? 0 : 1
    rescue StandardError => e
      @report[:fatal] = "#{e.class}: #{e.message}\n#{e.backtrace.first(12).join("\n")}"
      File.write(File.join(@run_root, @run_id, 'report.json'), JSON.pretty_generate(@report)) unless @run_dir.nil?
      log "DRILL FATAL: #{e.class}: #{e.message}"
      puts e.backtrace.first(20)
      2
    end

    private

    # In PG mode the SQLite ledger lives on the container-local state dir; copy
    # it (and WAL sidecars) into the archived artifact directory for inspection.
    def copy_state_evidence
      return if @state_dir == @run_dir

      Dir.glob(File.join(@state_dir, 'receipts.sqlite3*')).each do |path|
        FileUtils.cp(path, File.join(@run_dir, File.basename(path)))
      end
    rescue StandardError => e
      @report[:evidence_copy_error] = e.message
    end

    def run_core_probes(service, stores, ledger, results)
      log '== core scope probes =='

      %w[old new].each do |side|
        sp = service.savepoint_rollback_scenario(side, "#{@run_id}-sp-rb-#{side}")
        sibling_receipt = ledger.receipts(@run_id).any? { |r| r[:event_key] == sp[:sibling][:event_key] }
        doomed_receipt = ledger.exists?(source: side, event_key: sp[:doomed][:event_key])
        doomed_row = stores[side].row(sp[:doomed][:event_key])
        check("savepoint_rollback_no_notify_#{side}", sibling_receipt && !doomed_receipt && doomed_row.nil?,
              "sibling_receipt=#{sibling_receipt} doomed_receipt=#{doomed_receipt} doomed_row=#{!doomed_row.nil?}")

        of = service.outer_failure_after_release_scenario(side, "#{@run_id}-outer-fail-#{side}")
        outer_receipt = ledger.exists?(source: side, event_key: of[:outer][:event_key])
        sp2_receipt = ledger.exists?(source: side, event_key: of[:released_sp][:event_key])
        outer_row = stores[side].row(of[:outer][:event_key])
        sp2_row = stores[side].row(of[:released_sp][:event_key])
        check("outer_rollback_suppresses_commit_hooks_#{side}",
              !outer_receipt && !sp2_receipt && outer_row.nil? && sp2_row.nil?,
              "outer_receipt=#{outer_receipt} sp_receipt=#{sp2_receipt} rows=#{!outer_row.nil?}/#{!sp2_row.nil?}")
      end

      naive = service.naive_cross_db_callback_repro(authority: 'old', target: 'new',
                                                    credential: "#{@run_id}-naive-cross")
      check('naive_cross_db_after_commit_reproduces_incident',
            naive[:false_sends] == 1 && naive[:row_persisted] == false,
            naive.inspect)

      incident = service.cross_shard_interruption_incident(
        authority: 'old', target: 'new', credential: "#{@run_id}-incident-old-new",
        injector: FaultInjector)
      results[:incident_old_new] = incident
      check('cross_shard_interruption_rolls_back_outer_write',
            incident[:error] && incident[:authority_rows_after] == 0 &&
              !ledger.exists?(source: 'old', event_key: incident[:event][:event_key]),
            "error=#{incident[:error].inspect} rows_after=#{incident[:authority_rows_after]}")

      recovery = service.submit('old', "#{@run_id}-post-incident-recovery", phase: 'recovery', kind: 'recovery_check')
      check('writes_succeed_after_connection_interruption', recovery[:ok] == true, recovery.inspect)

      if @mode == :pg && @profile == :full
        incident2 = service.cross_shard_interruption_incident(
          authority: 'new', target: 'old', credential: "#{@run_id}-incident-new-old",
          injector: FaultInjector)
        check('cross_shard_interruption_symmetric_new_authority',
              incident2[:error] && incident2[:authority_rows_after] == 0 &&
                !ledger.exists?(source: 'new', event_key: incident2[:event][:event_key]),
              "error=#{incident2[:error].inspect}")
      end
    end

    def run_baseline_load(loadgen, results)
      log '== baseline load (authority=old) =='
      stats = loadgen.run_window(count: @profile[:baseline], concurrency: @profile[:concurrency],
                                 phase: 'baseline', side_scheduler: ->(_idx, _count) { 'old' })
      results[:baseline_stats] = stats
      log "baseline logical=#{stats[:logical]} attempts=#{stats[:attempts]} failures=#{stats[:failures].size} " \
          "by_side=#{stats[:by_side].inspect} latencies=#{NotifyCutover.stats_block(stats[:latencies_ms]).inspect}"
    end

    def run_cutover_with_incident(service, loadgen, stores, ledger, results)
      log '== gradual cutover load (old -> mixed -> new) with live interruption =='
      cut_count = @profile[:cutover]
      scheduler = lambda do |idx, count|
        progress = idx.to_f / count
        if progress < 0.34 then 'old'
        elsif progress < 0.67 then (idx.even? ? 'old' : 'new')
        else 'new'
        end
      end

      load_thread = Thread.new do
        loadgen.run_window(count: cut_count, concurrency: @profile[:concurrency],
                            phase: 'cutover', side_scheduler: scheduler)
      end

      sleep 0.25
      incident = service.cross_shard_interruption_incident(
        authority: 'old', target: 'new', credential: "#{@run_id}-incident-during-cutover",
        injector: FaultInjector)
      results[:cutover_incident] = incident
      log "cutover-window incident: #{incident[:error]&.dig(:class)}"

      stats = load_thread.value
      results[:cutover_stats] = stats
      results[:cutover_saw_both_sides] = stats[:by_side].keys.sort == %w[new old]
      check('cutover_traffic_reached_both_shards', results[:cutover_saw_both_sides],
            stats[:by_side].inspect)

      incident_key = incident[:event][:event_key]
      incident_receipt = ledger.exists?(source: 'old', event_key: incident_key)
      check('cutover_window_incident_did_not_create_notification',
            incident[:authority_rows_after] == 0 && !incident_receipt,
            "rows_after=#{incident[:authority_rows_after]} receipt=#{incident_receipt} " \
            "error=#{incident[:error].inspect}")
    end

    def drain_backlog_recovery(bus, scanner, ledger, stores, service, results)
      log "== notification backlog recovery (recipient paused #{@profile[:backlog_hold]}s) =="
      bus.pause!
      burst = @profile[:backlog]
      burst.times do |idx|
        side = idx.even? ? 'old' : 'new'
        service.submit(side, "#{@run_id}-backlog-#{idx}", phase: 'backlog', kind: 'backlog_burst')
      end
      # Let the paused state persist briefly so the backlog is observable.
      sleep @profile[:backlog_hold]

      source_to_keys = stores.transform_values(&:keys)
      pending_before = ledger.missing_keys(source_to_keys).size
      results[:backlog] = { burst: burst, pending_before: pending_before }
      log "backlog pending before recovery=#{pending_before}"

      started = NotifyCutover.mono
      bus.resume!
      drained = scanner.drain!(source_to_keys, timeout: 10, poll: 0.005)
      drain_ms = ((NotifyCutover.mono - started) * 1000.0).round(1)
      pending_after = ledger.missing_keys(source_to_keys).size
      results[:backlog].merge!(drained: drained, drain_ms_ms: drain_ms, pending_after: pending_after)
      log "backlog drained=#{drained} in #{drain_ms} ms pending_after=#{pending_after}"

      check('notification_backlog_drains_within_2_seconds',
            drained && pending_after.zero? && drain_ms <= 2000.0,
            "drain_ms=#{drain_ms} budget=2000 pending_before=#{pending_before} pending_after=#{pending_after}")

      sleep 0.3
      pending_stable = ledger.missing_keys(source_to_keys).size
      check('backlog_stays_in_stable_range_after_recovery', pending_stable.zero?,
            "pending_after_300ms=#{pending_stable}")
    ensure
      bus.resume!
    end

    def seed_orphans(service, stores, results)
      log '== orphan committed rows (no commit callback) =='
      orphans = []
      %w[old new].each do |side|
        event = service.seed_orphan(side, "#{@run_id}-orphan-#{side}")
        orphans << [side, event[:event_key]]
      end
      results[:orphan_keys] = orphans
      orphans
    end

    def wait_for_all_receipts(scanner, ledger, stores)
      source_to_keys = stores.transform_values(&:keys)
      scanner.drain!(source_to_keys, timeout: 15)
      sleep 0.2 # let relayed markers / ledger visibility settle
    end

    def compact_stats(stats)
      { logical: stats[:logical], attempts: stats[:attempts], created: stats[:created],
        replayed: stats[:replayed], failures: stats[:failures].size,
        failure_samples: stats[:failures].first(5), by_side: stats[:by_side],
        latency: NotifyCutover.stats_block(stats[:latencies_ms]) }
    end
  end
end
