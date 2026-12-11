# frozen_string_literal: true

require 'json'
require 'test_helper'

module Pitchfork
  class TestMemoryMonitor < Test
    class FakeClock
      def initialize(value = 1_000.0)
        @now = value
      end

      def call
        @now
      end

      def advance(seconds)
        @now += seconds
      end
    end

    ROLLUP_OLD_WORKER = <<~ROLLUP
      aaa000000000-ffffffffff00 ---p 00000000 00:00 0 [rollup]
      Rss:                180000 kB
      Pss:                 60000 kB
      Pss_Dirty:            12000 kB
      Shared_Clean:       100000 kB
      Shared_Dirty:            0 kB
      Private_Clean:       20000 kB
      Private_Dirty:       60000 kB
      Referenced:         180000 kB
      Anonymous:           80000 kB
    ROLLUP

    ROLLUP_NEW_WORKER = <<~ROLLUP
      bbb000000000-ffffffffff00 ---p 00000000 00:00 0 [rollup]
      Rss:                170000 kB
      Pss:                 55000 kB
      Pss_Dirty:            10000 kB
      Shared_Clean:       100000 kB
      Shared_Dirty:            0 kB
      Private_Clean:       15000 kB
      Private_Dirty:       55000 kB
      Referenced:         170000 kB
      Anonymous:           70000 kB
    ROLLUP

    def setup
      super
      @clock = FakeClock.new
      @tmpdir = Dir.mktmpdir('memory-monitor-test')
      @proc_root = File.join(@tmpdir, 'proc')
    end

    def teardown
      FileUtils.rm_rf(@tmpdir)
      super
    end

    def write_proc(pid, rollup)
      dir = File.join(@proc_root, pid.to_s)
      FileUtils.mkdir_p(dir)
      File.write(File.join(dir, 'smaps_rollup'), rollup)
    end

    def report(pid, rollup, generation:, sequence:, nr: pid, kind: :worker)
      mi = MemInfo.from_rollup(pid, rollup, clock: @clock)
      MemoryReport.from_meminfo(
        mi, pid: pid, nr: nr, generation: generation, version: 0,
        kind: kind, sequence: sequence
      )
    end

    # The incident fixture: two old-generation workers (pids 101/102, gen 0)
    # still serving downloads while two new-generation workers (pids 201/202,
    # gen 1) are up.  Both generations map the same CoW shared pages
    # (Shared_Clean = 100_000 kB per process).
    def mixed_generation_reports
      [
        report(101, ROLLUP_OLD_WORKER, generation: 0, sequence: 1, nr: 0),
        report(102, ROLLUP_OLD_WORKER.sub('Rss:                180000 kB', 'Rss:                181000 kB'),
               generation: 0, sequence: 2, nr: 1),
        report(201, ROLLUP_NEW_WORKER, generation: 1, sequence: 3, nr: 0),
        report(202, ROLLUP_NEW_WORKER.sub('Pss:                 55000 kB', 'Pss:                 56000 kB'),
               generation: 1, sequence: 4, nr: 1),
      ]
    end

    def test_mem_info_parses_rollup_from_injected_proc_root
      write_proc(4242, ROLLUP_OLD_WORKER)
      info = MemInfo.new(4242, proc_root: @proc_root, clock: @clock)

      assert_equal 4242, info.pid
      assert_equal 180_000, info.rss
      assert_equal 60_000, info.pss
      assert_equal 100_000, info.shared_memory
      assert_equal 100_000, info.shared_clean
      assert_equal 0, info.shared_dirty
      assert_equal 80_000, info.private_memory
      assert_equal @clock.call, info.collected_at
      assert_equal 100_000, MemInfo.parse_rollup(ROLLUP_OLD_WORKER).fetch(:Shared_Clean)
    end

    def test_mem_info_update_refreshes_values
      write_proc(7, ROLLUP_OLD_WORKER)
      info = MemInfo.new(7, proc_root: @proc_root, clock: @clock)
      assert_equal 60_000, info.pss

      write_proc(7, ROLLUP_NEW_WORKER)
      @clock.advance(3)
      info.update
      assert_equal 55_000, info.pss
      assert_equal 1_003.0, info.collected_at
    end

    def test_report_uses_pid_as_identity_and_exposes_metrics
      r = report(201, ROLLUP_NEW_WORKER, generation: 1, sequence: 3)
      assert_equal 'worker-pid201-v0.g1-seq3', r.id
      assert_equal [0, 1], r.generation_key
      assert_equal 100_000, r.metric_value(:shared)
      assert_equal 55_000, r.metric_value(:pss)
      assert_equal 70_000, r.metric_value(:private)
      assert r.active?
      assert_raises(ArgumentError) { r.metric_value(:bogus) }

      assert r.withdraw!(reason: 'maintenance retraction')
      assert r.withdrawn?
      refute r.withdraw!
      assert_equal 'maintenance retraction', r.withdraw_reason
    end

    def test_ledger_keys_by_pid_so_reused_slots_do_not_merge_generations
      ledger = MemoryLedger.new(clock: @clock)
      mixed_generation_reports.each { |r| ledger.publish(r) }

      # Slot nr=0 exists in both generations but maps to two distinct PIDs.
      assert_equal 4, ledger.size
      assert_equal [101, 102, 201, 202].sort, ledger.reports.map(&:pid).sort
      assert_equal MemoryReport, ledger[201].class
      assert_equal 1, ledger[201].generation
      assert_equal 0, ledger[101].generation
    end

    def test_stale_sequence_never_overwrites_newer_reading
      ledger = MemoryLedger.new(clock: @clock)
      fresh = report(201, ROLLUP_NEW_WORKER, generation: 1, sequence: 9)
      stale = report(201, ROLLUP_OLD_WORKER, generation: 0, sequence: 2)

      ledger.publish(fresh)
      result = ledger.publish(stale)

      assert_same fresh, result
      assert_equal 9, ledger[201].sequence
      assert_equal 55_000, ledger[201].pss_kb
      assert_equal 1, ledger[201].generation
    end

    def test_generation_totals_do_not_double_count_old_shared_pages_into_new
      ledger = MemoryLedger.new(clock: @clock)
      mixed_generation_reports.each { |r| ledger.publish(r) }

      by_gen = ledger.generation_totals
      old_total = by_gen[[0, 0]]
      new_total = by_gen[[0, 1]]

      # Each generation's shared counter contains only its own two PIDs.
      assert_equal 200_000, old_total.shared_kb
      assert_equal 200_000, new_total.shared_kb
      assert_equal 2, new_total.report_count
      assert_equal [201, 202], ledger.active_reports(version: 0, generation: 1).map(&:pid).sort

      # PSS is summed faithfully per source; the all-live total is the
      # proportional attribution across every coexisting process.
      assert_equal 111_000, new_total.pss_kb # 55_000 + 56_000
      assert_equal 231_000, ledger.totals(metric: :pss).pss_kb # 60k + 60k + 55k + 56k
      assert_equal 400_000, ledger.totals(metric: :shared).shared_kb # four x 100k
    end

    def test_incident_fixture_does_not_alert_under_correct_current_generation_caliber
      ledger = MemoryLedger.new(clock: @clock)
      monitor = MemoryMonitor.new(
        300_000, metric: :shared, scope: :current_generation,
        interval: 0.1, cooldown: 100, debounce: 1,
        ledger: ledger, clock: @clock, current_generation: [0, 1],
        logger: Logger.new(nil)
      )
      monitor.sampler = ->(_mon) { mixed_generation_reports }
      actions = []
      monitor.action = ->(alert) { actions << alert }

      5.times { monitor.tick! }

      # Correct new-generation shared total is 200_000 kB < 300_000 kB.  A
      # buggy slot/naive aggregation that folded the old generation's
      # 200_000 kB into the new panel would read 400_000+ and alert.
      assert_empty monitor.alerts
      assert_empty actions
      assert_equal 5, monitor.tick_count
    end

    def test_withdrawn_report_is_never_counted_as_current_alert
      ledger = MemoryLedger.new(clock: @clock)
      big = report(303, ROLLUP_OLD_WORKER.sub('Pss:                 60000 kB', 'Pss:                900000 kB'),
                    generation: 1, sequence: 5, nr: 2)
      healthy = report(201, ROLLUP_NEW_WORKER, generation: 1, sequence: 3)
      ledger.publish(healthy)
      ledger.publish(big)

      withdrawn = ledger.withdraw(pid: 303, reason: 'failed candidate report retracted')
      assert_same big, withdrawn
      assert_equal 1, ledger.withdrawn_count
      assert_empty ledger.active_reports.select { |r| r.pid == 303 }
      assert_equal 55_000, ledger.totals(metric: :pss, version: 0, generation: 1).pss_kb

      monitor = MemoryMonitor.new(
        100_000, metric: :pss, scope: :current_generation,
        debounce: 1, cooldown: 100, ledger: ledger, clock: @clock,
        current_generation: [0, 1], logger: Logger.new(nil)
      )
      monitor.tick!
      assert_empty monitor.alerts
      assert_equal 0, monitor.action_count
    end

    def test_direct_report_withdraw_also_excludes_from_evaluation
      ledger = MemoryLedger.new(clock: @clock)
      big = report(303, ROLLUP_OLD_WORKER.sub('Pss:                 60000 kB', 'Pss:                900000 kB'),
                    generation: 1, sequence: 5)
      ledger.publish(big)
      big.withdraw!

      monitor = MemoryMonitor.new(
        100_000, metric: :pss, debounce: 1, cooldown: 100,
        ledger: ledger, clock: @clock, current_generation: [0, 1],
        logger: Logger.new(nil)
      )
      monitor.tick!
      assert_empty monitor.alerts
    end

    def test_debounce_cooldown_and_pending_guard_prevent_alert_storm
      ledger = MemoryLedger.new(clock: @clock)
      reports = [report(201, ROLLUP_NEW_WORKER, generation: 1, sequence: 1)]
      monitor = MemoryMonitor.new(
        10, metric: :pss, scope: :all, debounce: 3, cooldown: 30,
        ledger: ledger, clock: @clock, logger: Logger.new(nil)
      )
      monitor.sampler = ->(_mon) { reports }
      actions = []
      monitor.action = ->(alert) { actions << alert.number }

      monitor.tick! # streak 1
      monitor.tick! # streak 2
      assert_empty monitor.alerts
      monitor.tick! # streak 3 -> fires once
      assert_equal [1], actions
      assert_equal 1, monitor.alerts.size

      # Sustained breach inside the cooldown must not emit more alerts or
      # request more candidates, however many ticks run.
      10.times { monitor.tick! }
      assert_equal [1], actions
      assert_equal 1, monitor.alerts.size
      # two debounce-building ticks plus ten cooldown-blocked ticks
      assert_equal 12, monitor.stats[:suppressed]

      # After the cooldown elapses, a sustained breach may fire once more.
      @clock.advance(31)
      monitor.tick!
      assert_equal [1, 2], actions
      assert_equal 2, monitor.alerts.size

      # A pending promotion/candidate also suppresses new actions.
      monitor.candidate_pending = -> { true }
      @clock.advance(31)
      3.times { monitor.tick! }
      assert_equal [1, 2], actions
    end

    def test_caliber_file_switch_is_reloaded_and_reset
      status_dir = @tmpdir
      caliber = File.join(status_dir, 'caliber.json')
      File.write(caliber, JSON.generate(metric: 'pss', limit_kb: 9_999_999))

      ledger = MemoryLedger.new(clock: @clock)
      monitor = MemoryMonitor.new(
        100, metric: :pss, debounce: 1, cooldown: 0,
        ledger: ledger, clock: @clock, caliber_path: caliber,
        current_generation: [0, 1], logger: Logger.new(nil)
      )
      monitor.sampler = ->(_mon) { [report(201, ROLLUP_NEW_WORKER, generation: 1, sequence: 1)] }

      monitor.tick!
      assert_empty monitor.alerts # 55_000 pss < 9_999_999 limit

      File.write(caliber, JSON.generate(metric: 'shared', limit_kb: 10))
      monitor.tick!
      assert_equal :shared, monitor.threshold.metric
      assert_equal 10, monitor.threshold.limit_kb
      assert_equal 1, monitor.alerts.size # shared=100_000 >= 10
      assert_equal 2, monitor.stats[:caliber_reloads] # two file versions loaded
    end

    def test_withdraw_control_file_retracts_named_pid
      ledger = MemoryLedger.new(clock: @clock)
      target = report(303, ROLLUP_OLD_WORKER, generation: 1, sequence: 1)
      ledger.publish(target)

      withdraw_file = File.join(@tmpdir, 'withdraw.json')
      File.write(withdraw_file, JSON.generate([{ pid: 303, reason: 'control retraction' }]))

      monitor = MemoryMonitor.new(
        1, metric: :pss, debounce: 1, cooldown: 0,
        ledger: ledger, clock: @clock, withdraw_path: withdraw_file,
        current_generation: [0, 1], logger: Logger.new(nil)
      )
      monitor.tick! # processes the withdrawal; sampler is absent so no new samples

      assert_nil ledger[303]
      assert_equal 1, monitor.stats[:withdrawals]
      assert_empty monitor.alerts
    end

    def test_status_snapshot_is_valid_json_with_attributed_totals
      status_path = File.join(@tmpdir, 'memory-status.json')
      ledger = MemoryLedger.new(clock: @clock)
      monitor = MemoryMonitor.new(
        300_000, metric: :shared, scope: :current_generation, debounce: 1,
        ledger: ledger, clock: @clock, status_path: status_path,
        current_generation: [0, 1], logger: Logger.new(nil)
      )
      monitor.sampler = ->(_mon) { mixed_generation_reports }
      monitor.tick!

      data = JSON.parse(File.read(status_path))
      assert_equal 4, data['ledger_size']
      assert_equal [0, 1], data['current_generation']
      assert_equal 200_000, data['totals']['current_generation']['shared_kb']
      assert_equal 400_000, data['totals']['all']['shared_kb']
      assert_equal 2, data['generations']['0.1']['report_count']
      pids = data['reports'].map { |r| r['pid'] }.sort
      assert_equal [101, 102, 201, 202], pids
      new_row = data['reports'].find { |r| r['pid'] == 201 }
      assert_equal 100_000, new_row['shared_kb']
      assert_equal 55_000, new_row['pss_kb']
      assert_equal 'shared', data['caliber']['metric']
      assert_equal 300_000, data['caliber']['limit_kb']
    end

    def test_reap_retire_and_prune_remove_old_generation_state
      ledger = MemoryLedger.new(clock: @clock)
      mixed_generation_reports.each { |r| ledger.publish(r) }
      assert_equal 4, ledger.size

      # Old generation workers are reaped after their streams drain.
      assert_equal 2, ledger.retire_generation(0, 0)
      assert_equal [201, 202], ledger.reports.map(&:pid).sort
      assert_equal 2, ledger.removed_count

      # A crashed/reaped new worker drops its reading immediately.
      ledger.reap(201)
      assert_equal [202], ledger.reports.map(&:pid)

      # Defensive prune against the live child PID set.
      ledger.publish(report(999, ROLLUP_OLD_WORKER, generation: 1, sequence: 9))
      removed = ledger.prune_alive!([202])
      assert_equal 1, removed
      assert_equal [202], ledger.reports.map(&:pid)
    end

    def test_alert_history_is_bounded
      ledger = MemoryLedger.new(clock: @clock)
      monitor = MemoryMonitor.new(
        1, metric: :pss, scope: :all, debounce: 1, cooldown: 0,
        ledger: ledger, clock: @clock, logger: Logger.new(nil)
      )
      monitor.sampler = ->(_mon) { [report(1, ROLLUP_OLD_WORKER, generation: 0, sequence: monitor.tick_count + 1)] }

      (MemoryMonitor::MAX_ALERTS + 10).times { monitor.tick! }
      assert_equal MemoryMonitor::MAX_ALERTS, monitor.alerts.size
    end

    def test_monitor_without_threshold_only_records_readings
      ledger = MemoryLedger.new(clock: @clock)
      monitor = MemoryMonitor.new(
        nil, ledger: ledger, clock: @clock, logger: Logger.new(nil)
      )
      monitor.sampler = ->(_mon) { [report(201, ROLLUP_NEW_WORKER, generation: 1, sequence: 1)] }
      alert = monitor.tick!
      assert_nil alert
      assert_empty monitor.alerts
      assert_equal 1, ledger.size
    end

    # The monitor's action callback invokes the server's candidate request
    # from outside the HttpServer instance, so the sink must be public.
    def test_server_candidate_action_sink_is_public
      assert Pitchfork::HttpServer.public_method_defined?(:request_memory_candidate!)
    end
  end
end
