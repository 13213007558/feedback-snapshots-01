# frozen_string_literal: true

require 'set'

module Pitchfork
  # Aggregated memory counters for a set of active {MemoryReport}s.
  #
  # +pss_kb+ is the source-attributed total: PSS divides shared pages among
  # the processes mapping them, so summing PSS over every live worker counts
  # a shared page once instead of once per process.  +rss_kb+ and
  # +shared_kb+ are faithful per-process sums and therefore over-count pages
  # shared between workers or generations; they are exposed for diagnostics
  # and for operators who deliberately choose that caliber.
  class MemoryTotals
    attr_reader :report_count, :rss_kb, :pss_kb, :shared_kb, :private_kb

    def initialize(reports)
      @report_count = reports.size
      @rss_kb = reports.sum(0) { |report| report.rss_kb }
      @pss_kb = reports.sum(0) { |report| report.pss_kb }
      @shared_kb = reports.sum(0) { |report| report.shared_kb }
      @private_kb = reports.sum(0) { |report| report.private_kb }
    end

    def value(metric)
      case metric.to_sym
      when :rss then @rss_kb
      when :pss then @pss_kb
      when :shared then @shared_kb
      when :private then @private_kb
      else
        raise ArgumentError, "unknown memory metric #{metric.inspect}"
      end
    end

    def [](metric)
      value(metric)
    end

    def to_h
      {
        report_count: @report_count,
        rss_kb: @rss_kb,
        pss_kb: @pss_kb,
        shared_kb: @shared_kb,
        private_kb: @private_kb,
      }
    end
  end

  # The current memory readings behind the monitoring page.
  #
  # The ledger is the single place where reports are attributed to their real
  # memory source (PID) and where lifecycle rules are enforced:
  #
  # * publication is keyed by PID and sequence-guarded, so a delayed older
  #   sample can never overwrite a newer reading of the same process;
  # * withdrawn reports leave the active set and can never reach an alert;
  # * reports of reaped PIDs and retired generations are removed, so an old
  #   generation's state does not linger after its streams drain;
  # * per-generation totals keep old and new generations as separate rows,
  #   preventing the old generation's shared pages from being folded into
  #   the new generation's figure.
  #
  # The monitor process is the only writer, so no locking is needed.  The
  # clock is injectable for deterministic tests.
  class MemoryLedger
    MAX_WITHDRAWN_HISTORY = 32

    attr_reader :published_count, :withdrawn_count, :removed_count,
                :withdrawn_reports

    def initialize(clock: nil)
      @reports = {} # pid => MemoryReport (active only)
      @withdrawn = [] # bounded audit trail of withdrawn reports
      @withdrawn_reports = @withdrawn
      @clock = clock || -> { Pitchfork.time_now }
      @sequence = 0
      @published_count = 0
      @withdrawn_count = 0
      @removed_count = 0
    end

    def next_sequence
      @sequence += 1
    end

    # Stores +report+ as the current reading of its PID.  A report carrying a
    # sequence older than the stored one is treated as a late duplicate and
    # ignored (the stored, newer report is returned).
    def publish(report)
      existing = @reports[report.pid]
      if existing && report.sequence.positive? &&
         existing.sequence.positive? && report.sequence < existing.sequence
        return existing
      end

      @reports[report.pid] = report
      @published_count += 1
      report
    end

    # Convenience publication directly from a {MemInfo} reading.
    def publish_meminfo(meminfo, pid:, nr: nil, generation: 0, version: 0, kind: :worker)
      report = MemoryReport.from_meminfo(
        meminfo, pid: pid, nr: nr, generation: generation, version: version,
        kind: kind, sequence: next_sequence
      )
      publish(report)
    end

    def get(pid)
      @reports[pid.to_i]
    end
    alias [] get

    def reports
      @reports.values
    end

    def size
      @reports.size
    end
    alias length size

    def empty?
      @reports.empty?
    end

    # Active reports, optionally restricted to one generation coordinate.
    def active_reports(version: nil, generation: nil)
      @reports.values.select do |report|
        next false unless report.active?

        if !version.nil? || !generation.nil?
          report.version == Integer(version || 0) &&
            report.generation == Integer(generation || 0)
        else
          true
        end
      end
    end

    # Aggregated counters for the active reports.
    def totals(metric: :pss, version: nil, generation: nil)
      MemoryTotals.new(active_reports(version: version, generation: generation))
    end

    # One {MemoryTotals} per +[version, generation]+ coordinate, ordered by
    # generation so the page renders rollouts chronologically.
    def generation_totals(metric: :pss)
      groups = Hash.new { |hash, key| hash[key] = [] }
      active_reports.each { |report| groups[report.generation_key] << report }
      groups.keys.sort.to_h do |key|
        [key, MemoryTotals.new(groups[key])]
      end
    end

    # Withdraws the report identified by +pid+ or +id+.  The report is marked
    # and moved out of the active set; the same object is returned so callers
    # can keep the evidence.  Returns +nil+ when no active report matches.
    def withdraw(pid: nil, id: nil, reason: nil)
      report = find_active(pid: pid, id: id)
      return nil unless report

      report.withdraw!(reason: reason, at: @clock.call)
      @reports.delete(report.pid)
      @withdrawn_count += 1
      @withdrawn << report
      @withdrawn.shift if @withdrawn.size > MAX_WITHDRAWN_HISTORY
      report
    end

    def withdraw_report(report, reason: nil)
      withdraw(pid: report.pid, reason: reason)
    end

    # Drops the reading of a process that has exited or been reaped.
    def reap(pid)
      report = @reports.delete(pid.to_i)
      @removed_count += 1 if report
      report
    end

    # Removes every active report whose PID is not in +alive_pids+.  Returns
    # the number of removed reports.
    def prune_alive!(alive_pids)
      alive = Array(alive_pids).map { |pid| pid.to_i }.to_set
      dead = @reports.keys.reject { |pid| alive.include?(pid) }
      dead.each { |pid| reap(pid) }
      dead.size
    end

    # Removes all readings belonging to a generation that has been retired
    # (for example the previous mold after a successful refork rollout).
    def retire_generation(version, generation)
      pids = active_reports(version: version, generation: generation).map(&:pid)
      pids.each { |pid| reap(pid) }
      pids.size
    end

    def clear!
      @reports.clear
    end

    # A JSON-friendly snapshot used by the status page / probes.
    def snapshot(current_generation: nil)
      generations = generation_totals
      {
        ledger_size: size,
        published_count: @published_count,
        withdrawn_count: @withdrawn_count,
        removed_count: @removed_count,
        current_generation: current_generation,
        totals: {
          all: totals.to_h,
          current_generation: current_generation ?
            totals(version: current_generation[0], generation: current_generation[1]).to_h : nil,
        },
        generations: generations.map do |key, totals|
          ["#{key[0]}.#{key[1]}", { "version" => key[0], "generation" => key[1], **totals.to_h }]
        end.to_h,
        reports: reports.map(&:to_h),
        withdrawn_reports: @withdrawn.map(&:to_h),
      }
    end

    private

    def find_active(pid: nil, id: nil)
      if pid
        @reports[pid.to_i]
      elsif id
        @reports.values.find { |report| report.id == id }
      end
    end
  end
end
