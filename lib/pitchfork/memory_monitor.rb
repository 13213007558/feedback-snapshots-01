# frozen_string_literal: true

require 'json'
require 'set'
require 'tmpdir'

module Pitchfork
  # A threshold ("告警口径") over one of the memory counters exposed by
  # {MemoryTotals}.  +metric+ selects the source attribution:
  #
  # * +:pss+ (default) — proportional set size, shared pages counted once
  #   across the processes that map them;
  # * +:rss+ / +:shared+ — per-process sums that over-count CoW/shared pages
  #   across workers and generations; only choose these deliberately.
  #
  # +scope+ +:current_generation+ evaluates only the reports of the active
  # rollout coordinate; +:all+ evaluates every live generation coexisting
  # during a refork drain.
  class MemoryThreshold
    attr_accessor :limit_kb, :metric, :scope, :enabled

    def initialize(limit_kb, metric: :pss, scope: :current_generation, enabled: true)
      raise ArgumentError, "limit_kb must be a non-negative integer" unless
        limit_kb.nil? || (Integer(limit_kb) >= 0)

      metric = metric.to_sym
      unless MemoryReport::METRICS.include?(metric)
        raise ArgumentError, "unknown memory metric #{metric.inspect}"
      end

      scope = scope.to_sym
      unless %i[all current_generation].include?(scope)
        raise ArgumentError, "unknown scope #{scope.inspect}"
      end

      @limit_kb = limit_kb.nil? ? nil : Integer(limit_kb)
      @metric = metric
      @scope = scope
      @enabled = enabled
    end

    def breached?(totals)
      return false if @limit_kb.nil? || !@enabled

      totals.value(@metric) >= @limit_kb
    end

    def update!(limit_kb: nil, metric: nil, scope: nil, enabled: nil)
      self.limit_kb = Integer(limit_kb) if limit_kb
      self.metric = metric.to_sym if metric
      self.scope = scope.to_sym if scope
      self.enabled = enabled unless enabled.nil?
      self
    end

    def to_h
      {
        limit_kb: @limit_kb,
        metric: @metric,
        scope: @scope,
        enabled: @enabled,
      }
    end
  end

  # One emitted alert.  Immutable evidence of the exact readings that crossed
  # the threshold; bounded history is kept by {MemoryMonitor}.
  class MemoryAlert
    attr_reader :number, :at, :metric, :limit_kb, :value_kb, :scope,
                :generation_key, :sources, :totals, :action_taken

    def initialize(number:, at:, threshold:, value_kb:, generation_key:,
                  sources:, totals:, action_taken:)
      @number = number
      @at = at
      @metric = threshold.metric
      @limit_kb = threshold.limit_kb
      @scope = threshold.scope
      @value_kb = value_kb
      @generation_key = generation_key
      @sources = sources
      @totals = totals
      @action_taken = action_taken
    end

    def summary
      "##{@number} #{@metric}=#{@value_kb}kB >= limit=#{@limit_kb}kB " \
        "scope=#{@scope} gen=#{@generation_key.inspect} sources=#{@sources.size} " \
        "action=#{@action_taken ? 'requested' : 'none'}"
    end

    def mark_action!
      @action_taken = true
    end

    def to_h
      {
        number: @number,
        at: @at,
        metric: @metric,
        limit_kb: @limit_kb,
        value_kb: @value_kb,
        scope: @scope,
        generation_key: @generation_key,
        sources: @sources,
        totals: @totals,
        action_taken: @action_taken,
      }
    end
  end

  # Samples worker memory in the MONITOR process on a slow timer, keeps the
  # PID-attributed {MemoryLedger} current, evaluates the configured
  # {MemoryThreshold} and — only after a sustained breach and outside the
  # cooldown/pending window — asks the server to start a refork candidate.
  #
  # The monitor never sends signals to workers and never touches the request
  # path: sampling reads one kernel-aggregated +smaps_rollup+ per child at a
  # multi-second cadence, which costs well under 5% of one CPU core.
  #
  # Every collaborator (clock, proc root, reader, sampler, action, pending
  # predicate, logger) is injectable, so the whole incident can be reproduced
  # deterministically with crafted rollups and a recording action.
  class MemoryMonitor
    MAX_ALERTS = 32

    attr_reader :ledger, :threshold, :interval, :cooldown, :debounce,
                :alerts, :logger, :clock, :proc_root, :reader,
                :status_path, :caliber_path, :withdraw_path, :stats,
                :last_tick_at, :tick_count

    attr_accessor :enabled, :sampler, :action, :candidate_pending

    def enabled?
      @enabled
    end

    def initialize(limit_kb = nil, metric: :pss, scope: :current_generation,
                   interval: 2.0, cooldown: 30.0, debounce: 2,
                   ledger: nil, threshold: nil, logger: nil,
                   clock: nil, proc_root: "/proc", reader: nil,
                   status_path: nil, caliber_path: nil, withdraw_path: nil,
                   on_alert: nil, candidate_pending: nil,
                   current_generation: nil)
      @clock = clock || -> { Pitchfork.time_now }
      @ledger = ledger || MemoryLedger.new(clock: @clock)
      @threshold = threshold ||
        (limit_kb.nil? ? nil : MemoryThreshold.new(limit_kb, metric: metric, scope: scope))

      @interval = Float(interval)
      raise ArgumentError, "interval must be positive" unless @interval > 0
      @cooldown = Float(cooldown)
      raise ArgumentError, "cooldown must be non-negative" if @cooldown.negative?
      @debounce = Integer(debounce)
      raise ArgumentError, "debounce must be >= 1" unless @debounce >= 1

      @logger = logger || Logger.new($stderr)
      @proc_root = proc_root
      @reader = reader
      @status_path = status_path
      @caliber_path = caliber_path
      @withdraw_path = withdraw_path

      @action = on_alert
      @candidate_pending = candidate_pending || -> { false }
      @generation_key = current_generation

      @enabled = true
      @alerts = []
      @alert_number = 0
      @action_count = 0
      @breach_streak = 0
      @last_alert_at = nil
      @last_tick_at = nil
      @tick_count = 0
      @stats = {
        ticks: 0, samples: 0, sample_errors: 0, alerts: 0,
        actions: 0, suppressed: 0, caliber_reloads: 0, withdrawals: 0,
      }
      @caliber_raw = nil
      @withdraw_seen = Set.new
    end

    # Binds the monitor to the running {HttpServer}: supplies the current
    # generation coordinate and routes alerts through the server's safe
    # refork-candidate request.  Called once from +HttpServer#start+.
    def attach(server, logger: nil)
      @server = server
      @logger = logger if logger
      @generation_key ||= -> do
        if Pitchfork::SharedMemory.respond_to?(:current_generation) &&
           Pitchfork::SharedMemory::PAGES.any?
          [Pitchfork::SharedMemory.current_version,
           Pitchfork::SharedMemory.current_generation]
        elsif server.respond_to?(:children) && server.children&.mold
          [server.children.mold.version, server.children.mold.generation]
        end
      end
      @action ||= ->(alert) { server.request_memory_candidate!(alert) }
      @candidate_pending ||= -> { server.children&.pending_promotion? }
      self
    end

    attr_reader :server

    # Applies a new alert caliber at runtime (the maintenance "change the
    # alert definition" lever).  Resets the debounce streak so a caliber
    # switch is evaluated from a clean state.
    def apply_caliber(attrs)
      return nil unless @threshold

      @threshold.update!(
        limit_kb: attrs[:limit_kb] || attrs["limit_kb"],
        metric: attrs[:metric] || attrs["metric"],
        scope: attrs[:scope] || attrs["scope"],
        enabled: attrs.key?(:enabled) ? attrs[:enabled] : attrs["enabled"]
      )
      @breach_streak = 0
      @stats[:caliber_reloads] += 1
      @logger.info("pitchfork memory caliber updated #{@threshold.to_h.inspect}")
      @threshold
    end

    # Withdraws a report through the control API (used by the withdrawal
    # control file and by probes).
    def withdraw_source(pid: nil, id: nil, reason: "report withdrawn")
      report = @ledger.withdraw(pid: pid, id: id, reason: reason)
      @stats[:withdrawals] += 1 if report
      report
    end

    # Removes the reading of a child the monitor has just reaped.
    def reap_child(child)
      return unless child.respond_to?(:pid) && child.pid
      @ledger.reap(child.pid)
    end

    # Runs one sampling + evaluation pass.  Returns the {MemoryAlert} emitted
    # by this tick, or +nil+.  +children+ may be an Array of worker-like
    # objects or a {Pitchfork::Children} collection (which implements #each
    # but is not an Array).
    def tick!(children = nil)
      return nil unless @enabled

      now = @clock.call
      reload_control_files!

      sources = normalize_sources(children)
      reports = collect_reports(sources)
      reports.each { |report| @ledger.publish(report) }

      if children && @sampler.nil?
        known_pids = sources.filter_map { |child| child.pid if child.respond_to?(:pid) && !child.pid.nil? }
        @ledger.prune_alive!(known_pids)
      end

      alert = evaluate!(now)
      write_status!(now) if @status_path

      @last_tick_at = now
      @tick_count += 1
      @stats[:ticks] += 1
      alert
    end

    def action_count
      @action_count
    end

    private

    # Normalizes the process collection handed by the server into an Array of
    # child objects.  {Pitchfork::Children} intentionally does not include
    # Enumerable and has no #to_a, so Array(children) would wrap it.
    def normalize_sources(children)
      return [] if children.nil?
      return children if children.is_a?(Array)
      if children.respond_to?(:each)
        result = []
        children.each { |child| result << child }
        result
      else
        Array(children)
      end
    end

    def collect_reports(children)
      if @sampler
        sampled = @sampler.call(self)
        return Array(sampled)
      end

      return [] if children.nil?

      Array(children).filter_map do |child|
        next unless child.respond_to?(:pid) && child.pid

        begin
          meminfo = Pitchfork::MemInfo.new(
            child.pid, proc_root: @proc_root, reader: @reader, clock: @clock
          )
          @stats[:samples] += 1
          MemoryReport.from_meminfo(
            meminfo,
            pid: child.pid,
            nr: child.respond_to?(:nr) ? child.nr : nil,
            generation: child.respond_to?(:generation) ? child.generation : 0,
            version: child.respond_to?(:version) ? child.version : 0,
            kind: child_kind(child),
            sequence: @ledger.next_sequence
          )
        rescue SystemCallError => error
          # The process may have exited between enumeration and read; drop
          # its stale reading and keep sampling the rest.
          @stats[:sample_errors] += 1
          @ledger.reap(child.pid)
          @logger.debug("memory sample failed for pid=#{child.pid}: #{error.class}")
          nil
        end
      end
    end

    def child_kind(child)
      return :mold if child.respond_to?(:mold?) && child.mold?
      return :service if child.respond_to?(:service?) && child.service?
      :worker
    end

    def generation_key
      key = @generation_key
      key.respond_to?(:call) ? key.call : key
    end

    def evaluate!(now)
      return nil unless @threshold

      key = @threshold.scope == :current_generation ? generation_key : nil
      reports = @ledger.active_reports(
        version: key&.first, generation: key&.last
      )
      totals = MemoryTotals.new(reports)

      unless @threshold.breached?(totals)
        @breach_streak = 0
        return nil
      end

      @breach_streak += 1
      unless @breach_streak >= @debounce
        @stats[:suppressed] += 1
        return nil
      end

      if @last_alert_at && (now - @last_alert_at) < @cooldown
        @stats[:suppressed] += 1
        return nil
      end

      if candidate_pending?
        @stats[:suppressed] += 1
        return nil
      end

      fire_alert!(totals, reports, key, now)
    end

    def candidate_pending?
      predicate = @candidate_pending
      predicate.respond_to?(:call) ? predicate.call : !predicate.nil?
    rescue => error
      @logger.debug("memory candidate predicate error: #{error.class}: #{error.message}")
      false
    end

    def fire_alert!(totals, reports, key, now)
      @alert_number += 1
      alert = MemoryAlert.new(
        number: @alert_number,
        at: now,
        threshold: @threshold,
        value_kb: totals.value(@threshold.metric),
        generation_key: key,
        sources: reports.map { |report| report.to_h.slice(:pid, :kind, :nr, :version, :generation, :rss_kb, :pss_kb, :shared_kb) },
        totals: totals.to_h,
        action_taken: false
      )

      begin
        if @action
          @action.call(alert)
          alert.mark_action!
          @action_count += 1
          @stats[:actions] += 1
        end
      rescue => error
        Pitchfork.log_error(@logger, "memory alert action error", error)
      end

      @alerts << alert
      @alerts.shift if @alerts.size > MAX_ALERTS
      @last_alert_at = now
      @stats[:alerts] += 1
      @logger.warn("pitchfork memory alert #{alert.summary}")
      alert
    end

    def reload_control_files!
      reload_caliber_file!
      reload_withdraw_file!
    end

    def reload_caliber_file!
      return unless @caliber_path && File.file?(@caliber_path)

      raw = File.read(@caliber_path)
      return if raw == @caliber_raw

      @caliber_raw = raw
      attrs = JSON.parse(raw)
      apply_caliber(attrs.is_a?(Hash) ? attrs : {})
    rescue JSON::ParserError => error
      @logger.error("invalid memory caliber file #{@caliber_path}: #{error.message}")
    rescue => error
      Pitchfork.log_error(@logger, "memory caliber reload error", error)
    end

    def reload_withdraw_file!
      return unless @withdraw_path && File.file?(@withdraw_path)

      entries = JSON.parse(File.read(@withdraw_path))
      Array(entries).each do |entry|
        token = JSON.generate(entry)
        next if @withdraw_seen.include?(token)

        @withdraw_seen << token
        case entry
        when Integer, String
          withdraw_source(pid: entry.to_i) if entry.is_a?(Integer) || entry.to_s.match?(/\A\d+\z/)
          withdraw_source(id: entry.to_s) unless entry.is_a?(Integer)
        when Hash
          withdraw_source(pid: entry["pid"] || entry[:pid],
                          id: entry["id"] || entry[:id],
                          reason: entry["reason"] || entry[:reason] || "withdraw control file")
        end
      end
    rescue JSON::ParserError => error
      @logger.error("invalid memory withdrawal file #{@withdraw_path}: #{error.message}")
    rescue => error
      Pitchfork.log_error(@logger, "memory withdrawal reload error", error)
    end

    def status_snapshot!(now = @clock.call)
      {
        generated_at: now,
        monitor_pid: Process.pid,
        enabled: @enabled,
        interval_s: @interval,
        cooldown_s: @cooldown,
        debounce: @debounce,
        caliber: @threshold ? @threshold.to_h : nil,
        stats: @stats.dup,
        action_count: @action_count,
        alerts: @alerts.map(&:to_h),
        **@ledger.snapshot(current_generation: generation_key)
      }
    end

    def write_status!(now)
      path = @status_path
      return unless path

      json = JSON.pretty_generate(status_snapshot!(now))
      tmp = "#{path}.tmp.#{Process.pid}"
      File.write(tmp, json)
      File.rename(tmp, path)
    rescue => error
      File.unlink(tmp) if defined?(tmp) && File.exist?(tmp)
      Pitchfork.log_error(@logger, "memory status write error", error)
    end
  end
end
