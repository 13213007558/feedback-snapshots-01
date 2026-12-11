# frozen_string_literal: true

module Pitchfork
  # One memory reading attributed to a concrete operating-system process and
  # to the Pitchfork generation/slot that owns it.
  #
  # The stable identity of a memory source is the PID, never the worker slot
  # number (+nr+): slots are reused by a new generation while the previous
  # generation's workers are still draining their in-flight requests.  Keying
  # readings by slot would attach the old generation's shared pages to the
  # new generation (the double-counting incident this module prevents).
  #
  # A report starts active.  A maintenance report can be withdrawn
  # (+withdraw!+); withdrawn reports remain inspectable as objects but are
  # excluded from every aggregate and alert evaluation.
  class MemoryReport
    METRICS = %i[rss pss shared private].freeze
    KINDS = %i[worker mold service].freeze

    attr_reader :id, :pid, :nr, :generation, :version, :kind, :sequence,
                :rss_kb, :pss_kb,
                :shared_clean_kb, :shared_dirty_kb,
                :private_clean_kb, :private_dirty_kb,
                :observed_at, :withdrawn_at, :withdraw_reason

    def initialize(pid:, rss_kb:, pss_kb:,
                   shared_clean_kb: 0, shared_dirty_kb: 0,
                   private_clean_kb: 0, private_dirty_kb: 0,
                   nr: nil, generation: 0, version: 0, kind: :worker,
                   sequence: 0, observed_at: nil, id: nil)
      raise ArgumentError, "pid is required" if pid.nil?

      @pid = pid.to_i
      @rss_kb = Integer(rss_kb)
      @pss_kb = Integer(pss_kb)
      @shared_clean_kb = Integer(shared_clean_kb)
      @shared_dirty_kb = Integer(shared_dirty_kb)
      @private_clean_kb = Integer(private_clean_kb)
      @private_dirty_kb = Integer(private_dirty_kb)

      @nr = nr
      @generation = Integer(generation || 0)
      @version = Integer(version || 0)
      @kind = kind.to_sym
      unless KINDS.include?(@kind)
        raise ArgumentError, "unknown report kind #{kind.inspect}"
      end

      @sequence = Integer(sequence || 0)
      @observed_at = observed_at
      @id = id || "#{@kind}-pid#{@pid}-v#{@version}.g#{@generation}-seq#{@sequence}"
      @withdrawn_at = nil
      @withdraw_reason = nil
    end

    # Builds a report from a {MemInfo} reading of the same PID.  The reading
    # values are copied at construction time, so later +MemInfo#update+ calls
    # cannot mutate an already published report.
    def self.from_meminfo(meminfo, pid:, nr: nil, generation: 0, version: 0,
                         kind: :worker, sequence: 0)
      new(
        pid: pid,
        rss_kb: meminfo.rss,
        pss_kb: meminfo.pss,
        shared_clean_kb: meminfo.shared_clean,
        shared_dirty_kb: meminfo.shared_dirty,
        private_clean_kb: meminfo.private_clean,
        private_dirty_kb: meminfo.private_dirty,
        nr: nr, generation: generation, version: version, kind: kind,
        sequence: sequence, observed_at: meminfo.collected_at
      )
    end

    def shared_kb
      @shared_clean_kb + @shared_dirty_kb
    end

    def private_kb
      @private_clean_kb + @private_dirty_kb
    end

    # Returns the counter behind one of the supported alert calibers.
    def metric_value(metric)
      case metric.to_sym
      when :rss then @rss_kb
      when :pss then @pss_kb
      when :shared then shared_kb
      when :private then private_kb
      else
        raise ArgumentError, "unknown memory metric #{metric.inspect} (expected #{METRICS.inspect})"
      end
    end

    def active?
      @withdrawn_at.nil?
    end

    def withdrawn?
      !active?
    end

    # Marks the report as withdrawn.  Returns +true+ the first time and
    # +false+ if it was already withdrawn (withdrawal is idempotent).
    def withdraw!(reason: nil, at: nil)
      return false if withdrawn?

      @withdrawn_at = at || Pitchfork.time_now
      @withdraw_reason = reason
      true
    end

    # The generation coordinate used to group readings of one rollout.
    def generation_key
      [@version, @generation].freeze
    end

    def current_generation?(key)
      key.nil? || generation_key == key
    end

    def to_h
      {
        id: @id,
        pid: @pid,
        kind: @kind,
        nr: @nr,
        version: @version,
        generation: @generation,
        sequence: @sequence,
        rss_kb: @rss_kb,
        pss_kb: @pss_kb,
        shared_clean_kb: @shared_clean_kb,
        shared_dirty_kb: @shared_dirty_kb,
        shared_kb: shared_kb,
        private_clean_kb: @private_clean_kb,
        private_dirty_kb: @private_dirty_kb,
        private_kb: private_kb,
        observed_at: @observed_at,
        active: active?,
        withdrawn_at: @withdrawn_at,
        withdraw_reason: @withdraw_reason,
      }
    end
  end
end
