# frozen_string_literal: true

module Pitchfork
  # Reads the aggregated memory accounting of a single process from
  # `/proc/<pid>/smaps_rollup`.
  #
  # The counters are kernel maintained and already aggregate every mapping of
  # the process.  In particular +pss+ apportions shared pages proportionally
  # across the processes mapping them, whereas +shared_memory+
  # (+Shared_Clean+ + +Shared_Dirty+) reports the full shared footprint of
  # *this* process: summing it across several workers (or across two
  # generations that still share CoW pages) counts the same physical pages
  # several times.  Use +pss+ when attributing memory across a fleet of
  # workers.
  #
  # The proc root and the file reader/clock are injectable so the parsing and
  # attribution logic can be exercised with crafted rollups without a real
  # `/proc`.
  class MemInfo
    attr_reader :pid, :rss, :pss, :shared_memory
    attr_reader :shared_clean, :shared_dirty,
                :private_clean, :private_dirty, :private_memory,
                :collected_at, :proc_root

    def initialize(pid, proc_root: "/proc", reader: nil, clock: nil)
      @pid = pid
      @proc_root = proc_root
      @reader = reader || ->(path) { File.read(path) }
      @clock = clock || -> { Pitchfork.time_now }
      update
    end

    def cow_efficiency(parent_meminfo)
      shared_memory.to_f / parent_meminfo.rss * 100.0
    end

    def rollup_path
      File.join(@proc_root.to_s, @pid.to_s, "smaps_rollup")
    end

    def update
      info = parse(@reader.call(rollup_path))
      @pss = info.fetch(:Pss, 0).to_i
      @rss = info.fetch(:Rss, 0).to_i
      @shared_clean = info.fetch(:Shared_Clean, 0).to_i
      @shared_dirty = info.fetch(:Shared_Dirty, 0).to_i
      @private_clean = info.fetch(:Private_Clean, 0).to_i
      @private_dirty = info.fetch(:Private_Dirty, 0).to_i
      @shared_memory = @shared_clean + @shared_dirty
      @private_memory = @private_clean + @private_dirty
      @collected_at = @clock.call
      self
    end

    # The same counters as a plain hash, with +_kb+ suffixes to make the
    # unit explicit at the monitoring boundary.
    def to_h
      {
        pid: @pid,
        rss_kb: @rss,
        pss_kb: @pss,
        shared_clean_kb: @shared_clean,
        shared_dirty_kb: @shared_dirty,
        shared_kb: @shared_memory,
        private_clean_kb: @private_clean,
        private_dirty_kb: @private_dirty,
        private_kb: @private_memory,
        observed_at: @collected_at,
      }
    end

    # Parses a +smaps_rollup+ document into a symbol-keyed hash of kB values,
    # using the exact same grammar as the live reader.
    def self.parse_rollup(rollup)
      parse_text(rollup)
    end

    # Builds a +MemInfo+ backed by an in-memory rollup document instead of
    # the filesystem, useful for probes and unit tests.
    def self.from_rollup(pid, rollup, clock: nil)
      new(pid, reader: ->(_path) { rollup }, clock: clock)
    end

    def self.parse_text(rollup)
      fields = {}
      rollup.each_line do |line|
        if (matchdata = line.match(/(?<field>\w+)\:\s+(?<size>\d+) kB$/))
          fields[matchdata[:field].to_sym] = matchdata[:size].to_i
        end
      end
      fields
    end

    private

    def parse(rollup)
      self.class.parse_text(rollup)
    end
  end
end
