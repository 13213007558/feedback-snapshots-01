# frozen_string_literal: true

require "fileutils"
require "json"
require "tmpdir"

module Faktory
  module Archive
    ##
    # Storage adapter for the archive membership ledger.
    #
    # The ledger is the source of truth for which follow-up pages a catalog
    # instance has accepted and which unique results have arrived. It is kept
    # outside the Faktory brokers because OSS Faktory has no key/value state
    # and the two brokers are independent; the adapter lets an application use
    # an in-process store for tests, a shared file for co-located production
    # containers, or a custom Redis/DB implementation.
    class Store
      # Load the current state hash.
      def load
        raise NotImplementedError
      end

      # Exclusive read-modify-write transaction. The block receives the mutable
      # state hash and its return value is ignored; the state is persisted when
      # the block returns normally. Must serialize concurrent callers across
      # threads and processes/containers sharing the store.
      def mutate
        raise NotImplementedError
      end
    end

    ##
    # Thread-safe in-process store used by unit tests and single-process runs.
    class MemoryStore < Store
      def initialize(state = nil)
        @state = state || Ledger.empty_state
        @mutex = Mutex.new
      end

      def load
        @mutex.synchronize { deep_copy(@state) }
      end

      def mutate
        @mutex.synchronize do
          state = deep_copy(@state)
          result = yield(state)
          @state = deep_copy(state)
          result
        end
      end

      private

      def deep_copy(value)
        JSON.parse(JSON.generate(value))
      end
    end

    ##
    # JSON-file store with atomic replacement and an advisory lock.
    #
    # Works across multiple containers that bind-mount the same work directory
    # (the laboratory topology and shared-volume deployments). A process-wide
    # mutex serializes threads; +flock+ on a sidecar lock file serializes
    # separate processes/containers. Writes go to a temp file and are renamed
    # into place so readers never observe a partial JSON document.
    class FileStore < Store
      LOCK_TIMEOUT = 30

      attr_reader :path, :lock_path

      def initialize(path, lock_path: nil)
        @path = File.expand_path(path)
        @lock_path = lock_path || "#{@path}.lock"
        @mutex = Mutex.new
        FileUtils.mkdir_p(File.dirname(@path))
        unless File.exist?(@path)
          File.write(@path, JSON.generate(Ledger.empty_state))
        end
      end

      def load
        @mutex.synchronize { read_state }
      end

      def mutate
        @mutex.synchronize do
          with_file_lock do
            state = read_state
            result = yield(state)
            write_atomic(state)
            result
          end
        end
      end

      # Create a private temporary file in the same directory so +rename+ is
      # atomic on the same filesystem.
      def write_atomic(state)
        dir = File.dirname(@path)
        temp = File.join(dir, ".#{File.basename(@path)}.#{Process.pid}.#{Thread.current.object_id}.tmp")
        File.open(temp, File::WRONLY | File::CREAT | File::TRUNC, 0o644) do |io|
          io.write(JSON.generate(state))
          io.flush
          io.fsync rescue nil
        end
        File.rename(temp, @path)
      rescue StandardError
        File.unlink(temp) if temp && File.exist?(temp)
        raise
      end

      private

      def read_state
        return Ledger.empty_state unless File.exist?(@path)
        raw = File.read(@path)
        return Ledger.empty_state if raw.strip.empty?
        parsed = JSON.parse(raw)
        parsed.is_a?(Hash) ? parsed : Ledger.empty_state
      rescue JSON::ParserError
        # A torn file should never happen thanks to atomic rename, but keep
        # the ledger available rather than crashing a production worker.
        backup = "#{@path}.corrupt-#{Time.now.to_i}"
        FileUtils.cp(@path, backup)
        Ledger.empty_state
      end

      def with_file_lock
        lock_io = File.open(@lock_path, File::RDWR | File::CREAT, 0o644)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LOCK_TIMEOUT
        loop do
          if lock_io.flock(File::LOCK_EX | File::LOCK_NB)
            break
          end
          raise ArchiveError, "timed out waiting for ledger lock #{@lock_path}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
          sleep 0.02
        end
        begin
          yield
        ensure
          lock_io.flock(File::LOCK_UN) rescue nil
          lock_io.close rescue nil
        end
      end
    end
  end
end
