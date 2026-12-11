# frozen_string_literal: true

require "fileutils"
require "json"

module Faktory
  module Deadline
    ##
    # Storage adapter for the deadline ledger.
    #
    # Two independent brokers have no shared state, so the admission and result
    # records live outside them. A single process can use MemoryStore; several
    # containers that share a work volume can use FileStore. Implementations
    # must serialize concurrent readers/writers.
    class Store
      def load
        raise NotImplementedError
      end

      # Exclusive read-modify-write. The block receives the mutable state hash;
      # the state is persisted when it returns normally.
      def mutate
        raise NotImplementedError
      end
    end

    class MemoryStore < Store
      def initialize(state = nil)
        @state = state || Deadline.empty_state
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
    # JSON-file store with atomic replacement and an advisory +flock+.
    #
    # A process-wide mutex serializes threads and the sidecar lock file
    # serializes separate processes/containers. Writes go through a private
    # temporary file plus +rename+ so readers never observe a partial document.
    class FileStore < Store
      LOCK_TIMEOUT = 30

      attr_reader :path, :lock_path

      def initialize(path, lock_path: nil)
        @path = File.expand_path(path)
        @lock_path = lock_path || "#{@path}.lock"
        @mutex = Mutex.new
        FileUtils.mkdir_p(File.dirname(@path))
        File.write(@path, JSON.generate(Deadline.empty_state)) unless File.exist?(@path)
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

      private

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

      def read_state
        return Deadline.empty_state unless File.exist?(@path)
        raw = File.read(@path)
        return Deadline.empty_state if raw.strip.empty?
        parsed = JSON.parse(raw)
        parsed.is_a?(Hash) ? parsed : Deadline.empty_state
      rescue JSON::ParserError
        backup = "#{@path}.corrupt-#{Time.now.to_i}"
        FileUtils.cp(@path, backup) if File.exist?(@path)
        Deadline.empty_state
      end

      def with_file_lock
        lock_io = File.open(@lock_path, File::RDWR | File::CREAT, 0o644)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LOCK_TIMEOUT
        until lock_io.flock(File::LOCK_EX | File::LOCK_NB)
          if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
            raise Error, "timed out waiting for deadline ledger lock #{@lock_path}"
          end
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
