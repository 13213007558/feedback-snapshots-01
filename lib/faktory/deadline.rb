# frozen_string_literal: true

require "time"
require "faktory/client"

module Faktory
  ##
  # Absolute business result deadlines for archived artifacts.
  #
  # A result deadline is an *absolute instant*, not a lease duration and not
  # "the default of whichever worker group is running". The worker that runs a
  # job decides whether the business result may still be submitted by comparing
  # the wall clock with that instant; the broker that accepted the job, the
  # client version and the shard which happens to run it are irrelevant.
  #
  # This is what keeps a short artifact that already expired from being
  # "re-timed" by a newer worker group during a cutover, and keeps a slow job
  # that was legitimately started before its deadline from being withdrawn
  # early by the old side.
  #
  # Two independent Faktory brokers share no key/value state, so admission and
  # result records live in a {Ledger} outside the brokers.
  module Deadline
    class Error < Faktory::BaseError; end

    # The job carries no usable deadline metadata.
    class MissingDeadline < Error; end

    # The artifact's absolute deadline passed before this attempt could start.
    class Expired < Error
      attr_reader :key, :deadline_at

      def initialize(key, deadline_at)
        @key = key
        @deadline_at = deadline_at
        super("artifact #{key.inspect} expired at #{Deadline.iso8601(deadline_at)}")
      end
    end

    # Another live worker already owns this artifact identity.
    class AlreadyRunning < Error
      attr_reader :key

      def initialize(key)
        @key = key
        super("artifact #{key.inspect} is already being produced")
      end
    end

    # A committed result cannot be replaced or withdrawn.
    class AlreadyCommitted < Error
      attr_reader :key

      def initialize(key)
        @key = key
        super("artifact #{key.inspect} already has a committed result")
      end
    end

    # RFC3339/ISO-8601 with an explicit zone. A timestamp without a zone is
    # ambiguous across the two worker groups and is rejected rather than
    # interpreted in the local process time zone.
    ZONE_RE = /(?:Z|[+-]\d{2}:?\d{2})\z/
    EPOCH_THRESHOLD = 1_000_000_000

    module_function

    # Parse a deadline value into an absolute Unix epoch (Float). Accepts a
    # Time, DateTime, Date, Numeric epoch (seconds or milliseconds) or a
    # zoned RFC3339 string. Returns nil for nil.
    def epoch(value)
      return nil if value.nil?

      case value
      when Time
        value.to_f
      when DateTime
        value.to_time.to_f
      when Date
        Time.utc(value.year, value.month, value.day).to_f
      when String
        parse_string(value)
      when Numeric
        number = value.to_f
        number >= EPOCH_THRESHOLD * 1000 ? number / 1000.0 : number
      else
        if value.respond_to?(:to_time)
          value.to_time.to_f
        elsif value.respond_to?(:to_f)
          value.to_f
        else
          raise ArgumentError, "unsupported deadline value: #{value.inspect}"
        end
      end
    end

    def parse_string(value)
      string = value.to_s.strip
      return nil if string.empty?
      return string.to_f if string.match?(/\A-?\d+(?:\.\d+)?\z/)

      unless string.match?(ZONE_RE)
        raise ArgumentError, "deadline #{string.inspect} has no UTC offset"
      end

      Time.iso8601(string).to_f
    rescue ArgumentError => ex
      raise ArgumentError, "unparseable deadline #{value.inspect}: #{ex.message}"
    end

    # Render an epoch as canonical UTC RFC3339 with nanosecond precision so
    # both worker groups serialize the same instant identically.
    def iso8601(value)
      Time.at(epoch(value)).utc.strftime("%Y-%m-%dT%H:%M:%S.%9NZ")
    end

    # Epoch seconds. Kept behind an injectable clock so tests and staged
    # cutovers can pin "now" without patching Time globally.
    def now
      @clock ? @clock.call : Time.now.to_f
    end

    def clock
      @clock
    end

    def clock=(clock)
      @clock = clock
    end

    # True when the absolute instant +deadline+ has passed at +at+.
    # A job exactly on its deadline is still allowed; the instant after it has
    # expired. This is the only expiry rule used by every path.
    def expired?(deadline, at: now)
      deadline_at = epoch(deadline)
      return false if deadline_at.nil?

      at > deadline_at
    end

    # Seconds remaining before the deadline; negative once expired.
    def remaining(deadline, at: now)
      deadline_at = epoch(deadline)
      return nil if deadline_at.nil?

      deadline_at - at
    end

    # The artifact identity carried by a job payload. Dual-written copies of
    # the same business artifact normally share a jid; an application that
    # mints per-broker jids supplies +custom["result_key"]+ instead.
    def artifact_key(payload)
      custom = payload["custom"] || {}
      key = custom["result_key"] || payload["result_key"] || payload["jid"]
      raise MissingDeadline, "job payload has no artifact identity" if key.to_s.empty?
      key.to_s
    end

    # The absolute deadline carried by a job payload, if any.
    #
    # Faktory keeps the +custom+ hash but drops unknown top-level fields, so
    # +custom["deadline_at"]+ is the authoritative location. The top-level
    # field is still read for in-process/fake payloads and old producers.
    def from_payload(payload)
      custom = payload["custom"] || {}
      value = custom["deadline_at"] || payload["deadline_at"]
      return nil if value.nil? || value.to_s.empty?
      iso8601(value)
    end

    def ledger
      @ledger ||= Ledger.new(
        ENV["FAKTORY_DEADLINE_LEDGER"] ? FileStore.new(ENV["FAKTORY_DEADLINE_LEDGER"]) : MemoryStore.new
      )
    end

    def ledger=(ledger)
      @ledger = ledger
    end

    # The empty ledger document. Defined here because the stores and the
    # ledger both reference it.
    def empty_state
      {"schema" => "faktory-deadline-ledger/1", "artifacts" => {}}
    end

    # Build a ledger backed by a JSON file (shared volume / lab work dir).
    def file_ledger(path, lock_path: nil, claim_lease: Ledger::DEFAULT_CLAIM_LEASE)
      Ledger.new(FileStore.new(path, lock_path: lock_path), claim_lease: claim_lease)
    end

    # Build a ledger held in this process (tests, single-container runs).
    def memory_ledger(state = nil, claim_lease: Ledger::DEFAULT_CLAIM_LEASE)
      Ledger.new(MemoryStore.new(state), claim_lease: claim_lease)
    end

    # The deadline context of the job currently executing on this thread.
    def current
      Thread.current[:faktory_deadline_context]
    end
  end
end

require "faktory/deadline/store"
require "faktory/deadline/decision"
require "faktory/deadline/ledger"
require "faktory/deadline/context"
require "faktory/deadline/job"
require "faktory/deadline/result"
require "faktory/deadline/receipt"
require "faktory/deadline/plan"
require "faktory/deadline/client"
require "faktory/deadline/archive"
require "faktory/deadline/middleware"

# The chains are touched unconditionally, like the i18n and batch middleware:
# a worker process registers both, and a plain client process still needs the
# client stamp so a dual-write carries the already-admitted deadline.
Faktory.client_middleware do |chain|
  chain.add Faktory::Deadline::Client
end

Faktory.worker_middleware do |chain|
  chain.add Faktory::Deadline::Worker
end
