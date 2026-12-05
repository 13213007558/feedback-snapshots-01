# frozen_string_literal: true

class Redis
  # Optional, opt-in TTL migration contract for the two key-migration paths
  # redis-rb provides:
  #
  # * {Redis#copy} — the server-side `COPY` command, which carries the source
  #   record's absolute expiry onto the destination;
  # * {Redis#dump} / {Redis#restore} — maintenance snapshots. `DUMP` serializes
  #   only the value (it carries no expiry), so `RESTORE` must be given the
  #   approved lifetime explicitly.
  #
  # The contract is additive: the existing command methods keep their exact
  # behavior when called directly (`redis.copy` / `redis.restore`), and nothing
  # changes unless a caller wraps a client in `Redis::TtlMigration`.
  #
  #   migration = Redis::TtlMigration.new(redis)
  #   result = migration.copy("source-key", "destination-key")
  #   result = migration.restore_snapshot("source-key", "destination-key")
  #
  # Every admission decision starts from an actual `PTTL` reading of the source:
  #
  # * `-1` — the source exists with no expiry, classified `:permanent`;
  # * `-2` — the source does not exist, classified `:missing`;
  # * a non-negative integer — the remaining lifetime in milliseconds,
  #   classified `:limited`;
  # * an error reply, a transport failure or any unexpected reply — classified
  #   `:unconfirmed`. Sampling failures fail closed: no destination write is
  #   issued.
  #
  # A limited approval anchors the source deadline on the injected contract
  # clock (`read_at_ms + pttl`). The delivery step re-checks that deadline at
  # write time: when the controllable clock has advanced past it — for example
  # the snapshot was taken while the key was alive and the late `RESTORE` is
  # queued behind a pause — the attempt is denied with `:expired`. The read-time
  # remaining duration is never replayed verbatim as a fresh relative TTL.
  # For the DUMP/RESTORE path the anchored deadline is passed to `RESTORE` as an
  # absolute millisecond timestamp together with `ABSTTL`, so the destination
  # expiry follows the source record's original deadline and the migration
  # window only shrinks the remaining lifetime.
  #
  # Destination conflicts are non-destructive by default. An already existing
  # destination yields `:destination_exists` and no write command is sent.
  # Pass `replace: true` only when replacing the target is explicitly approved;
  # it adds `REPLACE` to the underlying `COPY` / `RESTORE` command.
  class TtlMigration
    # Millisecond time source for deadline math. Inject a controllable clock in
    # tests or in deployments whose time base must be shared with the fake or
    # the maintenance scheduler.
    class Clock
      # @return [Integer] current time in milliseconds since the UNIX epoch
      def now_ms
        (Time.now.utc.to_f * 1000).floor
      end
    end

    # The approved lifetime of one source record, derived from its actual
    # `PTTL` reading. Instances are produced by {TtlMigration#approve} and can be
    # carried across a DUMP-to-RESTORE gap by maintenance scripts.
    class Approval
      # The four sample classifications.
      STATES = %i[permanent limited missing unconfirmed].freeze

      # @return [String] source key the reading was taken from
      attr_reader :source
      # @return [Symbol] `:permanent`, `:limited`, `:missing` or `:unconfirmed`
      attr_reader :state
      # @return [Integer, nil] the raw `PTTL` reply (`-1`, `-2` or remaining ms)
      attr_reader :reading
      # @return [Integer] contract-clock reading (ms) at sample time
      attr_reader :read_at_ms
      # @return [Integer, nil] remaining milliseconds reported by `PTTL`
      attr_reader :remaining_ms
      # @return [Integer, nil] absolute source deadline on the contract clock (ms)
      attr_reader :expires_at_ms
      # @return [StandardError, nil] error captured when the sample is unconfirmable
      attr_reader :error
      # @return [Symbol, nil] machine-readable detail for unexpected readings
      attr_reader :detail

      private_class_method :new

      # @api private
      def self.permanent(source, read_at_ms)
        new(source, :permanent, read_at_ms, reading: -1)
      end

      # @api private
      def self.limited(source, reading:, read_at_ms:)
        new(source, :limited, read_at_ms,
            reading: reading, remaining_ms: reading,
            expires_at_ms: read_at_ms + reading)
      end

      # @api private
      def self.missing(source, reading:, read_at_ms:)
        new(source, :missing, read_at_ms, reading: reading)
      end

      # @api private
      def self.unconfirmed(source, read_at_ms:, reading: nil, error: nil, detail: nil)
        new(source, :unconfirmed, read_at_ms,
            reading: reading, error: error, detail: detail)
      end

      # @return [Boolean] whether the source is a permanent key (`PTTL` == -1)
      def permanent?
        state == :permanent
      end

      # @return [Boolean] whether the source has a finite approved lifetime
      def limited?
        state == :limited
      end

      # @return [Boolean] whether the source was absent (`PTTL` == -2)
      def missing?
        state == :missing
      end

      # @return [Boolean] whether the lifetime could not be confirmed
      def unconfirmed?
        state == :unconfirmed
      end

      # @return [Boolean] whether the source is a record the contract may migrate
      def migratable?
        permanent? || limited?
      end

      # Remaining milliseconds against a fresh clock reading.
      #
      # @param now_ms [Integer] current contract-clock reading
      # @return [Integer, nil] milliseconds until the anchored deadline
      def remaining_at(now_ms)
        return nil unless limited?

        expires_at_ms - now_ms
      end

      # @param now_ms [Integer] current contract-clock reading
      # @return [Boolean] whether the anchored source deadline has passed
      def expired_at?(now_ms)
        limited? && expires_at_ms <= now_ms
      end

      # The `ttl` argument and absolute flag for `RESTORE`.
      #
      # Permanent records restore with `0` (Redis keeps the key without expiry).
      # Limited records restore with the anchored absolute deadline plus
      # `ABSTTL`; the read-time remaining value is never reused.
      #
      # @return [Array(Integer, Boolean)] `[ttl_argument, absolute?]`
      def restore_ttl
        if permanent?
          [0, false]
        elsif limited?
          [expires_at_ms, true]
        else
          raise ArgumentError, "approval for #{source.inspect} is #{state}, not restorable"
        end
      end

      def inspect
        "#<Redis::TtlMigration::Approval source=#{source.inspect} state=#{state} " \
          "reading=#{reading.inspect} expires_at_ms=#{expires_at_ms.inspect}>"
      end

      private

      def initialize(source, state, read_at_ms, reading: nil, remaining_ms: nil,
                     expires_at_ms: nil, error: nil, detail: nil)
        @source = source
        @state = state
        @read_at_ms = read_at_ms
        @reading = reading
        @remaining_ms = remaining_ms
        @expires_at_ms = expires_at_ms
        @error = error
        @detail = detail
      end
    end

    # Outcome of one contracted migration attempt. A denied result means the
    # contract closed the door: the destination was never written by the
    # migration path (apart from a server-side reply race reported as
    # `:not_copied`).
    class Result
      # @return [Symbol] `:completed` when a write was issued and accepted
      attr_reader :status
      # @return [Symbol] admission/reason code (see {TtlMigration})
      attr_reader :reason
      # @return [Symbol] migration path used, `:copy` or `:restore`
      attr_reader :path
      # @return [String] source key
      attr_reader :source
      # @return [String] destination key
      attr_reader :destination
      # @return [Approval, nil] the source lifetime approval
      attr_reader :approval
      # @return [Boolean] whether an existing destination was explicitly replaced
      attr_reader :replaced
      # @return [Object, nil] raw reply of the issued write command
      attr_reader :reply

      # @api private
      def initialize(status:, reason:, path:, source:, destination:,
                     approval: nil, replaced: false, reply: nil)
        @status = status
        @reason = reason
        @path = path
        @source = source
        @destination = destination
        @approval = approval
        @replaced = replaced
        @reply = reply
      end

      # @return [Boolean] whether the migration wrote the destination
      def completed?
        @status == :completed
      end

      # @return [Boolean] whether the contract refused the migration
      def denied?
        !completed?
      end

      # @return [Boolean] whether the caller approved replacing an existing target
      def replaced?
        @replaced
      end

      def inspect
        "#<Redis::TtlMigration::Result #{@path} #{@source.inspect} -> " \
          "#{@destination.inspect} status=#{@status} reason=#{@reason}>"
      end
    end

    # @param client [Redis] redis-rb client whose command methods carry the
    #   migration traffic (any object exposing `pttl`, `exists?`, `dump`,
    #   `restore` and `copy` works)
    # @param clock [Clock, #now_ms] millisecond time source for deadline checks
    def initialize(client, clock: Clock.new)
      @client = client
      @clock = clock
    end

    # Sample the source's actual validity and build its {Approval}.
    #
    # @param source [String] source key
    # @return [Approval] the classification and (for limited keys) anchored deadline
    def approve(source)
      read_at_ms = @clock.now_ms
      reading = @client.pttl(source)
      classify(source, reading, read_at_ms)
    rescue Redis::BaseError => error
      # A failed/ambiguous sample cannot authorize a lifetime; fail closed and
      # preserve the underlying error for the caller's admission record.
      Approval.unconfirmed(source, read_at_ms: @clock.now_ms, error: error)
    end

    # Migrate one key through the `COPY` path under the TTL contract.
    #
    # The source `PTTL` is read first; permanent and finite-lifetime records are
    # both admitted, while missing/unconfirmable sources, an expired deadline
    # and an unapproved existing destination stop the attempt before `COPY`.
    #
    # @param source [String] source key
    # @param destination [String] destination key
    # @param db [Integer, nil] target logical database for `COPY DB` (default: same)
    # @param replace [Boolean] approve replacing an existing destination (`REPLACE`)
    # @return [Result]
    def copy(source, destination, db: nil, replace: false)
      approval = approve(source)
      if (denial = source_denial(approval, :copy, source, destination))
        return denial
      end

      if destination_exists?(destination) && !replace
        return deny(:destination_exists, :copy, source, destination, approval)
      end

      if approval.expired_at?(@clock.now_ms)
        return deny(:expired, :copy, source, destination, approval)
      end

      reply = @client.copy(source, destination, db: db, replace: replace)
      unless reply
        # `COPY` answers 0 when the source vanished or the destination existed
        # without REPLACE (a race against our pre-check); treat it as a denial.
        return deny(:not_copied, :copy, source, destination, approval, reply: reply)
      end

      Result.new(status: :completed, reason: :copied, path: :copy, source: source,
                 destination: destination, approval: approval, replaced: replace, reply: reply)
    end

    # Migrate one key through the `DUMP` + `RESTORE` snapshot path in one call.
    #
    # The snapshot is taken after the source approval and destination guard; the
    # deadline gate runs again immediately before `RESTORE`, so a clock advance
    # during the snapshot window cannot turn an expired record into fresh data.
    #
    # @param source [String] source key
    # @param destination [String] destination key
    # @param replace [Boolean] approve replacing an existing destination (`REPLACE`)
    # @return [Result]
    def restore_snapshot(source, destination, replace: false)
      approval = approve(source)
      if (denial = source_denial(approval, :restore, source, destination))
        return denial
      end

      if destination_exists?(destination) && !replace
        return deny(:destination_exists, :restore, source, destination, approval)
      end

      payload = @client.dump(source)
      if payload.nil?
        return deny(:snapshot_missing, :restore, source, destination, approval)
      end

      deliver_snapshot(approval, destination, payload, replace: replace)
    end

    # Late delivery phase of a maintenance script: restore a `DUMP` payload that
    # was captured earlier from the approval returned by {#approve}.
    #
    # This is the entry point for the hazard where the clock advances between
    # the TTL read/snapshot and the actual `RESTORE`: the approval carries the
    # anchored absolute deadline, which is re-checked now and handed to
    # `RESTORE` with `ABSTTL`.
    #
    # @param approval [Approval] approval from {#approve} for the same source
    # @param destination [String] destination key
    # @param serialized_value [String] opaque `DUMP` payload
    # @param replace [Boolean] approve replacing an existing destination (`REPLACE`)
    # @return [Result]
    def restore(approval, destination, serialized_value, replace: false)
      if (denial = source_denial(approval, :restore, approval.source, destination))
        return denial
      end

      if destination_exists?(destination) && !replace
        return deny(:destination_exists, :restore, approval.source, destination, approval)
      end

      deliver_snapshot(approval, destination, serialized_value, replace: replace)
    end

    private

    def deliver_snapshot(approval, destination, payload, replace:)
      if approval.expired_at?(@clock.now_ms)
        return deny(:expired, :restore, approval.source, destination, approval)
      end

      ttl_argument, absolute = approval.restore_ttl
      reply = @client.restore(destination, ttl_argument, payload,
                               replace: replace, absttl: absolute)

      Result.new(status: :completed, reason: :restored, path: :restore,
                 source: approval.source, destination: destination,
                 approval: approval, replaced: replace, reply: reply)
    end

    def source_denial(approval, path, source, destination)
      if approval.missing?
        deny(:source_missing, path, source, destination, approval)
      elsif approval.unconfirmed?
        deny(:unconfirmed, path, source, destination, approval)
      end
    end

    def destination_exists?(destination)
      @client.exists?(destination) == true
    end

    def classify(source, reading, read_at_ms)
      case reading
      when -1
        Approval.permanent(source, read_at_ms)
      when -2
        Approval.missing(source, reading: reading, read_at_ms: read_at_ms)
      when Integer
        if reading.negative?
          Approval.unconfirmed(source, read_at_ms: read_at_ms, reading: reading,
                               detail: :unexpected_negative_ttl)
        else
          Approval.limited(source, reading: reading, read_at_ms: read_at_ms)
        end
      else
        Approval.unconfirmed(source, read_at_ms: read_at_ms, reading: reading,
                             detail: :unexpected_ttl_reply)
      end
    end

    def deny(reason, path, source, destination, approval, reply: nil)
      Result.new(status: :denied, reason: reason, path: path, source: source,
                 destination: destination, approval: approval, reply: reply)
    end
  end
end
