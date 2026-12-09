# frozen_string_literal: true

class Redis
  module DeviceCatalog
    # The process-local device index the frontend queries.
    #
    # It is a projection of the commit stream: every effective commit that wins
    # the ledger/authority rules produces exactly one {Change} and updates the
    # device's current record. The append-only change log is the audit surface
    # that proves "each effective commit ended with exactly one index change".
    #
    # All reads are thread-safe (query threads may read while the single
    # applier thread writes).
    class LocalIndex
      # One applied index mutation.
      Change = Struct.new(
        :commit_id, :device_id, :version, :source, :via, :status,
        :at, :latency_ms, keyword_init: true
      ) do
        def to_h
          members.to_h { |member| [member, self[member]] }
        end
      end

      def initialize
        @mutex = Mutex.new
        @devices = {} # device_id => Commit (latest applied)
        @changes = [] # [Change] append-only, one per applied commit
        @changes_by_commit = {} # commit_id => Change
      end

      # Project a commit into the index.
      #
      # The append-only change log records exactly one {Change} per distinct
      # commit id — the audit surface for "every effective commit ends with
      # exactly one index change". The device's queryable current record is the
      # highest-version commit seen, so concurrent/out-of-order delivery can
      # never downgrade a device to an older state while every commit still
      # gets its own change entry.
      #
      # @param commit [Commit]
      # @param source [String] the Redis source name the claim came from
      # @param via [Symbol, String] +:notify+ or +:reconcile+
      # @param status [String] ledger status recorded for this application
      # @param latency_ms [Float, nil] producer-stamp to application latency
      # @return [Change] the new change, or the already-recorded change when the
      #   commit id was applied before (idempotent replay)
      def apply!(commit, source:, via:, status:, latency_ms: nil)
        @mutex.synchronize do
          if (existing = @changes_by_commit[commit.id])
            return existing
          end

          current = @devices[commit.device_id]
          newer = current.nil? || commit.version >= current.version

          change = Change.new(
            commit_id: commit.id,
            device_id: commit.device_id,
            version: commit.version,
            source: source.to_s,
            via: via.to_s,
            status: status.to_s,
            at: Time.now,
            latency_ms: latency_ms
          )
          change.freeze

          @changes << change
          @changes_by_commit[commit.id] = change
          @devices[commit.device_id] = commit if newer
          change
        end
      end

      # Current indexed record for a device, or +nil+. The returned {Commit} is
      # frozen and safe to use without copying.
      def get(device_id)
        @mutex.synchronize { @devices[device_id.to_s] }
      end

      # @return [Hash{String => Commit}] snapshot of every device's current record
      def snapshot
        @mutex.synchronize { @devices.dup }
      end

      # @return [Array<Change>] frozen copy of the append-only change log
      def changes
        @mutex.synchronize { @changes.dup }
      end

      # @param commit_id [String]
      # @return [Change, nil]
      def change_for(commit_id)
        @mutex.synchronize { @changes_by_commit[commit_id.to_s] }
      end

      def change_for?(commit_id)
        @mutex.synchronize { @changes_by_commit.key?(commit_id.to_s) }
      end

      # @return [Integer] number of applied index changes (== applied commits)
      def size
        @mutex.synchronize { @changes.length }
      end

      # @return [Array<String>] device ids with a non-deleted current record
      def active_device_ids
        @mutex.synchronize do
          @devices.select { |_id, commit| !commit.deleted }.keys.sort
        end
      end

      # @param state [String] only devices whose current state equals it
      # @return [Array<Commit>]
      def query_by_state(state)
        @mutex.synchronize do
          @devices.values.select { |commit| !commit.deleted && commit.state == state }
        end
      end
    end
  end
end
