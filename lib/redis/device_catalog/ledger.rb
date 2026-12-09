# frozen_string_literal: true

class Redis
  module DeviceCatalog
    # Distinguishable outcome states for every notification/commit observation.
    #
    # The two failure modes from the cutover incident are first-class states
    # instead of being collapsed into "applied again" or silently dropped:
    #
    # - {APPLIED_LIVE}: a new effective commit entered the index because a live
    #   keyspace notification arrived.
    # - {GAP_RECOVERED}: a new authoritative commit entered the index via
    #   reconciliation (snapshot scan / reconnect catch-up) because its
    #   notification never reached the subscriber — the distinguishable
    #   *lost notification* state.
    # - {DUPLICATE}: a notification for an already applied commit (the mirrored
    #   copy from the other Redis, a redelivery, or a repeated event). It must
    #   never produce a second index change.
    # - {RECONCILED_KNOWN}: a sweep re-found an already indexed commit; an
    #   idempotent health check, not an anomaly.
    # - {STALE}: an observation carries an older version than the indexed state.
    # - {NON_AUTHORITATIVE}: an unknown commit seen only on the demoted source
    #   after the authority handover (an independent producer still writing the
    #   old instance). Recorded, not projected.
    # - {APPLIED_ON_HANDOVER}: a previously non-authoritative commit promoted
    #   when that source becomes authoritative (rollback / switch-back).
    module Status
      APPLIED_LIVE = "applied_live"
      GAP_RECOVERED = "gap_recovered"
      DUPLICATE = "duplicate"
      RECONCILED_KNOWN = "reconciled_known"
      STALE = "stale"
      NON_AUTHORITATIVE = "non_authoritative"
      APPLIED_ON_HANDOVER = "applied_on_handover"

      # States that mean "this commit produced exactly one index change".
      APPLIED_STATES = [APPLIED_LIVE, GAP_RECOVERED, APPLIED_ON_HANDOVER].freeze

      # The two incident states the acceptance asks to keep distinguishable.
      LOST_STATE = GAP_RECOVERED
      DUPLICATE_STATE = DUPLICATE

      def self.applied?(status)
        APPLIED_STATES.include?(status.to_s)
      end
    end

    # Thread-safe dedup + status ledger.
    #
    # Every observation of a logical commit (from either Redis, via a live
    # notification or a reconciliation scan) is recorded against the commit's
    # global id. The ledger decides whether the synchronizer must project the
    # commit into the {LocalIndex} or skip it, and keeps the per-commit history
    # that makes lost and duplicate notifications queryable after the run.
    class StatusLedger
      # One logical commit's accumulated observation history.
      Entry = Struct.new(
        :id, :device_id, :version, :state, :status, :applied,
        :first_source, :first_via, :first_at, :change_id, :latency_ms,
        :observations, keyword_init: true
      )

      # Decision returned by {#observe}.
      Decision = Struct.new(:action, :outcome, :entry, keyword_init: true) do
        def apply?
          action == :apply
        end
      end

      def initialize
        @mutex = Mutex.new
        @entries = {} # commit_id => Entry
        @outcome_counts = Hash.new(0)
        @duplicate_events = []
      end

      # Record one observation and decide the next action.
      #
      # @param commit [Commit]
      # @param source [String] source name ("old"/"new"/...)
      # @param via [Symbol] +:notify+ or +:reconcile+
      # @param authority [String] current authoritative source name
      # @param overlap [Boolean] true while both sources are in dual-write overlap
      # @param promotion_reason [Symbol, nil] +:handover+ when the claim runs
      #   inside an authority-switch catch-up barrier
      # @return [Decision]
      def observe(commit, source:, via:, authority:, overlap:, promotion_reason: nil)
        source_name = source.to_s
        via_name = via.to_s
        now = Time.now

        @mutex.synchronize do
          entry = @entries[commit.id]
          if entry
            entry.observations << { source: source_name, via: via_name, at: now.to_f }

            if entry.applied
              outcome = via == :notify ? Status::DUPLICATE : Status::RECONCILED_KNOWN
              count(outcome)
              if outcome == Status::DUPLICATE
                @duplicate_events << {
                  commit_id: commit.id, source: source_name, via: via_name, at: now.to_f
                }
              end
              return Decision.new(action: :skip, outcome: outcome, entry: entry)
            end

            if overlap || source_name == authority.to_s
              promotion = entry.status == Status::NON_AUTHORITATIVE
              claim(entry, commit, source_name, via_name, now,
                    promotion: promotion, promotion_reason: promotion_reason)
              count(entry.status)
              return Decision.new(action: :apply, outcome: entry.status, entry: entry)
            end

            count(entry.status)
            return Decision.new(action: :skip, outcome: entry.status, entry: entry)
          end

          entry = Entry.new(
            id: commit.id,
            device_id: commit.device_id,
            version: commit.version,
            state: commit.state,
            status: Status::NON_AUTHORITATIVE,
            applied: false,
            observations: [{ source: source_name, via: via_name, at: now.to_f }]
          )
          @entries[commit.id] = entry

          if overlap || source_name == authority.to_s
            claim(entry, commit, source_name, via_name, now,
                  promotion: false, promotion_reason: promotion_reason)
          else
            entry.first_source = source_name
            entry.first_via = via_name
            entry.first_at = now
          end
          count(entry.status)
          Decision.new(action: entry.applied ? :apply : :skip,
                       outcome: entry.status, entry: entry)
        end
      end

      # Attach the index change metadata after a successful projection.
      def confirm_applied(entry, change, latency_ms)
        @mutex.synchronize do
          entry.applied = true
          entry.change_id = change.commit_id
          entry.latency_ms = latency_ms
        end
      end

      # Mark a claimed commit as stale when the index version guard rejects it.
      def mark_stale(entry)
        @mutex.synchronize do
          entry.status = Status::STALE
          entry.applied = false
          count(Status::STALE)
        end
      end

      # @return [Array<Entry>]
      def entries
        @mutex.synchronize do
          @entries.values.map do |entry|
            entry.dup.tap { |copy| copy.observations = entry.observations.dup }
          end
        end
      end

      # @param id [String]
      # @return [Entry, nil]
      def entry_for(id)
        @mutex.synchronize do
          entry = @entries[id]
          return nil unless entry

          entry.dup.tap { |e| e.observations = entry.observations.dup }
        end
      end

      # @return [Hash{String => Integer}] outcome counts keyed by status
      def outcome_counts
        @mutex.synchronize { @outcome_counts.dup }
      end

      # @return [Array<Hash>] every duplicate *notification* event (live via notify)
      def duplicate_events
        @mutex.synchronize { @duplicate_events.dup }
      end

      # @return [Integer] number of distinct logical commits known to the ledger
      def size
        @mutex.synchronize { @entries.length }
      end

      private

      def claim(entry, commit, source_name, via_name, now, promotion:, promotion_reason: nil)
        entry.applied = true
        entry.first_source = source_name
        entry.first_via = via_name
        entry.first_at = now
        entry.version = commit.version
        entry.state = commit.state
        if promotion && promotion_reason == :handover
          # The entry was quarantined on a source that is now becoming authority.
          entry.status = Status::APPLIED_ON_HANDOVER
        elsif via_name == "reconcile"
          entry.status = Status::GAP_RECOVERED
        else
          entry.status = Status::APPLIED_LIVE
        end
      end

      def count(status)
        @outcome_counts[status.to_s] += 1
      end
    end
  end
end
