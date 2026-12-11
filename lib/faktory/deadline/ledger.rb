# frozen_string_literal: true

require "json"
require "time"

module Faktory
  module Deadline
    ##
    # DeadlineLedger records, per *artifact identity*, the absolute result
    # deadline that was fixed when the artifact was first admitted, the worker
    # allowed to produce its result, and the one committed result.
    #
    # Invariants:
    #
    # * The deadline is immutable once admitted. Re-admitting the same artifact
    #   (a dual-write to the second broker, a retry, a newer worker group) never
    #   extends or resets it. That is the bug where an expired short artifact
    #   "gets re-timed" during a cutover.
    # * A worker may only *start* an artifact while its deadline is still in the
    #   future. A claim taken in time remains valid afterwards, so a legitimate
    #   slow job can commit its result after the deadline ("grandfathered").
    # * A committed result is exactly once per artifact identity and cannot be
    #   withdrawn, even by a later admission or the old side during rollback.
    #
    # Artifact identity is the caller-supplied +key+. Callers derive it from the
    # business result (e.g. catalog instance + page key) so two brokers holding
    # a same-numbered job converge on one record.
    class Ledger
      SCHEMA = "faktory-deadline-ledger/1"
      TERMINAL = %w[succeeded failed].freeze
      DEFAULT_CLAIM_LEASE = 1800

      def initialize(store = MemoryStore.new, clock: nil, claim_lease: DEFAULT_CLAIM_LEASE)
        @store = store
        @clock = clock
        @claim_lease = claim_lease
      end

      def self.empty_state
        Deadline.empty_state
      end

      def state
        @store.load
      end

      def record(key)
        entry = @store.load["artifacts"][key.to_s]
        deep_copy(entry) if entry
      end

      # Epoch seconds according to this ledger's clock.
      def now
        @clock ? @clock.call : Deadline.now
      end

      # Deadline comparison using this ledger's clock, so a staged cutover
      # clock governs admission, claim and commit consistently.
      def expired?(deadline)
        Deadline.expired?(deadline, at: now)
      end

      def all_records
        @store.load["artifacts"].values.map { |entry| deep_copy(entry) }
      end

      # Fix the absolute deadline for +key+ before the artifact is produced.
      #
      # Idempotent: the first admitted deadline wins and every later admission
      # returns it untouched. An artifact whose deadline has already passed is
      # reported +:expired+ so the caller does not enqueue new work for it.
      def admit(key, deadline)
        key = key.to_s
        deadline_at = Deadline.epoch(deadline)
        if deadline_at.nil?
          raise ArgumentError, "deadline is required for artifact #{key.inspect}"
        end

        @store.mutate do |state|
          entry = state["artifacts"][key]
          if entry
            next Decision.new(:existing, record: deep_copy(entry),
              detail: "deadline fixed at #{entry["deadline_at"]}")
          end

          # Check and insert happen in the same locked mutation so two
          # concurrent admissions cannot both decide the artifact is fresh.
          if Deadline.expired?(deadline_at, at: now)
            next Decision.new(:expired, detail: "artifact expired before admission")
          end

          entry = {
            "key" => key,
            "deadline_at" => Deadline.iso8601(deadline_at),
            "admitted_at" => Deadline.iso8601(now),
            "state" => "admitted",
            "claim" => nil,
            "commit" => nil
          }
          state["artifacts"][key] = entry
          Decision.new(:admitted, record: deep_copy(entry))
        end
      end

      # Try to take the single worker claim for +key+.
      #
      # +token+ is a fencing token minted per attempt. A live claim owned by a
      # different token is not stolen (+:already_running+). An attempt is only
      # granted while the deadline is in the future; a claim granted before the
      # deadline stays grandfathered so its result may still be committed later.
      # An attempt after the deadline is +:expired+ unless it re-presents the
      # already-granted token.
      def claim(key, token:, claim_lease: @claim_lease)
        key = key.to_s
        token = token.to_s
        raise ArgumentError, "claim token is required" if token.empty?

        @store.mutate do |state|
          entry = state["artifacts"][key]
          next Decision.new(:not_found, detail: "artifact was never admitted") if entry.nil?
          if entry["commit"]
            next Decision.new(:kept, record: deep_copy(entry), detail: "result already committed")
          end

          current = entry["claim"]
          expired = Deadline.expired?(entry["deadline_at"], at: now)
          granted = current && current["token"] == token && current["granted"]

          if current && current["token"] == token
            if !granted
              next Decision.new(:expired, record: deep_copy(entry),
                detail: "deadline passed before claim")
            end
            if expired
              next Decision.new(:grandfathered, record: deep_copy(entry),
                detail: "claim granted before the deadline")
            end
            next Decision.new(:claimed, record: deep_copy(entry))
          end

          if current && claim_live?(current, claim_lease)
            next Decision.new(:already_running, record: deep_copy(entry),
              detail: "held by #{current["token"]}")
          end

          if expired
            next Decision.new(:expired, record: deep_copy(entry),
              detail: "deadline passed before claim")
          end

          entry["claim"] = {
            "token" => token,
            "claimed_at" => Deadline.iso8601(now),
            "granted" => true
          }
          entry["state"] = "claimed"
          Decision.new(:claimed, record: deep_copy(entry))
        end
      end

      # Commit the one result for +key+.
      #
      # Rejected once the artifact is expired unless this token's claim was
      # granted before the deadline. Committing the same result again is
      # +:duplicate+ and keeps the original. A differing result for an already
      # committed artifact is refused with +:kept+ rather than overwriting it.
      def commit(key, token:, status:, payload: nil, detail: nil)
        key = key.to_s
        status = status.to_s
        unless TERMINAL.include?(status)
          raise ArgumentError, "status must be one of #{TERMINAL.join("/")}"
        end

        @store.mutate do |state|
          entry = state["artifacts"][key]
          next Decision.new(:not_found, detail: "artifact was never admitted") if entry.nil?

          committed = entry["commit"]
          if committed
            if committed["status"] == status && committed["payload"] == payload
              next Decision.new(:duplicate, record: deep_copy(entry),
                detail: "identical result already committed")
            end
            next Decision.new(:kept, record: deep_copy(entry),
              detail: "a different result is already committed and is kept")
          end

          claim = entry["claim"]
          unless claim && claim["token"] == token.to_s
            next Decision.new(:expired, record: deep_copy(entry),
              detail: "worker does not hold the claim")
          end
          unless claim["granted"]
            next Decision.new(:expired, record: deep_copy(entry),
              detail: "claim was not granted before the deadline")
          end

          entry["commit"] = {
            "status" => status,
            "payload" => payload,
            "detail" => detail,
            "token" => token.to_s,
            "committed_at" => Deadline.iso8601(now)
          }
          entry["state"] = "committed"
          entry["claim"] = nil
          Decision.new(:accepted, record: deep_copy(entry))
        end
      end

      # Release a claim without committing a result. Called when the attempt
      # raised or exited through Shutdown, so the application's normal retry
      # can run the artifact while its deadline is still valid. A committed
      # result is never affected.
      def release(key, token:)
        key = key.to_s
        @store.mutate do |state|
          entry = state["artifacts"][key]
          next Decision.new(:not_found, detail: "artifact was never admitted") if entry.nil?
          next Decision.new(:kept, record: deep_copy(entry),
            detail: "result already committed") if entry["commit"]

          claim = entry["claim"]
          if claim && claim["token"] == token.to_s
            entry["claim"] = nil
            entry["state"] = "admitted"
            next Decision.new(:admitted, record: deep_copy(entry),
              detail: "claim released for retry")
          end
          Decision.new(:admitted, record: deep_copy(entry),
            detail: "claim no longer held")
        end
      end

      # Try to withdraw an uncommitted artifact.
      #
      # During a cutover the old side used to withdraw a slow artifact because
      # its *local* reservation looked stale. Withdrawal now consults the same
      # absolute deadline and the same claim record:
      #
      # * a committed result is never removed;
      # * an artifact with a live granted claim is in flight and is not
      #   withdrawn, so a legitimate slow job can finish and commit;
      # * an artifact whose deadline has not passed cannot be withdrawn on
      #   expiry grounds (that is the premature-withdrawal bug); a caller that
      #   really wants to cancel it passes +force: true+.
      def withdraw(key, force: false)
        key = key.to_s
        @store.mutate do |state|
          entry = state["artifacts"][key]
          next Decision.new(:not_found, detail: "artifact was never admitted") if entry.nil?
          if entry["commit"]
            next Decision.new(:kept, record: deep_copy(entry),
              detail: "committed results cannot be withdrawn")
          end

          claim = entry["claim"]
          if claim && claim["granted"] && claim_live?(claim)
            next Decision.new(:in_flight, record: deep_copy(entry),
              detail: "a live worker still owns this artifact")
          end

          if !force && !Deadline.expired?(entry["deadline_at"], at: now)
            next Decision.new(:not_expired, record: deep_copy(entry),
              detail: "deadline #{entry["deadline_at"]} is still valid")
          end

          entry["state"] = "withdrawn"
          entry["claim"] = nil
          Decision.new(:withdrawn, record: deep_copy(entry),
            detail: "uncommitted artifact withdrawn")
        end
      end

      private

      def claim_live?(claim, lease = @claim_lease)
        claimed_at = Time.iso8601(claim["claimed_at"]).to_f
        now <= claimed_at + lease
      rescue ArgumentError
        false
      end

      def deep_copy(value)
        JSON.parse(JSON.generate(value))
      end
    end
  end
end
