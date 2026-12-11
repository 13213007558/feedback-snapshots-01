# frozen_string_literal: true

require "securerandom"
require "thread"

module Faktory
  # A Reservation is the local record that a specific job JID is currently
  # leased (fetched/in-flight) from one specific broker.  Every successful
  # FETCH mints a fresh, unique fencing token so that an ACK/FAIL can be tied
  # back to the exact lease it belongs to.
  #
  # This matters during a dual-broker cutover: two independent Faktory servers
  # can each hold a job sharing the same JID, and a late completion receipt
  # delivered to the wrong server must not complete a different, still-valid
  # reservation.
  class Reservation
    attr_reader :jid, :broker, :token, :fetched_at

    def initialize(jid, broker, token)
      @jid = jid
      @broker = broker
      @token = token
      @fetched_at = Time.now
    end

    # True only when the caller still holds this exact lease on this exact
    # broker.  A different token means the lease was re-queued and re-fetched
    # (a stale receipt); a different broker means the receipt is misrouted.
    def current?(broker, token)
      @broker == broker && @token == token
    end
  end

  # Process-wide, thread-safe ledger of every live reservation.  Entries are
  # keyed by [broker identity, JID] so that the same JID reserved on the old
  # and new brokers never collide, and so a stale receipt can be told apart
  # from a reservation that is still within its validity window.
  class ReservationRegistry
    def initialize
      @lock = Mutex.new
      @reservations = {}
    end

    # Record a newly fetched lease and return the fencing token assigned to it.
    def reserve(jid, broker)
      token = SecureRandom.hex(16)
      @lock.synchronize do
        @reservations[broker] ||= {}
        @reservations[broker][jid] = Reservation.new(jid, broker, token)
      end
      token
    end

    # Look up the live reservation for this JID on this broker, if any.
    def lookup(broker, jid)
      @lock.synchronize do
        brokers = @reservations[broker]
        brokers && brokers[jid]
      end
    end

    # Validate an ACK/FAIL receipt against the lease it claims to close.
    #
    # Returns the live Reservation when the broker and fencing token both
    # match.  Returns nil when:
    #   * there is no local reservation (unknown/direct client ACK), or
    #   * the token changed because the lease was re-queued and re-fetched, or
    #   * the receipt targets a different broker than the one that leased it.
    def validate(broker, jid, token)
      return nil unless token

      reservation = lookup(broker, jid)
      return nil unless reservation

      reservation if reservation.current?(broker, token)
    end

    # Drop the reservation once its completion receipt has been accepted by
    # the owning broker.
    def release(broker, jid)
      @lock.synchronize do
        brokers = @reservations[broker]
        brokers.delete(jid) if brokers
      end
    end

    def size
      @lock.synchronize do
        @reservations.values.sum { |brokers| brokers.size }
      end
    end

    def clear
      @lock.synchronize { @reservations.clear }
    end
  end

  class << self
    def reservation_registry
      @reservation_registry ||= ReservationRegistry.new
    end
  end
end
