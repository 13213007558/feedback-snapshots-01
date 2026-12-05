# frozen_string_literal: true

require "monitor"

# Local forensic harness for the standalone keyspace-notifications Manager's
# reconnect path. No server and no sockets: the double below implements exactly
# the pub/sub surface the Manager drives (psubscribe/punsubscribe/subscribed?/
# close), so the production subscribe, ack, reconnect and replay machinery runs
# unchanged.
#
# Its distinguishing feature is pausable callbacks: a message has been read off
# the simulated wire (and is recorded as received by that session) but its
# callback can be held, which is the only way to reproduce, deterministically,
# an update "received by the old subscription, callback not yet delivered".
#
# Sessions: each psubscribe call opens one session, mirroring the real client's
# subscription socket being re-created on reconnect. A :disconnect directive
# raises a connection error out of that session's read loop; `deliver` targets
# the session currently reading.
module KeyspaceNotificationForensics
  # Approved evidence codenames. The shared record may only carry these.
  CODENAMES = %w[
    SUBS_NEW
    OLD_PENDING
    NEVER_CONSUMED
  ].freeze

  # Approved evidence types, each naming the fact the harness proved about a
  # message's attribution.
  TYPES = %i[
    delivered_by_new_subscription
    delivered_late_from_old_subscription
    never_consumed
  ].freeze

  # One record entry. Deliberately carries nothing but an approved codename and
  # type: channels, payloads, keys and session ids stay in the observation log,
  # never in the shared record.
  class Evidence
    attr_reader :codename, :type

    # @param codename [String] one of {CODENAMES}
    # @param type [Symbol] one of {TYPES}
    def initialize(codename, type)
      codename = codename.to_s
      type = type.to_sym
      unless CODENAMES.include?(codename) && TYPES.include?(type)
        raise ArgumentError, "unapproved evidence #{codename.inspect}/#{type.inspect}"
      end

      @codename = codename.freeze
      @type = type
      freeze
    end

    # @return [Hash{Symbol => String, Symbol}] exactly the two approved fields
    def to_h
      { codename: @codename, type: @type }
    end
  end

  # The shared record: an ordered list of {Evidence}, with no other fields.
  class Record
    def initialize
      @entries = []
    end

    # @param codename [String] approved codename
    # @param type [Symbol] approved type
    # @return [self]
    def add(codename, type)
      @entries << Evidence.new(codename, type)
      self
    end

    # @return [Array<Evidence>]
    def entries
      @entries.dup.freeze
    end

    # @return [Array<Array(String, Symbol)>]
    def pairs
      @entries.map { |entry| [entry.codename, entry.type] }
    end

    # @return [Hash] the record as approved codename/type pairs
    def to_h
      @entries.to_h { |entry| [entry.codename, entry.type] }
    end
  end

  # In-memory stand-in for the pub/sub side of a Redis connection. Thread-safe:
  # the Manager writes and reads from caller threads while the listener thread
  # runs the session loop.
  class InMemorySource
    # One simulated subscription session (one psubscribe/read loop). `queue`
    # carries directives; `subscriptions` is the server-side pattern set.
    Session = Struct.new(:id, :queue, :subscriptions, :alive, keyword_init: true)

    # @return [Integer] how many sessions have been opened (1 = pre-reconnect)
    attr_reader :session_count

    def initialize
      @lock = Monitor.new
      @session_count = 0
      @sessions = []
      @current = nil
      @closed = false
      @callbacks_paused = false
      # Held messages: codename => message already received, callback withheld.
      @held = {}
      # Ground truth. `queued` is when the message was handed to a session,
      # `received` when that session's read loop reached it, `delivered` when the
      # subscription callback actually ran.
      @queued_sessions = {}
      @received_sessions = {}
      @delivered_sessions = {}
      @delivery_log = []
    end

    # --- Harness controls -----------------------------------------------------

    def pause_callbacks
      @lock.synchronize { @callbacks_paused = true }
    end

    def resume_callbacks
      @lock.synchronize { @callbacks_paused = false }
    end

    # Hand an update to the current session. When callbacks are paused it is held
    # at the read loop (received, not delivered).
    #
    # @param codename [String] approved evidence codename
    # @param key [String] key whose notification this is
    def deliver(codename, key:, pattern:, channel:, payload:)
      @lock.synchronize do
        session = @current or raise "no active subscription session"
        event = { codename: codename, key: key, pattern: pattern, channel: channel,
                  payload: payload, received_session: session.id }
        @held[codename] = event if @callbacks_paused
        session.queue << [:pmessage, event]
      end
    end

    # Release one held update into the current session's queue (the "late" one).
    def release(codename)
      @lock.synchronize do
        session = @current or raise "no active subscription session"
        event = @held.delete(codename) { raise "no held message #{codename.inspect}" }
        session.queue << [:pmessage, event]
      end
    end

    # End the current session the way a connection loss would.
    def disconnect!
      @lock.synchronize do
        session = @current or raise "no active subscription session"
        session.queue << :disconnect
      end
    end

    # --- Manager-facing pub/sub surface ---------------------------------------

    def psubscribe(*patterns, &block)
      if block
        run_session(patterns, &block)
      else
        write(:psubscribe, patterns)
      end
      nil
    end

    def punsubscribe(*patterns)
      write(:punsubscribe, patterns)
      nil
    end

    def subscribed?
      @lock.synchronize { !@current.nil? }
    end

    def close
      @lock.synchronize do
        @closed = true
        @sessions.each { |session| session.queue << :stop if session.alive }
      end
      nil
    end

    # --- Ground-truth readers for assertions ----------------------------------

    # @return [Array<String>] codenames whose callback was ever held
    def held_codenames
      @lock.synchronize { @held.keys }
    end

    # @return [Array<String>] codenames a read loop reached
    def received_codenames
      @lock.synchronize { @received_sessions.keys }
    end

    # @param codename [String]
    # @return [Integer, nil] session whose read loop first reached the message
    def received_session(codename)
      @lock.synchronize { @received_sessions[codename] }
    end

    # @param codename [String]
    # @return [Integer, nil] session whose read loop first queued the message
    def queued_session(codename)
      @lock.synchronize { @queued_sessions[codename] }
    end

    # @param codename [String]
    # @return [Integer, nil] session that invoked the callback, nil = never delivered
    def delivered_session(codename)
      @lock.synchronize { @delivered_sessions[codename] }
    end

    # @return [Array<[String, Integer]>] every callback invocation, in order
    def delivery_log
      @lock.synchronize { @delivery_log.dup }
    end

    # @return [Integer, nil] the session currently reading (nil between sessions)
    def current_session_id
      @lock.synchronize { @current&.id }
    end

    # @param id [Integer]
    # @return [Boolean] whether the session is still reading
    def session_alive?(id)
      @lock.synchronize do
        session = @sessions.find { |candidate| candidate.id == id }
        session ? session.alive : false
      end
    end

    # @param id [Integer]
    # @return [Array<String>] that session's server-side pattern set
    def session_subscriptions(id)
      @lock.synchronize do
        session = @sessions.find { |candidate| candidate.id == id }
        session ? session.subscriptions.keys.freeze : []
      end
    end

    # The callback entry point for a message: record the reception, then invoke
    # the subscription callback unless this message's callback is held.
    def dispatch_to(session, event, subscription)
      release_callback = @lock.synchronize do
        @queued_sessions[event[:codename]] ||= session.id
        @received_sessions[event[:codename]] ||= session.id
        !@held.key?(event[:codename])
      end
      return unless release_callback

      @lock.synchronize do
        @delivered_sessions[event[:codename]] = session.id
        @delivery_log << [event[:codename], session.id]
      end
      subscription.callbacks.fetch("pmessage").call(event[:pattern], event[:channel], event[:payload])
    end

    private

    def write(verb, patterns)
      @lock.synchronize do
        session = @current
        return false unless session

        session.queue << [verb, patterns.map { |pattern| pattern.to_s.b }]
      end
      true
    end

    def run_session(patterns, &block)
      subscription = Redis::Subscription.new(&block)
      session = nil
      @lock.synchronize do
        @session_count += 1
        session = Session.new(id: @session_count, queue: Queue.new, subscriptions: {}, alive: true)
        patterns.each { |pattern| session.subscriptions[pattern.to_s.b] = true }
        @sessions << session
        @current = session
      end
      patterns.each { |pattern| subscription.callbacks.fetch("psubscribe").call(pattern, patterns.size) }

      loop do
        directive = session.queue.pop
        case directive
        when :stop
          return
        when :disconnect
          raise Redis::ConnectionError, "simulated connection loss"
        else
          verb, args = directive
          apply(session, subscription, verb, args)
          # Like the real subscription loop: the last pattern's ack (count 0)
          # ends the read loop.
          return if verb == :punsubscribe && session.subscriptions.empty?
        end
      end
    ensure
      @lock.synchronize do
        @current = nil if @current.equal?(session)
        if session
          session.subscriptions.clear
          session.alive = false
        end
      end
    end

    def apply(session, subscription, verb, args)
      case verb
      when :psubscribe
        args.each do |pattern|
          session.subscriptions[pattern] = true
          subscription.callbacks.fetch("psubscribe").call(pattern, session.subscriptions.size)
        end
      when :punsubscribe
        targets = args.empty? ? session.subscriptions.keys : args
        targets.each do |pattern|
          session.subscriptions.delete(pattern)
          subscription.callbacks.fetch("punsubscribe").call(pattern, session.subscriptions.size)
        end
      when :pmessage
        dispatch_to(session, args, subscription)
      else
        raise ArgumentError, "unknown directive #{verb.inspect}"
      end
    end
  end
end
