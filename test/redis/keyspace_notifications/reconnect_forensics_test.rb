# frozen_string_literal: true

# Offline regression: no Redis server and no sockets. The Manager's real
# subscribe/ack/reconnect/replay machinery is driven over an in-memory pub/sub
# double, so this runs anywhere the gem loads.
require "minitest/autorun"
require "redis"
require_relative "../../support/keyspace_notification_forensics"

# Local forensic regression for the reconnect re-subscription path.
#
# Scenario: a real subscription (the Manager's actual subscribe/replay machinery,
# driven over an in-memory connection double) receives two updates whose
# callbacks are paused before the session ends. The session is disconnected, the
# manager reconnects and re-subscribes UNDER THE SAME PATTERN NAME. One paused
# update is then released late through the new session, and one new update is
# delivered normally through it. The harness proves each message's attribution
# from callback receipts and subscription state, and the shared record keeps
# only approved codenames and types.
class TestKeyspaceNotificationsReconnectForensics < Minitest::Test
  Source = KeyspaceNotificationForensics::InMemorySource
  CODENAMES = KeyspaceNotificationForensics::CODENAMES
  TYPES = KeyspaceNotificationForensics::TYPES
  Record = KeyspaceNotificationForensics::Record
  CHANNELS = Redis::KeyspaceNotifications::Channels
  PATTERN = CHANNELS.keyspace("forensics:*", db: 0).freeze
  OLD_SESSION = 1
  NEW_SESSION = 2

  def test_attributes_messages_across_reconnect
    source = Source.new
    observations = ObservationLog.new(
      errors: Queue.new, reconnects: Queue.new, callbacks: Queue.new,
      record: Record.new, gap_state: nil
    )
    manager = build_manager(source, observations)
    notifications = Queue.new
    manager.subscribe(PATTERN, handler: lambda do |notification|
      # Snapshot the subscription state the callback actually observed, so
      # attribution is not reconstructed after the fact.
      observations.callbacks << {
        key: notification.key,
        session: source.current_session_id,
        subscribed: manager.subscribed?,
        patterns: manager.patterns
      }
      notifications << notification
    end)

    # Session 1: the one real subscription, opened by the subscribe above and
    # confirmed under the caller's pattern name.
    assert_equal OLD_SESSION, source.session_count
    assert_equal [PATTERN], source.session_subscriptions(OLD_SESSION)
    assert manager.subscribed?
    assert_equal [PATTERN], manager.patterns

    # Two updates the old subscription reads off the wire, callbacks paused.
    source.pause_callbacks
    source.deliver("OLD_PENDING", key: "forensics:pending", pattern: PATTERN,
                   channel: CHANNELS.keyspace("forensics:pending", db: 0), payload: "set")
    source.deliver("NEVER_CONSUMED", key: "forensics:never", pattern: PATTERN,
                   channel: CHANNELS.keyspace("forensics:never", db: 0), payload: "set")
    wait_until { source.received_codenames.sort == %w[NEVER_CONSUMED OLD_PENDING] }

    # Received by the old subscription; not one callback has run yet.
    assert_equal [], source.delivery_log
    assert_equal OLD_SESSION, source.received_session("OLD_PENDING")
    assert_equal OLD_SESSION, source.received_session("NEVER_CONSUMED")
    assert_equal [PATTERN], source.session_subscriptions(OLD_SESSION)
    assert_predicate notifications, :empty?

    # End that subscription. The error handler runs while the session is dead
    # and before any reconnect: intent survives, server truth does not.
    source.disconnect!
    error = pop(observations.errors)
    assert_kind_of Redis::ConnectionError, error
    assert_equal(
      { subscribed: false, patterns: [], registered: [PATTERN], sessions: OLD_SESSION },
      observations.gap_state,
      "the gap must show intent alive while server confirmations are gone"
    )
    refute source.session_alive?(OLD_SESSION), "the ended subscription is no longer reading"
    assert_empty source.session_subscriptions(OLD_SESSION), "the old session's subscriptions died with it"

    # The manager reconnects and replays the SAME pattern name on its own.
    wait_until { source.session_count == NEW_SESSION && manager.subscribed? }
    assert_equal PATTERN, pop(observations.reconnects)
    assert_equal [PATTERN], source.session_subscriptions(NEW_SESSION),
                 "the reconnect must re-subscribe under the same name"
    assert_equal [PATTERN], manager.patterns
    assert_equal [PATTERN], manager.registered_patterns

    # One old update arrives late, through the new subscription, before the new
    # legal event. Both go through the ordinary callback path.
    source.resume_callbacks
    source.release("OLD_PENDING")
    source.deliver("SUBS_NEW", key: "forensics:new", pattern: PATTERN,
                   channel: CHANNELS.keyspace("forensics:new", db: 0), payload: "set")
    wait_until { source.delivery_log.size == 2 }

    assert_equal [["OLD_PENDING", NEW_SESSION], ["SUBS_NEW", NEW_SESSION]], source.delivery_log

    receipts = Array.new(2) { pop(observations.callbacks) }
    assert_equal %w[forensics:new forensics:pending], receipts.map { |receipt| receipt[:key] }.sort
    receipts.each do |receipt|
      assert_equal NEW_SESSION, receipt[:session], "a callback ran outside the live subscription"
      assert receipt[:subscribed], "the callback observed an unsubscribed manager"
      assert_equal [PATTERN], receipt[:patterns], "the callback saw a different subscription set"
    end

    # Attribution, from callbacks actually received plus subscription state:
    # - the new update was both received and delivered by the new subscription;
    # - the late update was received by the old subscription but its callback
    #   ran under the new one (delivered late, never re-attributed to the old);
    # - the dropped update was received by the old subscription and never
    #   delivered anywhere.
    assert_equal NEW_SESSION, source.received_session("SUBS_NEW")
    assert_equal NEW_SESSION, source.delivered_session("SUBS_NEW")
    assert_equal OLD_SESSION, source.received_session("OLD_PENDING")
    assert_equal OLD_SESSION, source.queued_session("OLD_PENDING")
    assert_equal NEW_SESSION, source.delivered_session("OLD_PENDING")
    assert_equal OLD_SESSION, source.received_session("NEVER_CONSUMED")
    assert_nil source.delivered_session("NEVER_CONSUMED")
    assert_equal ["NEVER_CONSUMED"], source.held_codenames,
                 "only the update that was never released may remain held"

    # The shared record is derived from the callback receipts and subscription
    # state above, not asserted from a hand-written expectation.
    %w[SUBS_NEW OLD_PENDING NEVER_CONSUMED].each do |codename|
      observations.record.add(codename, classify(source, codename))
    end
    assert_equal(
      [
        ["SUBS_NEW", :delivered_by_new_subscription],
        ["OLD_PENDING", :delivered_late_from_old_subscription],
        ["NEVER_CONSUMED", :never_consumed]
      ],
      observations.record.pairs
    )
    assert_equal({ codename: "SUBS_NEW", type: :delivered_by_new_subscription },
                 observations.record.entries.first.to_h)
  ensure
    manager&.close
  end

  def test_shared_record_admits_only_approved_codenames_and_types
    record = Record.new

    assert_equal %w[SUBS_NEW OLD_PENDING NEVER_CONSUMED], CODENAMES
    assert_equal %i[delivered_by_new_subscription delivered_late_from_old_subscription never_consumed], TYPES

    assert_raises(ArgumentError) { record.add("UNKNOWN", :never_consumed) }
    assert_raises(ArgumentError) { record.add("SUBS_NEW", :unknown) }
    assert_empty record.pairs, "rejected entries must not enter the record"
  end

  private

  # Attribute one message from what the callbacks actually received and the
  # session that was reading.
  #
  # @param source [InMemorySource]
  # @param codename [String]
  # @return [Symbol] an approved evidence type
  def classify(source, codename)
    case [source.received_session(codename), source.delivered_session(codename)]
    when [NEW_SESSION, NEW_SESSION] then :delivered_by_new_subscription
    when [OLD_SESSION, NEW_SESSION] then :delivered_late_from_old_subscription
    when [OLD_SESSION, nil] then :never_consumed
    else
      raise "unattributable #{codename}: " \
            "received=#{source.received_session(codename).inspect} " \
            "delivered=#{source.delivered_session(codename).inspect}"
    end
  end

  ObservationLog = Struct.new(:errors, :reconnects, :callbacks, :record, :gap_state, keyword_init: true)

  def build_manager(source, observations)
    manager = Redis::KeyspaceNotifications::Manager.new(
      redis: source,
      error_handler: lambda do |error|
        observations.errors << error
        if observations.gap_state.nil?
          observations.gap_state = {
            subscribed: manager.subscribed?,
            patterns: manager.patterns,
            registered: manager.registered_patterns,
            sessions: source.session_count
          }
        end
      end,
      reconnect_attempts: [0.01] * 5
    )
    manager.on_reconnect { observations.reconnects << manager.registered_patterns.first }
    manager
  end

  def pop(queue, timeout: 3)
    value = queue.pop(timeout: timeout)
    flunk "timed out waiting for a queue item" if value.nil?

    value
  end

  def wait_until(timeout: 3)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      return if yield

      flunk "condition not met within #{timeout}s" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.01
    end
  end
end
