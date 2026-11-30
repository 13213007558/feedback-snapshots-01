# frozen_string_literal: true

require_relative 'egress_helpers_bootstrap'

# End-to-end egress behavior through Excon::Connection, still on an in-memory
# resolver and dialer so nothing reaches the network. These cover dial
# failover, reusing a pooled connection that still satisfies the policy,
# dropping a pooled connection once the policy is tightened, and the distinct
# EgressDenied result when every candidate is refused.
class EgressConnectionTest < Minitest::Test
  include WithoutProxyEnv
  include EgressHelpers

  HOST = 'service.example'
  ADDRESSES = ['203.0.113.1', '203.0.113.2', '203.0.113.3'].freeze

  def connection(policy:, dialer:, resolver: EgressResolver.new(ADDRESSES), persistent: false)
    Excon::Connection.new(
      host: HOST,
      hostname: HOST,
      scheme: 'http',
      port: 8443,
      persistent: persistent,
      mock: false,
      resolv_resolver: resolver,
      egress_policy: policy,
      dialer: dialer
    )
  end

  def test_fails_over_from_refused_allowed_address_to_the_next_allowed_one
    dialer = MemoryDialer.new(failing: ['203.0.113.1'])
    # First allowed candidate is refused, the second is not allowed, the third
    # is allowed and succeeds.
    policy = RecordingPolicy.new(['203.0.113.1', '203.0.113.3'])

    response = connection(policy: policy, dialer: dialer).get(path: '/')

    assert_equal 200, response.status
    assert_equal '203.0.113.3', response.remote_ip
    # The first allowed address was dialed and refused; the denied second one
    # was skipped; the third was dialed and succeeded.
    assert_equal ['203.0.113.1', '203.0.113.3'], dialer.dials.map { |dial| dial[:address] }
    assert_equal ['203.0.113.2'], policy.denied.map { |event| event[:address] }
  end

  def test_skips_a_denied_candidate_without_dialing_it
    dialer = MemoryDialer.new
    policy = RecordingPolicy.new(['203.0.113.3'])

    response = connection(policy: policy, dialer: dialer).get(path: '/')

    assert_equal '203.0.113.3', response.remote_ip
    assert_equal ['203.0.113.3'], dialer.dials.map { |dial| dial[:address] }
    assert_equal %w[203.0.113.1 203.0.113.2], policy.denied.map { |event| event[:address] }
  end

  def test_reuses_a_pooled_connection_while_it_still_satisfies_the_policy
    dialer = MemoryDialer.new
    policy = RecordingPolicy.new(ADDRESSES)
    conn = connection(policy: policy, dialer: dialer, persistent: true)

    first = conn.get(path: '/')
    first_socket = socket_of(conn)
    conn.get(path: '/')
    conn.get(path: '/')

    assert_equal 200, first.status
    # A single dial served every request: the kept-alive socket was reused.
    assert_equal ['203.0.113.1'], dialer.dials.map { |dial| dial[:address] }
    assert_same first_socket, socket_of(conn)
    # Reuse still consulted the policy on each request (dial-time + reuse-time).
    assert_operator policy.events.size, :>=, 3
  end

  def test_tightening_the_policy_drops_the_pooled_connection_and_dials_an_allowed_address
    dialer = MemoryDialer.new
    policy = RecordingPolicy.new(ADDRESSES.dup)
    conn = connection(policy: policy, dialer: dialer, persistent: true)

    conn.get(path: '/')
    assert_equal ['203.0.113.1'], dialer.dials.map { |dial| dial[:address] }
    original_socket = socket_of(conn)

    # Tighten the policy: the pooled address is now forbidden, only the third is.
    policy.instance_variable_set(:@decider, ->(address:, **) { address == '203.0.113.3' })

    response = conn.get(path: '/')

    assert_equal '203.0.113.3', response.remote_ip
    assert_equal ['203.0.113.1', '203.0.113.3'], dialer.dials.map { |dial| dial[:address] }
    refute_same original_socket, socket_of(conn)
  end

  def test_all_denied_raises_egress_denied_distinct_from_network_failure
    dialer = MemoryDialer.new
    conn = connection(policy: RecordingPolicy.new([]), dialer: dialer)

    error = assert_raises(Excon::Error::EgressDenied) { conn.get(path: '/') }
    # It reaches the caller unwrapped, so it is distinguishable from a Socket
    # network failure and is not retried by the idempotent middleware.
    refute_kind_of Excon::Error::Socket, error
    assert_equal HOST, error.host
    assert_equal ADDRESSES, error.addresses
    assert_empty dialer.dials

    # Same target, policy relaxed to an address the dialer refuses: the caller
    # now gets the ordinary socket failure, not EgressDenied.
    network_conn = connection(
      policy: RecordingPolicy.new(['203.0.113.1']),
      dialer: MemoryDialer.new(failing: ['203.0.113.1'])
    )
    socket_error = assert_raises(Excon::Error::Socket) { network_conn.get(path: '/') }
    assert_kind_of Errno::ECONNREFUSED, socket_error.socket_error
  end

  def test_all_denied_is_not_retried_for_idempotent_requests
    dialer = MemoryDialer.new
    conn = connection(policy: RecordingPolicy.new([]), dialer: dialer)

    assert_raises(Excon::Error::EgressDenied) do
      conn.get(path: '/', idempotent: true, retry_limit: 4)
    end
    # A retry would resolve and consult the policy again; a single pass proves
    # the policy refusal was not treated as a retryable network failure.
    assert_empty dialer.dials
  end

  private

  # Reaches into the connection's per-thread socket pool, the same structure
  # Connection#sockets builds (WeakKeyMap keyed by Thread, then a Hash key).
  def socket_of(conn)
    pool = conn.instance_variable_get(:@_excon_sockets)
    per_thread = pool.is_a?(ObjectSpace::WeakKeyMap) ? pool[Thread.current] : pool
    per_thread.values.first
  end
end
