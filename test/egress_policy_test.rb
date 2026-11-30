# frozen_string_literal: true

require_relative 'egress_helpers_bootstrap'

# Excon::Socket applies the local outbound egress policy to every resolved
# candidate before each actual dial, using an in-memory resolver and dialer so
# no real network is touched. These tests assert each dial, allow, and deny
# event, and that an all-denied resolution is reported distinctly from a
# network failure.
class EgressPolicySocketTest < Minitest::Test
  include WithoutProxyEnv
  include EgressHelpers

  HOST = 'service.example'
  ADDRESSES = ['203.0.113.1', '203.0.113.2', '203.0.113.3'].freeze

  def setup
    @resolver = EgressResolver.new(ADDRESSES)
  end

  def build(policy:, dialer:)
    Excon::Socket.new(socket_data(
      hostname: HOST,
      resolver: @resolver,
      policy: policy,
      dialer: dialer
    ))
  end

  def test_dials_first_allowed_then_skips_denied_then_succeeds_on_third
    # First allowed candidate fails to connect; second is not allowed; third
    # is allowed and succeeds.
    dialer = MemoryDialer.new(failing: ['203.0.113.1'])
    policy = RecordingPolicy.new(['203.0.113.1', '203.0.113.3'])

    socket = build(policy: policy, dialer: dialer)

    assert_equal '203.0.113.3', socket.remote_ip
    # Only allowed candidates were ever dialed; the denied second one was not.
    assert_equal [
      { address: '203.0.113.1', port: 8443, family: nil },
      { address: '203.0.113.3', port: 8443, family: nil }
    ], dialer.dials
    # The policy was consulted for every resolved candidate, in order.
    assert_equal ADDRESSES, policy.events.map { |event| event[:address] }
    assert_equal ['203.0.113.2'], policy.denied.map { |event| event[:address] }
    assert_equal %w[203.0.113.1 203.0.113.3], policy.allowed.map { |event| event[:address] }
    # Every policy check carries the original target hostname and port.
    assert(policy.events.all? { |event| event[:host] == HOST && event[:port] == 8443 })
  end

  def test_denied_candidate_is_never_dialed_even_when_allowed_ones_fail
    dialer = MemoryDialer.new(failing: ['203.0.113.1', '203.0.113.3'])
    policy = RecordingPolicy.new(['203.0.113.1', '203.0.113.3'])

    # Excon::Socket surfaces the underlying SystemCallError directly; the
    # Connection layer later wraps it in Excon::Error::Socket.
    assert_raises(Errno::ECONNREFUSED) { build(policy: policy, dialer: dialer) }
    # The denied middle address was never dialed; the failure is the last dial.
    assert_equal ['203.0.113.1', '203.0.113.3'], dialer.dials.map { |dial| dial[:address] }
  end

  def test_when_every_candidate_is_denied_raises_egress_denied_without_dialing
    dialer = MemoryDialer.new
    policy = RecordingPolicy.new([]) # allow nothing

    error = assert_raises(Excon::Error::EgressDenied) { build(policy: policy, dialer: dialer) }

    # Distinct from an ordinary network socket failure.
    refute_kind_of Excon::Error::Socket, error
    assert_equal HOST, error.host
    assert_equal 8443, error.port
    assert_equal ADDRESSES, error.addresses
    assert_empty dialer.dials
    assert_equal ADDRESSES, policy.denied.map { |event| event[:address] }
  end

  def test_egress_denied_is_distinguishable_from_resolver_and_socket_failures
    denied = assert_raises(Excon::Error::EgressDenied) do
      build(policy: RecordingPolicy.new([]), dialer: MemoryDialer.new)
    end
    refute_kind_of Excon::Error::Socket, denied
    refute_kind_of Resolv::ResolvError, denied

    # Without a policy, a refused dial is an ordinary network failure (the raw
    # SystemCallError at the socket layer; Connection wraps it in Socket).
    assert_raises(Errno::ECONNREFUSED) do
      Excon::Socket.new(socket_data(
        hostname: HOST,
        resolver: EgressResolver.new(['203.0.113.9']),
        policy: nil,
        dialer: MemoryDialer.new(failing: ['203.0.113.9'])
      ))
    end
  end

  def test_without_a_policy_every_candidate_is_dialed
    dialer = MemoryDialer.new(failing: ['203.0.113.1', '203.0.113.2'])

    socket = build(policy: nil, dialer: dialer)

    assert_equal '203.0.113.3', socket.remote_ip
    assert_equal ADDRESSES, dialer.dials.map { |dial| dial[:address] }
  end

  def test_allowed_failure_and_denied_candidates_together_report_the_network_failure
    # The first address is allowed but its dial fails; the other two are
    # denied. Because at least one allowed dial was attempted and failed, this
    # is a network failure, not an all-denied policy refusal.
    dialer = MemoryDialer.new(failing: ['203.0.113.1'])
    policy = RecordingPolicy.new(['203.0.113.1'])

    assert_raises(Errno::ECONNREFUSED) { build(policy: policy, dialer: dialer) }
    assert_equal ['203.0.113.1'], dialer.dials.map { |dial| dial[:address] }
    assert_equal %w[203.0.113.2 203.0.113.3], policy.denied.map { |event| event[:address] }
  end

  def test_built_in_policy_matches_ips_ranges_and_ports
    policy = Excon::EgressPolicy.new(allow: [
      '198.51.100.7',
      IPAddr.new('10.0.0.0/24'),
      { ip: '172.16.0.5', port: 443 }
    ])

    assert policy.allow?(address: '198.51.100.7', port: 1, host: HOST)
    assert policy.allow?(address: '10.0.0.99', port: 8443, host: HOST)
    refute policy.allow?(address: '10.0.1.1', port: 8443, host: HOST)
    assert policy.allow?(address: '172.16.0.5', port: 443, host: HOST)
    refute policy.allow?(address: '172.16.0.5', port: 8443, host: HOST)
    refute policy.allow?(address: '8.8.8.8', port: 443, host: HOST)
  end

  def test_built_in_policy_rejects_unparseable_addresses
    policy = Excon::EgressPolicy.new(allow: ['10.0.0.1'])

    refute policy.allow?(address: 'not-an-ip', port: 1, host: HOST)
  end
end
