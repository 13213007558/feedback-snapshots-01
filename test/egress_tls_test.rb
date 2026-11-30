# frozen_string_literal: true

require_relative 'egress_helpers_bootstrap'

# The egress policy changes which resolved IP is dialed, but TLS must still be
# validated against the original target hostname. These tests stub the OpenSSL
# SSL socket so no TLS handshake or network happens, and capture both the SNI
# hostname and the hostname used for post-connection verification.
class EgressTlsTest < Minitest::Test
  include WithoutProxyEnv
  include EgressHelpers

  HOST = 'service.example'

  # A stand-in for OpenSSL::SSL::SSLSocket that records the hostname it was
  # configured with, instead of performing a handshake.
  class RecordingSSLSocket
    attr_reader :io, :hostname
    attr_accessor :sync_close

    def self.hostnames
      @hostnames ||= []
    end

    def self.verified_hostnames
      @verified_hostnames ||= []
    end

    def self.reset
      @hostnames = []
      @verified_hostnames = []
    end

    def initialize(io, _context)
      @io = io
    end

    def hostname=(name)
      @hostname = name
      self.class.hostnames << name
    end

    def connect; end
    def connect_nonblock(*); end

    def post_connection_check(name)
      self.class.verified_hostnames << name
      true
    end
  end

  def setup
    super
    RecordingSSLSocket.reset
    @original_ssl_socket = OpenSSL::SSL::SSLSocket
    OpenSSL::SSL.send(:remove_const, :SSLSocket)
    OpenSSL::SSL.const_set(:SSLSocket, RecordingSSLSocket)
  end

  def teardown
    OpenSSL::SSL.send(:remove_const, :SSLSocket)
    OpenSSL::SSL.const_set(:SSLSocket, @original_ssl_socket)
    super
  end

  def build(dialer:, policy:)
    Excon::SSLSocket.new(socket_data(
      hostname: HOST,
      host: HOST,
      scheme: 'https',
      ssl_verify_peer: true,
      ssl_verify_hostname: true,
      ssl_verify_peer_host: nil,
      resolver: EgressResolver.new(['203.0.113.1', '203.0.113.2']),
      policy: policy,
      dialer: dialer
    ))
  end

  def test_tls_uses_the_original_hostname_though_a_different_ip_is_dialed
    dialer = MemoryDialer.new
    # Only the second resolved address is allowed, so the dial goes there.
    policy = RecordingPolicy.new(['203.0.113.2'])

    socket = build(dialer: dialer, policy: policy)

    assert_equal '203.0.113.2', socket.remote_ip
    assert_equal [{ address: '203.0.113.2', port: 8443, family: nil }], dialer.dials
    # SNI and the post-connection check still name the original target host.
    assert_equal [HOST], RecordingSSLSocket.hostnames
    assert_equal [HOST], RecordingSSLSocket.verified_hostnames
  end

  def test_explicit_verify_peer_host_wins_for_tls
    dialer = MemoryDialer.new
    policy = RecordingPolicy.new(['203.0.113.1'])

    data = socket_data(
      hostname: HOST,
      host: HOST,
      scheme: 'https',
      ssl_verify_peer: true,
      ssl_verify_hostname: true,
      ssl_verify_peer_host: 'verify.example',
      resolver: EgressResolver.new(['203.0.113.1']),
      policy: policy,
      dialer: dialer
    )
    Excon::SSLSocket.new(data)

    # When an explicit verification host is set it drives both SNI and the
    # post-connection check, rather than the dialed IP.
    assert_equal ['verify.example'], RecordingSSLSocket.hostnames
    assert_equal ['verify.example'], RecordingSSLSocket.verified_hostnames
  end
end
