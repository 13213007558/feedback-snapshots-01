# frozen_string_literal: true

require_relative 'test_helper'
require 'fileutils'
require 'openssl'
require 'tmpdir'

# A socket stand-in that records how it was opened and whether it was closed,
# so a test can see which policy a connection was built under and that a
# retired socket is closed once.
class PolicyFakeSocket
  attr_accessor :data
  attr_reader :policy, :closes

  # fail_write models a handshake that fails on the new policy (the server
  # rejects the rotated material), which surfaces as a write error.
  def initialize(policy, fail_write: false)
    @policy = policy
    @fail_write = fail_write
    @closes = 0
  end

  def write(*)
    raise Errno::ECONNRESET if @fail_write
  end

  def closed?
    @closes > 0
  end

  def close
    @closes += 1
  end
end

# A connection whose sockets are these stand-ins instead of real TLS. Each
# build is recorded as the policy (ssl_ca_file, by default) it was made
# under, which is the value Excon::TLSPolicy keys reuse on. A write on a
# socket marked to fail models the new policy's handshake failing.
class PolicyFakeConnection < Excon::Connection
  attr_reader :built

  def initialize(params = {})
    super
    @built = []
    @fail_writes_for = []
  end

  def build_socket(datum)
    # the next socket opened fails on write, as a failed handshake would
    fail_handshake = @fail_writes_for.delete(@built.length + 1)
    socket = PolicyFakeSocket.new(datum[:ssl_ca_file], fail_write: fail_handshake)
    @built << socket.policy
    track_socket(socket, datum)
    socket
  end

  # Makes the next socket opened fail on write.
  def fail_next_handshake!
    @fail_writes_for << @built.length + 1
  end

  # Stands in for Excon::Response.parse: a request reads its response here.
  def response(datum = {})
    datum[:response] ||= { :headers => {}, :body => '' }
    datum
  end
end

# Two clients under different trust policies must not share sockets, and a
# rotated policy must not reuse or cut off the earlier handshake. These use
# fake sockets, so they need no listener; they observe the same lifecycle a
# real TLS harness would: which policy each socket was opened under, when a
# new one is built, and when an old one closes.
class TLSPolicyReuseTest < Minitest::Test
  def setup
    super
    @cert_dir = Dir.mktmpdir('excon-tls-policy-')
    @trusted = material('trusted', '127.0.0.1.cert.crt', '127.0.0.1.cert.key')
    @rotated = material('rotated', 'excon.cert.crt', 'excon.cert.key')
  end

  def teardown
    FileUtils.remove_entry(@cert_dir) if @cert_dir && File.exist?(@cert_dir)
    super
  end

  def test_same_address_and_policy_reuses_the_socket
    conn = new_connection(@trusted)
    first_socket = conn.send(:acquire_socket, conn.data)
    conn.send(:release_socket, first_socket)

    second_socket = conn.send(:acquire_socket, conn.data)
    conn.send(:release_socket, second_socket)

    assert_equal 1, conn.built.length, 'the second request reused the socket'
    assert_same first_socket, second_socket
  end

  def test_clients_with_different_trust_policies_do_not_share_sockets
    conn_a = new_connection(@trusted)
    conn_b = new_connection(@rotated)

    conn_a.request(method: :get, path: '/foo')
    conn_b.request(method: :get, path: '/foo')

    assert_equal [@trusted], conn_a.built
    assert_equal [@rotated], conn_b.built
  end

  def test_rotating_material_opens_a_new_handshake_and_reuses_it_after
    conn = new_connection(@trusted)
    conn.request(method: :get, path: '/foo')

    conn.data[:ssl_ca_file] = @rotated
    conn.request(method: :get, path: '/foo')

    assert_equal [@trusted, @rotated], conn.built, 'the new request handshaked under the new material'
    conn.request(method: :get, path: '/foo')
    assert_equal [@trusted, @rotated], conn.built, 'the new policy is reused after the update'
  end

  def test_a_long_response_finishes_after_policy_update
    conn = new_connection(@trusted)

    # a response is in progress on the old socket: it has been acquired and
    # its release waits for the body to be read
    old_socket = conn.send(:acquire_socket, conn.data)

    conn.data[:ssl_ca_file] = @rotated
    conn.request(method: :get, path: '/foo')

    assert_equal [@trusted, @rotated], conn.built, 'the new request handshaked afresh'
    assert_equal 0, old_socket.closes, 'the in-progress socket was not cut off by the update'

    # once the response finishes, the retired socket is closed exactly once
    conn.send(:release_socket, old_socket)
    assert_equal 1, old_socket.closes
    conn.send(:release_socket, old_socket)
    assert_equal 1, old_socket.closes
  end

  def test_other_policy_is_not_retired_by_this_policy_update
    conn_a = new_connection(@trusted)
    conn_b = new_connection(@rotated)

    conn_b.request(method: :get, path: '/foo')
    conn_a.data[:ssl_ca_file] = @rotated
    conn_a.request(method: :get, path: '/foo')

    assert_equal [@rotated], conn_a.built
    assert_equal [@rotated], conn_b.built
    conn_b.request(method: :get, path: '/foo')
    assert_equal [@rotated], conn_b.built, 'B was unaffected by A changing policy'
  end

  def test_failed_new_handshake_does_not_fall_back_to_the_old_socket
    conn = new_connection(@trusted)
    old_socket = conn.send(:acquire_socket, conn.data)
    conn.send(:release_socket, old_socket)

    conn.data[:ssl_ca_file] = @rotated
    conn.fail_next_handshake!
    assert_raises(Excon::Error::Socket) { conn.request(method: :get, path: '/foo') }

    assert_equal [@trusted, @rotated], conn.built, 'the failed request did not go back to the old handshake'
    # the old socket was already retired when the new policy was attempted,
    # even though the attempt failed
    assert_equal 1, old_socket.closes

    # a later request tries the new policy again, never the old socket
    conn.request(method: :get, path: '/foo')
    assert_equal [@trusted, @rotated, @rotated], conn.built
    assert_equal 1, old_socket.closes
  end

  def test_failed_new_handshake_cleans_up_the_in_progress_response_once
    conn = new_connection(@trusted)
    # the old policy's response is still being read
    old_socket = conn.send(:acquire_socket, conn.data)

    conn.data[:ssl_ca_file] = @rotated
    conn.fail_next_handshake!
    assert_raises(Excon::Error::Socket) { conn.request(method: :get, path: '/foo') }

    assert_equal 0, old_socket.closes, 'the in-progress response is not cut off by the failure'
    conn.send(:release_socket, old_socket)
    conn.send(:release_socket, old_socket)
    assert_equal 1, old_socket.closes, 'the old response is cleaned up exactly once'
  end

  def test_retiring_a_policy_closes_its_socket_only_once
    conn = new_connection(@trusted)
    conn.request(method: :get, path: '/foo')
    old = conn.send(:socket_store).values.first

    conn.data[:ssl_ca_file] = @rotated
    conn.request(method: :get, path: '/foo')
    assert_equal 1, old.closes, 'the replaced socket closed once'

    conn.data[:ssl_ca_file] = @trusted
    conn.request(method: :get, path: '/foo')
    conn.reset
    assert_equal 1, old.closes
  end

  def test_tls_policy_reuse_false_keeps_address_only_reuse
    conn = new_connection(@trusted, tls_policy_reuse: false)
    conn.request(method: :get, path: '/foo')
    conn.data[:ssl_ca_file] = @rotated
    conn.request(method: :get, path: '/foo')

    assert_equal [@trusted], conn.built, 'opting out restores address-only reuse'
  end

  def test_an_explicit_tls_policy_generation_separates_opaque_state
    store = OpenSSL::X509::Store.new
    conn = new_connection(@trusted, ssl_cert_store: store, tls_policy: 'generation-1')
    conn.request(method: :get, path: '/foo')
    old_socket = conn.send(:socket_store).values.first

    conn.data[:tls_policy] = 'generation-2'
    conn.request(method: :get, path: '/foo')

    assert_equal [@trusted, @trusted], conn.built, 'a new generation opened a new handshake'
    assert_equal 1, old_socket.closes
  end

  def test_tls_policy_is_rejected_for_non_tls_requests
    assert_raises(Excon::Error::InvalidParameter) do
      Excon.new('http://example.test', tls_policy: 'generation-1')
    end
  end

  private

  def material(name, cert, key)
    dir = File.join(@cert_dir, name)
    Dir.mkdir(dir)
    FileUtils.cp(data_path(cert), File.join(dir, cert))
    FileUtils.cp(data_path(key), File.join(dir, key))
    File.join(dir, cert)
  end

  def new_connection(ca_file, **params)
    PolicyFakeConnection.new(
      {
        scheme: 'https', host: 'example.test', hostname: 'example.test', port: 443,
        ssl_verify_peer: true, ssl_ca_file: ca_file, ssl_uri_schemes: ['https'],
        tls_policy_reuse: true, persistent: true
      }.merge(params)
    )
  end
end

# TLSPolicy.identity is the value reuse is keyed on; these pin down what it
# covers without needing a server.
class TLSPolicyIdentityTest < Minitest::Test
  def datum(**params)
    {
      scheme: 'https', host: 'example.test', hostname: 'example.test', port: 443,
      ssl_verify_peer: true, ssl_uri_schemes: ['https']
    }.merge(params)
  end

  def test_plain_http_has_no_policy
    assert_nil Excon::TLSPolicy.identity(datum(scheme: 'http'))
  end

  def test_same_settings_have_the_same_identity
    a = datum(ssl_ca_file: data_path('127.0.0.1.cert.crt'))
    b = datum(ssl_ca_file: data_path('127.0.0.1.cert.crt'))

    assert_equal Excon::TLSPolicy.identity(a), Excon::TLSPolicy.identity(b)
  end

  def test_different_ca_file_content_has_a_different_identity
    a = datum(ssl_ca_file: data_path('127.0.0.1.cert.crt'))
    b = datum(ssl_ca_file: data_path('excon.cert.crt'))

    refute_equal Excon::TLSPolicy.identity(a), Excon::TLSPolicy.identity(b)
  end

  def test_verification_options_are_part_of_the_identity
    base = datum(ssl_ca_file: data_path('127.0.0.1.cert.crt'))

    %i[ssl_verify_peer ssl_verify_peer_host ssl_verify_hostname ssl_version ssl_security_level].each do |key|
      refute_equal Excon::TLSPolicy.identity(base),
                   Excon::TLSPolicy.identity(base.merge(key => base.fetch(key, false) == false ? true : false)),
                   "#{key} should change the identity"
    end
  end

  def test_rotated_file_content_at_the_same_path_has_a_new_identity
    dir = Dir.mktmpdir('excon-tls-identity-')
    path = File.join(dir, 'ca.crt')
    FileUtils.cp(data_path('127.0.0.1.cert.crt'), path)

    before = Excon::TLSPolicy.identity(datum(ssl_ca_file: path))
    # replace the file atomically, as an operator rotating a bundle would
    rotated = File.join(dir, 'ca.crt.new')
    FileUtils.cp(data_path('excon.cert.crt'), rotated)
    File.rename(rotated, path)
    after = Excon::TLSPolicy.identity(datum(ssl_ca_file: path))

    refute_equal before, after
  ensure
    FileUtils.remove_entry(dir) if dir && File.exist?(dir)
  end

  def test_identity_does_not_contain_certificate_bytes
    pem = File.read(data_path('127.0.0.1.cert.crt'))
    identity = Excon::TLSPolicy.identity(datum(ssl_ca_file: data_path('127.0.0.1.cert.crt')))

    refute_includes identity, pem
    assert_match(/\A[0-9a-f]{64}\z/, identity)
  end

  def test_client_material_is_part_of_the_identity
    base = datum(ssl_ca_file: data_path('127.0.0.1.cert.crt'))
    with_client = base.merge(
      client_cert: data_path('excon.cert.crt'),
      client_key: data_path('excon.cert.key')
    )

    refute_equal Excon::TLSPolicy.identity(base), Excon::TLSPolicy.identity(with_client)
  end

  def test_tls_policy_generation_breaks_identity_for_opaque_stores
    store = OpenSSL::X509::Store.new
    store.add_cert(OpenSSL::X509::Certificate.new(File.read(data_path('127.0.0.1.cert.crt'))))
    base = datum(ssl_cert_store: store)

    refute_equal Excon::TLSPolicy.identity(base),
                 Excon::TLSPolicy.identity(base.merge(tls_policy: 'after-rotation'))
  end
end
