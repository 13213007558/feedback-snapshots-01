# frozen_string_literal: false
require_relative 'drbtest'
require 'tmpdir'
require 'fileutils'

begin
  require 'drb/ssl'
rescue LoadError
end

module DRbTests

if Object.const_defined?("OpenSSL")


class DRbSSLService < DRbService
  %w(ut_drb_drbssl.rb ut_array_drbssl.rb).each do |nm|
    add_service_command(nm)
  end

  def start
    config = Hash.new

    config[:SSLVerifyMode] = OpenSSL::SSL::VERIFY_PEER
    config[:SSLVerifyCallback] = lambda{ |ok,x509_store|
      true
    }
    if RUBY_PLATFORM.match?(/openbsd/)
      config[:SSLMinVersion] = OpenSSL::SSL::TLS1_2_VERSION
      config[:SSLMaxVersion] = OpenSSL::SSL::TLS1_2_VERSION
    end
    begin
      data = open("sample.key"){|io| io.read }
      config[:SSLPrivateKey] = OpenSSL::PKey::RSA.new(data)
      data = open("sample.crt"){|io| io.read }
      config[:SSLCertificate] = OpenSSL::X509::Certificate.new(data)
    rescue
      # $stderr.puts "Switching to use self-signed certificate"
      config[:SSLCertName] =
        [ ["C","JP"], ["O","Foo.DRuby.Org"], ["CN", "Sample"] ]
    end

    @server = DRb::DRbServer.new('drbssl://localhost:0', manager, config)
  end
end

class TestDRbSSLCore < Test::Unit::TestCase
  include DRbCore
  def setup
    if RUBY_PLATFORM.match?(/mswin|mingw/)
      @omitted = true
      omit 'This test seems to randomly hang on Windows'
    end
    @drb_service = DRbSSLService.new
    super
    setup_service 'ut_drb_drbssl.rb'
  end

  def test_02_unknown
  end

  def test_01_02_loop
  end

  def test_05_eq
  end
end

class TestDRbSSLAry < Test::Unit::TestCase
  include DRbAry
  def setup
    if RUBY_PLATFORM.match?(/mswin|mingw/)
      @omitted = true
      omit 'This test seems to randomly hang on Windows'
    end
    LeakChecker.skip if defined?(LeakChecker)
    @drb_service = DRbSSLService.new
    super
    setup_service 'ut_array_drbssl.rb'
  end
end


class TestDRbSSLContext < Test::Unit::TestCase
  def setup
    if RUBY_PLATFORM.match?(/mswin|mingw/)
      omit 'This test seems to randomly hang on Windows'
    end
    @cert, key = generate_certificate
    server_ctx = OpenSSL::SSL::SSLContext.new
    server_ctx.add_certificate(@cert, key)
    @server = DRb::DRbServer.new('drbssl://localhost:0', nil,
                                 {SSLContext: server_ctx})
    begin
      yield
    ensure
      @server.stop_service
    end
  end

  def test_ssl_context
    ctx = OpenSSL::SSL::SSLContext.new
    client = DRb::DRbSSLSocket.open(@server.uri, {SSLContext: ctx})
    begin
      assert_equal([ctx, @cert.to_der],
                   [client.stream.context, client.stream.peer_cert.to_der])
    ensure
      client.close
    end
  end

  def test_basic_ssl_config
    ctx = OpenSSL::SSL::SSLContext.new
    config = DRb::DRbSSLSocket::BasicSSLConfig.new({}, ctx)
    client = DRb::DRbSSLSocket.open(@server.uri, config)
    begin
      assert_same(ctx, client.stream.context)
    ensure
      client.close
    end
  end

  private
  def generate_certificate
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    name = OpenSSL::X509::Name.new([["CN", "localhost"]])
    cert.subject = name
    cert.issuer = name
    cert.not_before = Time.now
    cert.not_after = Time.now + 3600
    cert.public_key = key
    cert.sign(key, "SHA256")
    [cert, key]
  end
end

class TestDRbSSLCertificateRotation < Test::Unit::TestCase
  def setup
    if RUBY_PLATFORM.match?(/mswin|mingw/)
      omit 'This test seems to randomly hang on Windows'
    end
    @dir = Dir.mktmpdir('drb-ssl-rotation')
    @cert_a, @key_a = generate_certificate(101, 'a')
    @cert_b, @key_b = generate_certificate(202, 'b')
    @cert_file = File.join(@dir, 'server.crt')
    @key_file  = File.join(@dir, 'server.key')
    install(@cert_a, @key_a)
    @server = DRb::DRbServer.new('drbssl://localhost:0', Front.new,
                                 {SSLCertificateFile: @cert_file,
                                  SSLPrivateKeyFile: @key_file})
    DRb.primary_server = nil
    @client = DRbObject.new_with_uri(@server.uri)
  end

  def teardown
    @server.stop_service if @server&.alive?
    DRb::DRbConn.stop_pool
    FileUtils.remove_entry(@dir) if @dir && File.exist?(@dir)
  end

  class Front
    def ping; 'pong'; end
    def slow(n); sleep n; "slow-#{n}"; end
  end

  def test_new_handshake_uses_rotated_certificate
    assert_equal('pong', @client.ping)
    install(@cert_b, @key_b)
    @server.reload_ssl!
    assert_equal(202, @server.certificate.serial.to_i)

    DRb::DRbConn.stop_pool
    assert_equal('pong', @client.ping)

    serials = @server.handshakes.map {|h| h[:serial] }
    assert_equal(101, serials.first)
    assert_equal(202, serials.last)
    refute(@server.handshakes.last[:reused])
  end

  def test_established_call_finishes_across_rotation
    slow = Thread.new { @client.slow(0.6) }
    sleep 0.15
    install(@cert_b, @key_b)
    @server.reload_ssl!
    assert_equal('slow-0.6', slow.value)
  end

  def test_invalid_material_keeps_current_certificate
    assert_equal(101, @server.certificate.serial.to_i)
    File.binwrite(@cert_file, 'not a certificate')
    assert_raise(DRb::DRbSSLSocket::CertificateError) { @server.reload_ssl! }
    assert_equal(101, @server.certificate.serial.to_i)

    DRb::DRbConn.stop_pool
    assert_equal('pong', @client.ping)
  end

  def test_mismatched_key_is_rejected
    assert_raise(DRb::DRbSSLSocket::CertificateError) do
      @server.reload_ssl!(certificate: @cert_b, private_key: @key_a)
    end
    assert_equal(101, @server.certificate.serial.to_i)
  end

  def test_session_from_retired_material_is_not_reused
    serial, = tls_handshake(@server.uri)
    assert_equal(101, serial)

    install(@cert_b, @key_b)
    @server.reload_ssl!
    serial, = tls_handshake(@server.uri)
    assert_equal(202, serial)
  end

  def test_plain_server_rejects_reload
    plain = DRb::DRbServer.new('druby://localhost:0', Front.new, {})
    begin
      assert_raise(DRb::DRbError) { plain.reload_ssl! }
    ensure
      plain.stop_service
    end
  end

  private

  def install(cert, key)
    File.binwrite(@cert_file, cert.to_pem)
    File.binwrite(@key_file, key.to_pem)
  end

  def generate_certificate(serial, cn)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    name = OpenSSL::X509::Name.new([["CN", cn]])
    cert.version = 2
    cert.serial = serial
    cert.subject = name
    cert.issuer = name
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    cert.public_key = key.public_key
    cert.sign(key, 'SHA256')
    [cert, key]
  end

  def tls_handshake(uri)
    host, port = DRb::DRbSSLSocket.parse_uri(uri)
    tcp = TCPSocket.new(host, port)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
    ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
    ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION
    ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
    ssl.sync_close = true
    ssl.connect
    [ssl.peer_cert.serial.to_i, ssl.session_reused?]
  ensure
    ssl&.close
  end
end

end

end
