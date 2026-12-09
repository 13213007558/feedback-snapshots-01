# frozen_string_literal: true

require_relative "helper"

if ::Puma::HAS_SSL
  require "puma/minissl"
  require "openssl"
  require "fileutils"
  require "tmpdir"

  # Exercises live TLS certificate rotation in a running Puma process:
  # new handshakes pick up the reloaded generation while connections
  # negotiated before the switch keep their original certificate and finish
  # their full response body.
  class TestSSLCertReload < PumaTest
    OLD_SERIAL = 10_001
    NEW_SERIAL = 20_002
    NEWER_SERIAL = 30_003

    LONG_CHUNKS = 12
    LONG_DELAY = 0.08

    def setup
      @tmpdir = Dir.mktmpdir("puma-ssl-reload-")
      @server = nil
      @port = UniquePort.call
      old_crt, old_key = write_cert("old", OLD_SERIAL)
      FileUtils.cp(old_crt, live_cert)
      FileUtils.cp(old_key, live_key)
    end

    def teardown
      @server&.stop(true)
      FileUtils.rm_rf(@tmpdir)
    end

    def live_cert
      File.join(@tmpdir, "server.crt")
    end

    def live_key
      File.join(@tmpdir, "server.key")
    end

    def write_cert(label, serial)
      key = OpenSSL::PKey::RSA.new(2048)
      cert = OpenSSL::X509::Certificate.new
      cert.version = 2
      cert.serial = serial
      name = OpenSSL::X509::Name.parse("/CN=#{label}/O=PumaTest")
      cert.subject = name
      cert.issuer = name
      cert.not_before = Time.now - 3600
      cert.not_after = Time.now + 3600 * 24
      cert.public_key = key.public_key

      factory = OpenSSL::X509::ExtensionFactory.new
      factory.subject_certificate = cert
      factory.issuer_certificate = cert
      cert.add_extension(factory.create_extension("basicConstraints", "CA:FALSE", true))
      cert.add_extension(factory.create_extension("subjectAltName", "IP:127.0.0.1"))
      cert.sign(key, OpenSSL::Digest.new("SHA256"))

      crt_path = File.join(@tmpdir, "#{label}.crt")
      key_path = File.join(@tmpdir, "#{label}.key")
      File.write(crt_path, cert.to_pem)
      File.write(key_path, key.to_pem)
      [crt_path, key_path]
    end

    def app_fast
      lambda do |_env|
        body = "fast-ok\n"
        [200, { "content-type" => "text/plain", "content-length" => body.bytesize.to_s }, [body]]
      end
    end

    def chunk_for(id, index)
      prefix = format("L%<id>d-C%<i>03d-", id: id, i: index)
      chunk = prefix + ("x" * (256 - prefix.bytesize - 1)) + "\n"
      raise "bad chunk" unless chunk.bytesize == 256

      chunk
    end

    def long_body(id)
      (0...LONG_CHUNKS).map { |index| chunk_for(id, index) }.join
    end

    def app_long
      fast_body = "fast-ok\n"
      lambda do |env|
        if env["PATH_INFO"] == "/fast"
          return [200, { "content-type" => "text/plain",
                         "content-length" => fast_body.bytesize.to_s }, [fast_body]]
        end

        id = env["QUERY_STRING"].to_s[/id=(\d+)/, 1].to_i
        expected = long_body(id)
        enumerator = Enumerator.new do |yielder|
          LONG_CHUNKS.times do |index|
            yielder << chunk_for(id, index)
            sleep LONG_DELAY
          end
        end
        [200, { "content-type" => "application/octet-stream",
                "content-length" => expected.bytesize.to_s }, enumerator]
      end
    end

    def start_server(app, via_bind_url: true)
      log_writer = Puma::LogWriter.new(StringIO.new, StringIO.new)
      @server = Puma::Server.new(app, nil,
                                 { min_threads: 2, max_threads: 8, log_writer: log_writer })
      if via_bind_url
        url = "ssl://127.0.0.1:#{@port}?cert=#{live_cert}&key=#{live_key}"
        @server.binder.parse([url], log_writer, "test")
      else
        ctx = Puma::MiniSSL::Context.new
        ctx.cert = live_cert
        ctx.key = live_key
        ctx.verify_mode = Puma::MiniSSL::VERIFY_NONE
        @server.add_ssl_listener("127.0.0.1", @port, ctx)
      end
      @server.run
      wait_for_tcp
    end

    def wait_for_tcp
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10
      loop do
        begin
          TCPSocket.new("127.0.0.1", @port).close
          return
        rescue SystemCallError
          raise "test server did not start" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

          sleep 0.02
        end
      end
    end

    def ssl_client
      tcp = TCPSocket.new("127.0.0.1", @port)
      context = OpenSSL::SSL::SSLContext.new
      context.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ssl = OpenSSL::SSL::SSLSocket.new(tcp, context)
      ssl.sync_close = true
      ssl.connect
      ssl
    end

    def request_cert_serial_and_body(path = "/")
      ssl = ssl_client
      serial = ssl.peer_cert.serial.to_i
      ssl.write("GET #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      data = +""
      begin
        loop { data << ssl.readpartial(16_384) }
      rescue EOFError
        # Final response bytes are already accumulated.
      end
      [serial, data]
    ensure
      ssl&.close rescue nil
    end

    def renew_live_cert(label, serial)
      crt_path, key_path = write_cert(label, serial)
      File.rename(crt_path, live_cert)
      File.rename(key_path, live_key)
    end

    def test_new_handshakes_follow_confirmed_generation
      start_server(app_fast)

      serial, data = request_cert_serial_and_body("/")
      assert_equal OLD_SERIAL, serial
      assert_match %r{HTTP/1\.[01] 200}, data
      assert_includes data, "fast-ok"

      renew_live_cert("new", NEW_SERIAL)
      reports = @server.reload_ssl_certificates!
      assert_equal 1, reports.size
      assert_equal 1, reports.first[:generation]
      assert_equal NEW_SERIAL, reports.first[:certificate][:serial_decimal]

      serial, data = request_cert_serial_and_body("/")
      assert_equal NEW_SERIAL, serial
      assert_match %r{HTTP/1\.[01] 200}, data
      assert_includes data, "fast-ok"

      renew_live_cert("newer", NEWER_SERIAL)
      reports = @server.reload_ssl_certificates!
      assert_equal 2, reports.first[:generation]
      assert_equal NEWER_SERIAL, reports.first[:certificate][:serial_decimal]

      serial, _data = request_cert_serial_and_body("/")
      assert_equal NEWER_SERIAL, serial
    end

    def test_existing_session_keeps_old_cert_and_full_body_across_reload
      start_server(app_long)
      expected = long_body(7)
      result = {}

      client = Thread.new do
        ssl = nil
        begin
          ssl = ssl_client
          result[:serial_connect] = ssl.peer_cert.serial.to_i
          ssl.write("GET /long?id=7 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

          headers = +""
          headers << ssl.readpartial(16_384) until headers.include?("\r\n\r\n")
          _head, leftover = headers.split("\r\n\r\n", 2)
          length = headers[/[Cc]ontent-[Ll]ength:\s*(\d+)/, 1].to_i

          body = +leftover
          body << ssl.readpartial(16_384) while body.bytesize < length
          result[:body] = body
          result[:serial_end] = ssl.peer_cert.serial.to_i
        rescue StandardError => e
          result[:error] = "#{e.class}: #{e.message}"
        ensure
          ssl&.close rescue nil
        end
      end

      # Let the stream deliver roughly half of its body before switching.
      sleep(LONG_CHUNKS * LONG_DELAY / 2.0 + 0.2)

      renew_live_cert("new", NEW_SERIAL)
      reports = @server.reload_ssl_certificates!
      assert_equal 1, reports.first[:generation]

      assert client.join(20), "long client thread did not finish in time"
      assert_nil result[:error], "long client errored: #{result[:error]}"

      assert_equal expected.bytesize, result[:body]&.bytesize
      assert_equal expected, result[:body]
      assert_equal OLD_SERIAL, result[:serial_connect]
      assert_equal OLD_SERIAL, result[:serial_end]

      # New handshakes after the switch use the new certificate and still work.
      serial, data = request_cert_serial_and_body("/fast")
      assert_equal NEW_SERIAL, serial
      assert_includes data, "fast-ok"
    end

    def test_direct_context_listener_reloads_replaced_files
      start_server(app_fast, via_bind_url: false)

      serial, _data = request_cert_serial_and_body("/")
      assert_equal OLD_SERIAL, serial

      renew_live_cert("new", NEW_SERIAL)
      reports = @server.reload_ssl_certificates!
      assert_equal 1, reports.size
      assert_equal 1, reports.first[:generation]
      assert_equal NEW_SERIAL, reports.first[:certificate][:serial_decimal]

      serial, data = request_cert_serial_and_body("/")
      assert_equal NEW_SERIAL, serial
      assert_match %r{HTTP/1\.[01] 200}, data
    end
  end
else
  warn "Skipping TestSSLCertReload: Puma compiled without SSL support"
end
