# coding: utf-8
require 'net/smtp'
require 'test/unit'

unless defined?(OpenSSL::VERSION)
  warn "#{__FILE__}: openssl library not loaded; skipping"
  return
end

module Net
  # Replays scripted SMTP dialogs over a socket pair so the session's
  # authentication/TLS state can be attributed to the exact commands that were
  # actually exchanged, rather than to the client's TLS configuration.
  class TestSessionSecurity < Test::Unit::TestCase
    CA_FILE = File.expand_path("../fixtures/cacert.pem", __dir__)
    SERVER_KEY = File.expand_path("../fixtures/server.key", __dir__)
    SERVER_CERT = File.expand_path("../fixtures/server.crt", __dir__)

    # Net::SMTP subclass whose TCP transport is the test socket pair.
    class MySMTP < SMTP
      def initialize(socket, **kw)
        @fake_socket = socket
        super("localhost", starttls: false, **kw)
      end

      def tcp_socket(*)
        @fake_socket
      end
    end

    # Scripted, controllable SMTP stand-in. It records every command received
    # before and after the TLS upgrade separately and can be told to fail the
    # upgrade at the command level or at the TLS handshake level.
    class ScriptedServer
      attr_reader :plain_commands, :tls_commands
      attr_reader :ehlo_count, :starttls_command_count, :auth_phase

      # mode:
      #   :starttls_ok      -> STARTTLS succeeds, two different EHLO greetings
      #   :starttls_refused -> STARTTLS answers 550 (upgrade fails)
      #   :handshake_fail   -> STARTTLS answers 220 but the TLS accept aborts
      #   :smtps            -> immediate TLS, no STARTTLS
      def initialize(socket, mode:)
        @socket = socket
        @mode = mode
        @plain_commands = []
        @tls_commands = []
        @ehlo_count = 0
        @starttls_command_count = 0
        @auth_phase = nil
        @tls = false
      end

      def run
        if @mode == :smtps
          accept_tls
          @socket.puts "220 fakeserver\r\n"
          loop_commands
        else
          @socket.puts "220 fakeserver\r\n"
          loop_commands
        end
      rescue Errno::ECONNRESET, Errno::EPIPE, EOFError, IOError, OpenSSL::SSL::SSLError
        # Client tears the connection down on failure; nothing to do.
      end

      private

      def loop_commands
        while (cmd = @socket.gets&.chomp)
          record(cmd)
          case cmd
          when /\AEHLO /
            answer_ehlo
          when "STARTTLS"
            handle_starttls
          when /\AAUTH /
            handle_auth(cmd)
          when /\AMAIL FROM:/, /\ARCPT TO:/, "DATA", "RSET"
            answer_delivery(cmd)
          when "QUIT"
            @socket.puts "221 2.0.0 Bye\r\n"
            break
          else
            @socket.puts "502 5.5.2 Error: command not recognized\r\n"
          end
        end
      end

      def record(cmd)
        if @tls
          @tls_commands << cmd
        else
          @plain_commands << cmd
        end
      end

      # Replays two legitimate but distinct EHLO greetings. The cleartext
      # greeting never advertises AUTH; the post-upgrade greeting does.
      def answer_ehlo
        @ehlo_count += 1
        if @tls || @mode == :smtps
          @socket.puts "250-fakeserver\r\n"
          @socket.puts "250-AUTH PLAIN LOGIN\r\n"
          @socket.puts "250 8BITMIME\r\n"
        else
          @socket.puts "250-fakeserver\r\n"
          @socket.puts "250-STARTTLS\r\n"
          @socket.puts "250 8BITMIME\r\n"
        end
      end

      def handle_starttls
        @starttls_command_count += 1
        if @mode == :starttls_refused
          @socket.puts "550 5.7.4 STARTTLS unavailable\r\n"
          return
        end
        @socket.puts "220 2.0.0 Ready to start TLS\r\n"
        if @mode == :handshake_fail
          # Abort instead of performing the TLS handshake.
          @socket.close
          return
        end
        accept_tls
      end

      def accept_tls
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.add_certificate(
          OpenSSL::X509::Certificate.new(File.read(SERVER_CERT)),
          OpenSSL::PKey.read(File.read(SERVER_KEY)),
          [OpenSSL::X509::Certificate.new(File.read(CA_FILE))])
        ssl = OpenSSL::SSL::SSLSocket.new(@socket, ctx)
        ssl.sync_close = true
        ssl.accept
        @socket = ssl
        @tls = true
      end

      def handle_auth(cmd)
        @auth_phase = @tls ? :tls : :plain
        # Fixed credentials "account"/"password", matching the PLAIN payload.
        if cmd == "AUTH PLAIN AGFjY291bnQAcGFzc3dvcmQ="
          @socket.puts "235 2.7.0 Authentication successful\r\n"
        else
          @socket.puts "535 5.7.8 Error: authentication failed\r\n"
        end
      end

      def answer_delivery(cmd)
        case cmd
        when "DATA"
          @socket.puts "354 End data with <CR><LF>.<CR><LF>\r\n"
          while (line = @socket.gets)
            break if line.chomp == "."
          end
          @socket.puts "250 2.0.0 Ok: queued\r\n"
        else
          @socket.puts "250 2.1.0 Ok\r\n"
        end
      end
    end

    def teardown
      @server_thread&.join
      @server_socket&.close
      @client_socket&.close
    end

    def socket_pair
      if Object.const_defined?(:UNIXSocket)
        UNIXSocket.pair
      else
        Socket.pair(:INET, :STREAM, 0)
      end
    end

    # Starts the stand-in and returns the client side of the pair.
    def start_server(mode)
      @server_socket, @client_socket = socket_pair
      server = ScriptedServer.new(@server_socket, mode: mode)
      @server_thread = Thread.new { server.run }
      [@client_socket, server]
    end

    def client(socket, **kw)
      MySMTP.new(socket, tls_verify: false, **kw)
    end

    def test_auth_and_delivery_attribute_to_upgraded_greeting
      socket, server = start_server(:starttls_ok)
      smtp = client(socket)
      smtp.enable_starttls
      smtp.start(helo: "mail.example", user: "account", secret: "password", authtype: :plain)

      # Two legitimate EHLO rounds were replayed.
      assert_equal(2, server.ehlo_count)
      # Observed live transport state, not the client configuration.
      assert_equal(true, smtp.encrypted?)
      assert_equal(true, smtp.capabilities_secured?)
      assert_equal(true, smtp.authenticated?)
      # The authenticated capabilities come from the post-upgrade greeting.
      assert_equal(["PLAIN", "LOGIN"], smtp.capable_auth_types)
      assert_equal(false, smtp.capable?("STARTTLS"))

      # AUTH only ever crossed the TLS channel, never in cleartext.
      assert_equal([], server.plain_commands.grep(/\AAUTH/))
      assert_equal(["AUTH PLAIN AGFjY291bnQAcGFzc3dvcmQ="],
                   server.tls_commands.grep(/\AAUTH/))

      # Real delivery instructions are also attributed to the secured channel.
      smtp.send_message("Subject: test\r\n\r\nhello", "from@example.com", "to@example.com")
      assert_equal([], server.plain_commands.grep(/\AMAIL/))
      assert_include(server.tls_commands, "MAIL FROM:<from@example.com>")
      assert_include(server.tls_commands, "RCPT TO:<to@example.com>")
    ensure
      smtp&.finish if smtp&.started?
    end

    def test_command_level_upgrade_failure_skips_authentication
      socket, server = start_server(:starttls_refused)
      smtp = client(socket)
      smtp.enable_starttls
      assert_raise(Net::SMTPFatalError) do
        smtp.start(user: "account", secret: "password", authtype: :plain)
      end

      # Only the first EHLO exists; there is no post-upgrade greeting.
      assert_equal(1, server.ehlo_count)
      assert_equal(1, server.starttls_command_count)
      # The stand-in never received credentials, and the session state agrees.
      assert_equal([], server.plain_commands.grep(/\AAUTH/))
      assert_equal([], server.tls_commands)
      assert_nil(server.auth_phase)
      assert_equal(false, smtp.encrypted?)
      assert_equal(false, smtp.authenticated?)
      assert_nil(smtp.capabilities)
      assert_equal(false, smtp.capabilities_secured?)
      assert_equal(false, smtp.started?)
    end

    def test_handshake_level_upgrade_failure_skips_authentication
      socket, server = start_server(:handshake_fail)
      smtp = client(socket)
      smtp.enable_starttls
      # The exact error class differs across platforms (SSLError or a system
      # call error such as EPIPE); what matters is that the TLS handshake never
      # completes and authentication is never attempted.
      assert_raise_kind_of(OpenSSL::SSL::SSLError, SystemCallError) do
        smtp.start(user: "account", secret: "password", authtype: :plain)
      end

      assert_equal(1, server.ehlo_count)
      assert_equal(1, server.starttls_command_count)
      assert_equal([], server.plain_commands.grep(/\AAUTH/))
      assert_equal([], server.tls_commands)
      assert_nil(server.auth_phase)
      assert_equal(false, smtp.encrypted?)
      assert_equal(false, smtp.authenticated?)
      assert_nil(smtp.capabilities)
      assert_equal(false, smtp.capabilities_secured?)
      assert_equal(false, smtp.started?)
    end

    def test_explicit_direct_tls_remains_allowed
      socket, server = start_server(:smtps)
      smtp = client(socket)
      smtp.enable_tls
      smtp.start(helo: "mail.example", user: "account", secret: "password", authtype: :plain)

      # Direct TLS never uses STARTTLS but is still a secured channel.
      assert_equal(0, server.starttls_command_count)
      assert_equal(true, smtp.encrypted?)
      assert_equal(true, smtp.capabilities_secured?)
      assert_equal(true, smtp.authenticated?)
      assert_equal(["PLAIN", "LOGIN"], smtp.capable_auth_types)
      assert_equal(["AUTH PLAIN AGFjY291bnQAcGFzc3dvcmQ="],
                   server.tls_commands.grep(/\AAUTH/))
      assert_equal([], server.plain_commands)

      smtp.send_message("Subject: direct\r\n\r\nbody", "from@example.com", "to@example.com")
      assert_include(server.tls_commands, "MAIL FROM:<from@example.com>")
    ensure
      smtp&.finish if smtp&.started?
    end

    def test_configured_tls_is_not_evidence_of_encryption
      socket, server = start_server(:starttls_refused)
      smtp = client(socket)
      smtp.enable_starttls
      # Configuration claims STARTTLS, but the live upgrade must not.
      assert_equal(:always, smtp.starttls?)
      assert_raise(Net::SMTPFatalError) { smtp.start }
      assert_equal(true, smtp.starttls_always?)
      assert_equal(false, smtp.encrypted?)
      assert_equal(0, server.tls_commands.length)
    end
  end
end
