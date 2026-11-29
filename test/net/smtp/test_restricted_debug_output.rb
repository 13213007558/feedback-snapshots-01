# frozen_string_literal: true

require 'net/smtp'
require 'socket'
require 'stringio'
require 'test/unit'

module Net
  class TestRestrictedDebugOutput < Test::Unit::TestCase
    # A minimal in-process SMTP relay backed by a UNIX socket pair, so the
    # test never has to bind a TCP port. It records the exact bytes the
    # client sends and can be configured to accept or reject AUTH PLAIN.
    class FakeRelay
      attr_reader :received

      def initialize(accept_auth:)
        @accept_auth = accept_auth
        @received = +''
        @client, @server = Socket.pair(:UNIX, :STREAM)
        @thread = Thread.new { serve }
      end

      attr_reader :client

      def join
        @thread.join
      end

      private

      def read_line
        line = @server.gets
        @received << line if line
        line
      end

      def reply(text)
        @server.write(text)
      end

      def serve
        reply("220 ready\r\n")
        while (line = read_line)
          case line.chomp
          when /\AEHLO /
            reply("220-servername\r\n220 AUTH PLAIN LOGIN\r\n")
          when /\AMAIL FROM:/, /\ARCPT TO:/, /\ARSET/
            reply("250 2.1.0 Ok\r\n")
          when 'DATA'
            reply("354 go ahead\r\n")
            loop do
              body = read_line
              break if body.nil? || body.chomp == '.'
            end
            reply("250 2.0.0 queued\r\n")
          when 'QUIT'
            reply("221 2.0.0 bye\r\n")
            break
          when /\AAUTH PLAIN /
            if @accept_auth
              reply("235 2.7.0 Authentication successful\r\n")
            else
              reply("535 5.7.8 Error: authentication failed: bad credentials\r\n")
            end
          when 'AUTH LOGIN'
            reply("334 VXNlcm5hbWU6\r\n")
            read_line
            reply("334 UGFzc3dvcmQ6\r\n")
            read_line
            reply("235 2.7.0 Authentication successful\r\n")
          else
            reply("502 5.5.2 command not recognized\r\n")
          end
        end
      rescue Errno::ECONNRESET, IOError
      ensure
        @server.close
      end
    end

    USER = 'account'
    SECRET = 'password'
    # Base64 of "\0account\0password"
    PLAIN_TOKEN = "\0#{USER}\0#{SECRET}".then { |s| [s].pack('m0') }
    # Tokens that must never appear in a sanitized log.
    SECRET_FRAGMENTS = [USER, SECRET, PLAIN_TOKEN,
                        [USER].pack('m0'), [SECRET].pack('m0')].freeze

    def build_smtp(relay, log_stream)
      smtp = SMTP.new('managed-relay.example', 587, starttls: false)
      client = relay.client
      smtp.define_singleton_method(:tcp_socket) { |*, **| client }
      smtp.set_restricted_debug_output(log_stream)
      smtp
    end

    def assert_discloses_nothing_secret(log)
      SECRET_FRAGMENTS.each do |fragment|
        assert_not_include(log, fragment,
                           "restricted log must not contain #{fragment.inspect}")
      end
    end

    def test_sanitizes_successful_plain_authentication_and_keeps_wire_intact
      relay = FakeRelay.new(accept_auth: true)
      log = StringIO.new
      smtp = build_smtp(relay, log)
      smtp.start(helo: 'ticket-host', user: USER, secret: SECRET, authtype: :plain) do |session|
        session.send_message('message body', 'from@example.com', 'to@example.com')
      end
      relay.join

      public_log = log.string

      # The managed relay still receives the untouched protocol bytes.
      assert_include(relay.received, "AUTH PLAIN #{PLAIN_TOKEN}\r\n")
      assert_include(relay.received, "MAIL FROM:<from@example.com>\r\n")
      assert_include(relay.received, "RCPT TO:<to@example.com>\r\n")

      # The public log keeps the stages and reply codes but no credentials.
      assert_discloses_nothing_secret(public_log)
      assert_include(public_log, 'connection opened managed-relay.example:587')
      assert_include(public_log, '[1] EHLO -> 220')
      assert_include(public_log, 'AUTH -> 235')
      assert_include(public_log, 'MAIL -> 250')
      assert_include(public_log, 'RCPT -> 250')
      assert_include(public_log, 'DATA -> 354')
      assert_include(public_log, 'DATA -> 250')
      assert_include(public_log, 'QUIT -> 221')
    end

    def test_sanitizes_rejected_plain_authentication
      relay = FakeRelay.new(accept_auth: false)
      log = StringIO.new
      smtp = build_smtp(relay, log)
      error = assert_raise(SMTPAuthenticationError) do
        smtp.start(helo: 'ticket-host', user: USER, secret: SECRET, authtype: :plain) { }
      end
      relay.join

      public_log = log.string

      # The rejected credential still reached the relay unchanged.
      assert_include(relay.received, "AUTH PLAIN #{PLAIN_TOKEN}\r\n")

      # The failure is correlated with its reply code, in sanitized form.
      assert_discloses_nothing_secret(public_log)
      assert_include(public_log, 'AUTH -> 535')
      assert_include(public_log,
                     '[3] ERROR Net::SMTPAuthenticationError (535)')
      assert_equal('535', error.response.status)
    end

    def test_output_built_from_failure_object_obeys_same_constraint
      response = SMTP::Response.parse(
        "535 5.7.8 Error: authentication failed: bad credentials\n")
      error = SMTPAuthenticationError.new(response)

      stream = StringIO.new
      SMTP::RestrictedDebugOutput.new(stream).error(error)
      output = stream.string

      assert_discloses_nothing_secret(output)
      assert_equal("[1] ERROR Net::SMTPAuthenticationError (535)\n", output)
    end

    def test_login_continuation_lines_are_masked_as_auth_stages
      relay = FakeRelay.new(accept_auth: true)
      log = StringIO.new
      smtp = build_smtp(relay, log)
      smtp.start(helo: 'ticket-host', user: USER, secret: SECRET, authtype: :login) { }
      relay.join

      public_log = log.string
      assert_include(relay.received, "AUTH LOGIN\r\n")
      assert_discloses_nothing_secret(public_log)
      # Two 334 challenges and the final 235, each labeled AUTH.
      assert_equal(3, public_log.scan(/AUTH ->/).size)
      assert_include(public_log, 'AUTH -> 334')
      assert_include(public_log, 'AUTH -> 235')
    end

    def test_restricted_logger_is_independent_of_raw_debug_output
      relay = FakeRelay.new(accept_auth: true)
      raw = StringIO.new
      smtp = SMTP.new('managed-relay.example', 587, starttls: false)
      client = relay.client
      smtp.define_singleton_method(:tcp_socket) { |*, **| client }
      smtp.set_debug_output(raw)
      smtp.start(helo: 'ticket-host', user: USER, secret: SECRET, authtype: :plain) { }
      relay.join

      # The legacy raw logger is untouched and still shows the full bytes.
      assert_include(raw.string, "AUTH PLAIN #{PLAIN_TOKEN}")
      assert_nil(smtp.restricted_debug_output)
    end

    def test_disabling_restricted_logger
      smtp = SMTP.new('localhost', 25)
      smtp.set_restricted_debug_output(StringIO.new)
      assert_kind_of(SMTP::RestrictedDebugOutput, smtp.restricted_debug_output)
      smtp.restricted_debug_output = nil
      assert_nil(smtp.restricted_debug_output)
    end

    def test_error_without_attached_response
      stream = StringIO.new
      logger = SMTP::RestrictedDebugOutput.new(stream)
      logger.error(RuntimeError.new('boom'))
      assert_equal("[1] ERROR RuntimeError\n", stream.string)
    end
  end
end
