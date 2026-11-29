# frozen_string_literal: true

module Net
  class SMTP
    # A debug output stream that records the SMTP session stages suitable for
    # attaching to a support ticket, without disclosing credentials or other
    # command/reply payloads.
    #
    # Unlike the raw stream configured with Net::SMTP#set_debug_output, which
    # dumps every byte exchanged with the server (including the base64 tokens
    # of an AUTH exchange), this logger emits one sanitized line per protocol
    # stage:
    #
    # * the connection and TLS handshakes,
    # * each SMTP command as its verb only (for example +EHLO+, +AUTH+), with
    #   the three-digit reply code it received,
    # * the exception class raised when a reply is rejected.
    #
    # Authentication material is never written: the argument of an +AUTH+
    # command and every continuation line of the SASL exchange are replaced by
    # the +AUTH+ stage name, and only the numeric reply codes are kept.
    # The bytes actually sent to the relay are not affected.
    class RestrictedDebugOutput
      # @param stream an object responding to #<< (such as +StringIO+ or +$stderr+)
      def initialize(stream)
        @stream = stream
        @sequence = 0
        @auth_active = false
      end

      # Records the opening of the underlying TCP connection.
      def connection_opened(address, port)
        write("connection opened #{address}:#{port}")
      end

      # Records that a TLS handshake has completed.
      def tls_started
        write('TLS connection started')
      end

      # Records a single command/reply pair.
      #
      # +reqline+ is the exact line sent to the server and is only used to
      # determine the stage name; its payload is never written.
      # +response+ is the Net::SMTP::Response returned by the server, from
      # which only the three-digit status code is recorded.
      def exchange(reqline, response)
        stage = stage_name(reqline)
        @auth_active = response.continue? if stage == 'AUTH'
        @sequence += 1
        write("[#{@sequence}] #{stage} -> #{response.status}")
      end

      # Records an exception raised while processing a reply. The exception
      # message may contain server-provided text, so only its class name and
      # the response status are recorded.
      def error(exception)
        response = exception.respond_to?(:response) ? exception.response : nil
        status = response&.status
        @sequence += 1
        write("[#{@sequence}] ERROR #{exception.class}" + (status ? " (#{status})" : ''))
      end

      private

      def stage_name(reqline)
        command = reqline.to_s.split(' ', 2).first.to_s
        if command.upcase == 'AUTH'
          @auth_active = true
          return 'AUTH'
        end
        return 'AUTH' if @auth_active
        command.empty? ? 'UNKNOWN' : command.upcase
      end

      def write(line)
        @stream << line << "\n"
      end
    end
  end
end
