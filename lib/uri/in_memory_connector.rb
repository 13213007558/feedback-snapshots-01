# frozen_string_literal: true

require_relative "common"

module URI
  # A connector that never opens a socket: it decides admission purely from
  # the destination a plan resolves to and records every attempt.
  #
  # Each registered target is a host/port pair.  A resolved URI is approved
  # only when its final host and port match one of the registered targets.
  # Because the URI object already applies its scheme's default port (for
  # example URI::HTTP#port returns 80 when no port is written), matching works
  # whether or not the port appeared explicitly in the reference.
  class InMemoryConnector
    # A single recorded connection attempt.
    class Attempt
      attr_reader :host, :port, :approved

      def initialize(host, port, approved)
        @host = host
        @port = port
        @approved = approved
      end

      def approved?
        @approved
      end

      def to_a
        [host, port, approved]
      end
    end

    # All attempts, in the order #connect was called.
    attr_reader :attempts

    # :call-seq:
    #   InMemoryConnector.new(targets)
    #
    # +targets+ is an enumerable of +[host, port]+ pairs (or a Hash mapping
    # host to port) naming the only destinations the connector admits.
    def initialize(targets)
      @targets = coerce(targets).map { |host, port| [host, normalize_port(port)] }.freeze
      @attempts = []
    end

    # The registered, admitted host/port pairs.
    def targets
      @targets.dup
    end

    # Decides whether +destination+ (a URI string or URI::Generic) may connect,
    # records the decision, and returns the boolean result.
    def connect(destination)
      uri = destination.is_a?(Generic) ? destination : URI.parse(destination)
      host = uri.host
      port = uri.port
      approved = admitted?(host, port)
      @attempts << Attempt.new(host, port, approved)
      approved
    end

    private

    def admitted?(host, port)
      @targets.include?([host, port])
    end

    def normalize_port(port)
      port.nil? ? nil : Integer(port)
    end

    def coerce(targets)
      if targets.is_a?(Hash)
        targets.to_a
      else
        targets.to_a
      end
    end
  end
end
