# frozen_string_literal: true

module Excon
  # An egress policy decides, before each actual dial, whether a resolved
  # candidate address is one the local outbound rules allow this connection
  # to use. Excon consults the policy for every candidate returned by the
  # resolver, and again before reusing a pooled connection, so a policy that
  # is tightened between requests takes effect on the next request.
  #
  # The policy is deliberately small: any object that responds to
  # +#allow?(**)+ with a boolean can be configured with +:egress_policy+. This
  # built-in implementation holds an allowlist of IP addresses and ranges,
  # optionally restricted by port.
  #
  #   Excon::EgressPolicy.new(
  #     allow: ['10.0.0.5', IPAddr.new('10.0.1.0/24'), { ip: '10.0.2.7', port: 8443 }]
  #   )
  class EgressPolicy
    # A single allowlist entry: an IPAddr (single host or subnet) and the port
    # it is allowed on, where nil means every port.
    Entry = Struct.new(:range, :port) do
      def allow?(ip, port)
        range.include?(ip) && (self.port.nil? || self.port == port)
      end
    end

    # @param allow [Array] IP address strings, IPAddr ranges, or +{ip:, port:}+
    #   hashes describing the destinations connections may dial
    def initialize(allow: [])
      @entries = Array(allow).map { |rule| build_entry(rule) }.freeze
    end

    # @return [Boolean] whether the candidate may be dialed
    # @param address [String] the resolved candidate IP address
    # @param port [Integer] the port that would be dialed
    # @param host [String] the original target hostname, for richer policies
    def allow?(address:, port:, host:)
      ip = IPAddr.new(address)
      @entries.any? { |entry| entry.allow?(ip, port) }
    rescue IPAddr::Error
      false
    end

    private

    def build_entry(rule)
      case rule
      when Hash
        range = IPAddr.new(rule.fetch(:ip))
        Entry.new(range, rule[:port]&.to_i)
      when IPAddr
        Entry.new(rule, nil)
      else
        Entry.new(IPAddr.new(rule), nil)
      end
    end
  end
end
