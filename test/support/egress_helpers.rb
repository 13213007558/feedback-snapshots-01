# frozen_string_literal: true

# Fakes for testing Excon's egress policy without touching the network:
#
# - EgressResolver answers each_address from a fixed, ordered address list.
# - MemoryDialer dials in memory: it records every dial, fails configured
#   addresses, and returns a MemoryIO for addresses allowed to connect.
# - RecordingPolicy wraps an allow check and records each decision, so a test
#   can assert every allow/deny event Excon made.
#
# MemoryIO is a minimal socket double: writes are buffered, reads return a
# fixed HTTP response, and the socket options Excon sets after connecting are
# accepted. Nothing opens a real socket.
module EgressHelpers
  # Resolver double: returns a fixed ordered list of candidate addresses.
  class EgressResolver
    def initialize(addresses)
      @addresses = addresses
    end

    def each_address(_name)
      @addresses.each { |address| yield address }
    end
  end

  # Policy double recording every decision. The block (or an allowlist Array
  # of IPs) decides whether an address is allowed.
  class RecordingPolicy
    attr_reader :events

    def initialize(allowlist = nil, &block)
      @events = []
      @decider = block || ->(address:, **) { Array(allowlist).include?(address) }
    end

    def allow?(address:, port:, host:)
      decision = @decider.call(address: address, port: port, host: host)
      @events << { address: address, port: port, host: host, allowed: decision }
      decision
    end

    def allowed
      @events.select { |event| event[:allowed] }
    end

    def denied
      @events.reject { |event| event[:allowed] }
    end
  end

  # In-memory socket double standing in for a connected ::Socket.
  class MemoryIO
    attr_reader :written, :options, :remote_ip

    def initialize(remote_ip, response)
      @remote_ip = remote_ip
      @canned_response = response
      @response = response.dup
      @written = String.new(encoding: Encoding::BINARY)
      @options = []
      @closed = false
    end

    def write(data)
      @written << data
      data.bytesize
    end
    alias write_nonblock write

    def read(max_length)
      # A reusable keep-alive connection serves a fresh response per request.
      if @response.empty? && !@written.empty?
        @response = @canned_response.dup
      end
      return nil if @response.empty?

      chunk = @response.slice!(0, max_length)
      chunk.empty? ? nil : chunk
    end

    def read_nonblock(max_length, buffer = nil)
      chunk = read(max_length) or raise EOFError
      return chunk if buffer.nil?

      buffer.replace(chunk)
      buffer
    end

    def setsockopt(level, name, value)
      @options << [level, name, value]
      0
    end

    def getsockopt(*)
      # SO_ERROR always reports success for an in-memory connection.
      ::Socket::Option.int(::Socket::AF_INET, ::Socket::SOL_SOCKET, ::Socket::SO_ERROR, 0)
    end

    def getsockname
      ::Socket.sockaddr_in(0, @remote_ip)
    end

    def close
      @closed = true
    end

    def closed?
      @closed
    end

    def to_io
      self
    end

    def to_s
      "memory:#{@remote_ip}"
    end
  end

  # Dialer double: records each dial, raises Errno::ECONNREFUSED for addresses
  # in +failing+, and returns a fresh MemoryIO for every other address.
  class MemoryDialer
    attr_reader :dials

    def initialize(failing: [], response: nil)
      @failing = failing
      @response = response || default_response
      @dials = []
    end

    def dial(address:, port:, family: nil)
      @dials << { address: address, port: port, family: family }
      raise Errno::ECONNREFUSED, "memory dialer refuses #{address}:#{port}" if @failing.include?(address)

      MemoryIO.new(address, @response.dup)
    end

    private

    def default_response
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
    end
  end

  # Builds the datum Excon::Socket needs, shared by the socket-level tests.
  def socket_data(hostname: 'service.example', port: 8443, **overrides)
    {
      hostname: hostname,
      host: hostname,
      port: port,
      nonblock: true,
      family: nil,
      reuseaddr: false,
      tcp_nodelay: false,
      keepalive: nil,
      connect_timeout: 5,
      read_timeout: 5,
      write_timeout: 5,
      chunk_size: 1_048_576,
      resolv_resolver: overrides.delete(:resolver),
      resolver_factory: Class.new { def self.create_resolver; nil; end },
      egress_policy: overrides.delete(:policy),
      dialer: overrides.delete(:dialer)
    }.merge(overrides)
  end
end
