# frozen_string_literal: true

module Excon
  # The default dialer opens a TCP socket to one resolved address. Excon
  # delegates the actual connect(2) here so the transport can be replaced
  # (e.g. with an in-memory dialer in tests) through the +:dialer+ connection
  # option. A custom dialer only needs to implement +#dial+ with the same
  # signature and return a connected socket; it may ignore +connect_wait+.
  class Dialer
    # @param data [Hash] the connection's datum
    # @param connect_wait [#call] called with a socket while a nonblocking
    #   connect is in progress, returning once it is writable or timing out
    def initialize(data, connect_wait = nil)
      @data = data
      @connect_wait = connect_wait
    end

    # Opens a TCP connection to +address+ on +port+, including the nonblocking
    # connect retry loop. On failure the partially opened socket is closed.
    #
    # @param address [String] the resolved IP address to dial
    # @param port [Integer] the port to dial
    # @param family [Integer, nil] optional address family hint
    # @return [Socket] a connected socket
    # @raise [SystemCallError] if the connection fails
    def dial(address:, port:, family: nil)
      sockaddr = ::Socket.sockaddr_in(port, address)
      addrinfo = Addrinfo.getaddrinfo(address, port, family, :STREAM).first
      socket = ::Socket.new(addrinfo.pfamily, addrinfo.socktype, addrinfo.protocol)

      if @data[:reuseaddr]
        socket.setsockopt(::Socket::Constants::SOL_SOCKET, ::Socket::Constants::SO_REUSEADDR, true)
        if defined?(::Socket::Constants::SO_REUSEPORT)
          socket.setsockopt(::Socket::Constants::SOL_SOCKET, ::Socket::Constants::SO_REUSEPORT, true)
        end
      end

      begin
        if @data[:nonblock]
          connect_nonblock(socket, sockaddr, addrinfo)
        else
          socket.connect(sockaddr)
        end
      rescue SystemCallError
        socket.close rescue nil
        raise
      end

      socket
    end

    private

    def connect_nonblock(socket, sockaddr, addrinfo)
      socket.connect_nonblock(sockaddr)
    rescue *Socket::CONNECT_RETRY_EXCEPTION_CLASSES
      @connect_wait&.call(socket)
      begin
        # macOS 27 raises EISCONN below even when the connect failed, so check SO_ERROR first
        errno = socket.getsockopt(::Socket::SOL_SOCKET, ::Socket::SO_ERROR).int
        raise(SystemCallError.new("connect(2) for #{addrinfo.inspect_sockaddr}", errno)) unless errno.zero?

        socket.connect_nonblock(sockaddr)
      rescue Errno::EISCONN
        # already connected
      end
    end
  end
end
