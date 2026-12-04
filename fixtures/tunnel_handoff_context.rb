# frozen_string_literal: true

# Acceptance fixtures for HTTP/1 CONNECT tunnel handoff.
#
# A pair of in-memory connections (a Unix socket pair, whose bytes never touch
# disk) is wrapped in {TunnelHandoff::CountingStream}, which records every real
# `close` and exposes read-entry points for deterministic cancellation.

require "protocol/http1/connection"

require "socket"

module TunnelHandoff
	# Raised inside an original-caller thread to model cancellation (a deadline
	# or an explicit abort) scheduled around the handoff boundary.
	Canceled = Class.new(RuntimeError)

	# One endpoint of an in-memory connection pair. The counting wrapper is the
	# exact object stored by `Protocol::HTTP1::Connection`, so `hijack!` hands
	# this same instance to the application and every close at the ownership
	# boundary is observed.
	class CountingStream
		def initialize(io, name)
			@io = io
			@name = name
			@close_count = 0
			@read_observers = []
			@lock = Mutex.new
		end

		attr_reader :close_count, :name

		# Register a callback invoked with the read method name before each read.
		def on_read(&observer)
			@read_observers << observer
		end

		def gets(separator = nil, limit = nil)
			notify_read(:gets)
			if limit
				@io.gets(separator, limit)
			else
				@io.gets(separator)
			end
		end

		def readpartial(length)
			notify_read(:readpartial)
			@io.readpartial(length)
		end

		def read(length = nil)
			@io.read(length)
		end

		def write(*chunks)
			@io.write(*chunks)
		end

		def flush
			@io.flush
		end

		# Count close requests reaching the real stream. A second close propagates
		# the underlying IO error, which makes accidental double ownership visible.
		def close
			@lock.synchronize { @close_count += 1 }
			@io.close
		end

		def close_read
			@io.close_read
		end

		def close_write
			@io.close_write
		end

		def closed?
			@io.closed?
		end

		private

		def notify_read(method)
			@read_observers.each do |observer|
				observer.call(method)
			end
		end
	end

	# A fresh pair of counted, in-memory connections.
	class Pair
		def initialize
			client_io, server_io = Socket.pair(Socket::PF_UNIX, Socket::SOCK_STREAM)
			@client = CountingStream.new(client_io, "client")
			@server = CountingStream.new(server_io, "server")
		end

		attr_reader :client, :server

		def close
			@client.close rescue nil
			@server.close rescue nil
		end
	end

	# Scripted behaviour for the proxy peer on the server end of the pair.
	module Peer
		# Drain the CONNECT request header block so the scripted peer stays in sync.
		def self.read_request_headers(stream)
			while line = stream.gets(Protocol::HTTP1::Connection::CRLF)
				break if line.chomp.empty?
			end
		end

		# Send a successful tunnel handshake. `trailing_bytes` is appended to the
		# same write that terminates the header block, modelling the first tunnel
		# bytes already left on the connection when the response is parsed.
		def self.accept_connect(stream, trailing_bytes = nil, status: 200, reason: "Connection Established")
			payload = +"HTTP/1.1 #{status} #{reason}\r\n\r\n"
			payload << trailing_bytes if trailing_bytes
			stream.write(payload)
			stream.flush
		end

		# Send an ordinary rejection as a normal length-delimited HTTP response.
		def self.reject_connect(stream, status:, reason:, body:, headers: {})
			payload = +"HTTP/1.1 #{status} #{reason}\r\n"
			payload << "content-length: #{body.bytesize}\r\n"
			headers.each do |name, value|
				payload << "#{name}: #{value}\r\n"
			end
			payload << "\r\n"
			payload << body
			stream.write(payload)
			stream.flush
		end
	end

	# The canonical original-caller procedure for a CONNECT handoff.
	#
	# The caller writes the CONNECT request, reads the response, and only takes
	# over the underlying IO when the status opens a tunnel (200). On rejection
	# the response is consumed as an ordinary body and the connection is closed
	# by the caller, because no takeover happened. Cancellation before a
	# successful handoff triggers the same connection cleanup; cancellation
	# after `hijack!` leaves close responsibility with the tunnel owner.
	#
	# @return [Hash] the outcome obtained by the original caller.
	def self.establish(client, target:, authority: "proxy.example:8443")
		tunnel = nil

		client.write_request(
			authority,
			Protocol::HTTP1::Connection::CONNECT,
			target,
			Protocol::HTTP1::Connection::HTTP11,
			[]
		)
		# `write_request` emits the request line and headers; the empty line that
		# terminates the header block is the caller's responsibility for a
		# bodyless CONNECT request.
		client.stream.write(Protocol::HTTP1::Connection::CRLF)

		_version, status, _reason, _headers, body =
			client.read_response(Protocol::HTTP1::Connection::CONNECT)

		if status == 200
			# The real, usable tunnel IO is handed over only at this boundary.
			# Bytes buffered after the handshake travel with the same stream.
			tunnel = client.hijack!
			first_chunk = tunnel.readpartial(4096)

			return {
				outcome: :tunnel,
				status: status,
				tunnel: tunnel,
				first_chunk: first_chunk,
				body: body
			}
		else
			payload = +""
			while chunk = body.read
				payload << chunk
			end
			body.close

			# No takeover: the Connection still owns the stream at this point.
			ownership = client.hijacked? ? :released : :connection
			client.close

			return {
				outcome: :rejected,
				status: status,
				body: payload,
				ownership: ownership
			}
		end
	rescue Canceled => error
		taken_over = client.hijacked?
		client.close unless taken_over

		return {
			outcome: :canceled,
			error: error,
			tunnel: tunnel,
			hijacked: taken_over
		}
	end
end

TunnelHandoffContext = Sus::Shared("a counted in-memory CONNECT handoff pair") do
	let(:handoff_pair) {TunnelHandoff::Pair.new}
	let(:client_stream) {handoff_pair.client}
	let(:server_stream) {handoff_pair.server}
	let(:client) {Protocol::HTTP1::Connection.new(client_stream)}
end
