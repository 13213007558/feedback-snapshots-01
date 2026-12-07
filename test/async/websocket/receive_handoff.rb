# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/websocket/client"

require "protocol/websocket/framer"
require "protocol/websocket/connection"

# In-memory fixtures for the receive-handoff lifecycle. The byte transport is
# a scripted pair of memory endpoints; every WebSocket frame is encoded and
# decoded by the real Protocol::WebSocket implementation.
module ReceiveHandoffSupport
	class MemoryPipe
		def self.pair
			client_side = new
			peer_side = new
			client_side.peer = peer_side
			peer_side.peer = client_side
			[client_side, peer_side]
		end

		def initialize
			@peer = nil
			@incoming = String.new.force_encoding(Encoding::BINARY)
			@read_eof = false
			@close_calls = 0
		end

		attr_accessor :peer
		attr_reader :close_calls

		def write(bytes)
			data = bytes.to_s.b
			@peer.deliver(data)
			data.bytesize
		end

		def deliver(data)
			@incoming << data
		end

		def read(length)
			if @incoming.bytesize >= length
				chunk = @incoming.byteslice(0, length)
				@incoming = @incoming.byteslice(length..) || String.new.force_encoding(Encoding::BINARY)
				chunk
			elsif @read_eof
				nil
			else
				raise EOFError, "memory pipe has no buffered bytes"
			end
		end

		def flush
			# Memory transport is immediately flushed.
		end

		def close
			@close_calls += 1
			@peer.mark_read_eof
		end

		def mark_read_eof
			@read_eof = true
		end
	end

	class RecordingPool
		def initialize
			@token = Object.new
			@released = []
		end

		attr_reader :token, :released

		def acquire
			@token
		end

		def release(resource)
			@released << resource
		end

		def release_count
			@released.size
		end
	end

	class RecordingClient
		def initialize
			@close_count = 0
		end

		attr_reader :close_count

		def close
			@close_count += 1
		end
	end

	def self.session
		client_io, peer_io = MemoryPipe.pair
		pool = RecordingPool.new
		token = pool.acquire

		framer = Async::WebSocket::Client::Framer.new(pool, token, client_io)
		connection = Async::WebSocket::Connection.new(framer, nil, mask: true)

		peer_framer = Protocol::WebSocket::Framer.new(peer_io)
		peer = Protocol::WebSocket::Connection.new(peer_framer)

		{
			client: connection,
			framer: framer,
			peer: peer,
			peer_framer: peer_framer,
			pool: pool,
			token: token,
			client_io: client_io
		}
	end

	def self.read_peer_frame(session)
		session[:peer_framer].read_frame
	rescue EOFError
		nil
	end
end

describe Async::WebSocket::Connection do
	with "receive handoff" do
		it "hands exclusive readership to the diagnostic and returns the same session" do
			session = ReceiveHandoffSupport.session
			client = session[:client]
			peer = session[:peer]
			pool = session[:pool]
			token = session[:token]
			client_io = session[:client_io]

			peer.send_ping("ping-payload")
			peer.send_text("message-one")
			peer.send_text("message-two")

			diagnostic_messages = []
			pong = nil

			client.receive_handoff do |diagnostic|
				expect(diagnostic.respond_to?(:read)).to be == true
				expect(diagnostic.respond_to?(:closed?)).to be == true
				expect(diagnostic.respond_to?(:close)).to be == false
				expect(diagnostic.respond_to?(:send_text)).to be == false
				expect(diagnostic.respond_to?(:write)).to be == false

				diagnostic_messages << diagnostic.read.to_str
				pong = ReceiveHandoffSupport.read_peer_frame(session)
			end

			expect(diagnostic_messages).to be == ["message-one"]

			expect(pong.opcode).to be == 0x0A
			expect(pong.unpack).to be == "ping-payload"
			expect(pong.mask.bytesize).to be == 4

			expect(client.receive_lease).to be_nil
			expect(client_io.close_calls).to be == 0
			expect(pool.released).to be(:empty?)

			second = client.read
			expect(second.to_str).to be == "message-two"
			expect(client).not.to be(:closed?)

			client.close

			expect(client_io.close_calls).to be == 1
			expect(pool.release_count).to be == 1
			expect(pool.released.first).to be == token

			final_close = ReceiveHandoffSupport.read_peer_frame(session)
			expect(final_close.opcode).to be == 0x08
			expect(ReceiveHandoffSupport.read_peer_frame(session)).to be_nil
		end

		it "lets the resumed owner recognise a normal close that arrived during handoff" do
			session = ReceiveHandoffSupport.session
			client = session[:client]
			peer = session[:peer]
			pool = session[:pool]
			token = session[:token]
			client_io = session[:client_io]

			peer.send_text("message-before-close")

			diagnostic_messages = []
			client.receive_handoff do |diagnostic|
				diagnostic_messages << diagnostic.read.to_str

				# The peer closes normally while the diagnostic holds the read right.
				peer.send_close(Protocol::WebSocket::Error::NO_ERROR, "bye-during-handoff")
				expect(diagnostic.closed?).to be == false
			end

			expect(diagnostic_messages).to be == ["message-before-close"]
			expect(client).not.to be(:closed?)

			end_of_session = client.read
			expect(end_of_session).to be_nil
			expect(client).to be(:closed?)
			expect(client.framer).to be == session[:framer]

			reply = ReceiveHandoffSupport.read_peer_frame(session)
			code, reason = reply.unpack
			expect(reply.opcode).to be == 0x08
			expect(code).to be == Protocol::WebSocket::Error::NO_ERROR
			expect(reason).to be == "bye-during-handoff"

			client.close

			expect(client_io.close_calls).to be == 1
			expect(pool.release_count).to be == 1
			expect(pool.released.first).to be == token
			expect(ReceiveHandoffSupport.read_peer_frame(session)).to be_nil
		end
	end

	with "readership lifecycle" do
		it "rejects owner reads and nested handoffs while a lease is active" do
			session = ReceiveHandoffSupport.session
			client = session[:client]

			lease = client.receive_handoff

			expect do
				client.read
			end.to raise_exception(Async::WebSocket::ReadershipError)

			expect do
				client.receive_handoff
			end.to raise_exception(Async::WebSocket::ReadershipError)

			expect(lease.active?).to be == true
			expect(lease.return!).to be == true
			expect(lease.active?).to be == false
			expect(lease.return!).to be == false
			expect(client.receive_lease).to be_nil

			expect do
				lease.read
			end.to raise_exception(Async::WebSocket::ReadershipError)

			session[:peer].send_text("after-return")
			expect(client.read.to_str).to be == "after-return"
			client.close
		end

		it "returns readership when the diagnostic block raises" do
			session = ReceiveHandoffSupport.session
			client = session[:client]

			expect do
				client.receive_handoff do |_diagnostic|
					raise "diagnostic failure"
				end
			end.to raise_exception(RuntimeError, message: be == "diagnostic failure")

			expect(client.receive_lease).to be_nil

			session[:peer].send_text("session-continues")
			expect(client.read.to_str).to be == "session-continues"
			client.close
		end

		it "rejects an overlapping read while a read loop is already in flight" do
			session = ReceiveHandoffSupport.session
			client = session[:client]

			# Simulate a second reader entering the public read path while the
			# protocol loop is driving the framer.
			client.define_singleton_method(:read_message) do |**options|
				client.read(**options)
			end

			expect do
				client.read
			end.to raise_exception(Async::WebSocket::ReadershipError, message: be =~ /already in progress/)
		end

		it "supports explicit lease transfer and return" do
			session = ReceiveHandoffSupport.session
			client = session[:client]
			session[:peer].send_text("explicit-one")
			session[:peer].send_text("explicit-two")

			lease = client.receive_handoff
			expect(lease.read.to_str).to be == "explicit-one"
			expect(lease.return!).to be == true

			expect(client.read.to_str).to be == "explicit-two"
			client.close
		end
	end

	with "client close decorator" do
		it "shares the handoff lifecycle through the wrapping decorator" do
			session = ReceiveHandoffSupport.session
			client = session[:client]
			pool = session[:pool]
			token = session[:token]
			recording_client = ReceiveHandoffSupport::RecordingClient.new

			decorator = Async::WebSocket::Client::ClientCloseDecorator.new(recording_client, client)

			session[:peer].send_ping("decorator-ping")
			session[:peer].send_text("decorator-message")

			message = nil
			decorator.receive_handoff do |diagnostic|
				message = diagnostic.read.to_str
				pong = ReceiveHandoffSupport.read_peer_frame(session)
				expect(pong.unpack).to be == "decorator-ping"
			end

			expect(message).to be == "decorator-message"
			expect(decorator.receive_lease).to be_nil

			decorator.close

			expect(pool.release_count).to be == 1
			expect(pool.released.first).to be == token
			expect(recording_client.close_count).to be == 1
		end
	end
end
