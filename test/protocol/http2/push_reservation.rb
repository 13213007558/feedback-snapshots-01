# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http2/connection_context"

describe Protocol::HTTP2::Connection do
	include_context Protocol::HTTP2::ConnectionContext

	let(:request_headers) {[[":method", "GET"], [":path", "/"], [":scheme", "https"], [":authority", "example.com"]]}
	let(:response_headers) {[[":status", "200"]]}

	with "a bounded push limit" do
		# A pair whose client only allows a single outstanding push reservation.
		let(:sockets) {Socket.pair(Socket::PF_UNIX, Socket::SOCK_STREAM)}
		let(:client) {Protocol::HTTP2::Client.new(Protocol::HTTP2::Framer.new(sockets.first), push_limit: 1)}
		let(:server) {Protocol::HTTP2::Server.new(Protocol::HTTP2::Framer.new(sockets.last))}

		def before
			client.open!
			server.open!

			super
		end

		it "exposes the push limit and an empty reservation pool" do
			expect(client.push_limit).to be == 1
			expect(client.reserved_push_count).to be == 0
			expect(client.push_reservations).to be(:empty?)
		end

		it "reserves a slot for each accepted push" do
			origin = client.create_stream
			origin.send_headers(request_headers)
			server.read_frame

			promised_stream = server.streams[1].send_push_promise(request_headers)
			frame = client.read_frame

			expect(frame).to be_a(Protocol::HTTP2::PushPromiseFrame)
			expect(promised_stream.id).to be == 2
			expect(client.streams).to have_keys(2)
			expect(client.streams[2].state).to be == :reserved_remote
			expect(client.push_reservations.keys).to be == [2]
			expect(client.reserved_push_count).to be == 1
		end

		it "refuses pushes beyond the limit without creating a stream" do
			origin = client.create_stream
			origin.send_headers(request_headers)
			server.read_frame

			# The first push consumes the single reservation:
			server.streams[1].send_push_promise(request_headers)
			client.read_frame

			# The second push cannot be reserved:
			overflow = server.streams[1].send_push_promise(request_headers)
			frame = client.read_frame

			expect(frame).to be_a(Protocol::HTTP2::PushPromiseFrame)
			expect(overflow.id).to be == 4

			# It is refused at stream level rather than failing the connection:
			reset_frame = server.read_frame
			expect(reset_frame).to be_a(Protocol::HTTP2::ResetStreamFrame)
			expect(reset_frame.stream_id).to be == 4
			expect(reset_frame.unpack).to be == Protocol::HTTP2::REFUSED_STREAM

			# No stream or reservation was created for the refused push:
			expect(client.streams).not.to have_keys(4)
			expect(client.reserved_push_count).to be == 1
			expect(client).not.to be(:closed?)
		end

		it "keeps normal request capacity separate from push capacity" do
			origin = client.create_stream
			origin.send_headers(request_headers)
			server.read_frame

			# Exhaust the push budget:
			server.streams[1].send_push_promise(request_headers)
			client.read_frame

			# Ordinary requests are still accepted and do not touch the push pool:
			another = client.create_stream
			another.send_headers(request_headers, Protocol::HTTP2::END_STREAM)
			server.read_frame

			expect(server.streams).to have_keys(another.id)
			expect(client.reserved_push_count).to be == 1
		end

		it "returns the reservation when the push is cancelled" do
			origin = client.create_stream
			origin.send_headers(request_headers)
			server.read_frame

			promised_stream = server.streams[1].send_push_promise(request_headers)
			client.read_frame
			expect(client.reserved_push_count).to be == 1

			# The client cancels the pushed stream:
			client.streams[promised_stream.id].send_reset_stream(Protocol::HTTP2::CANCEL)
			reset_frame = server.read_frame

			expect(reset_frame).to be_a(Protocol::HTTP2::ResetStreamFrame)
			expect(reset_frame.stream_id).to be == promised_stream.id
			expect(server.streams).not.to have_keys(promised_stream.id)
			expect(client.streams).not.to have_keys(promised_stream.id)

			# The exact reservation held by that stream is returned:
			expect(client.reserved_push_count).to be == 0
			expect(client.push_reservations).to be(:empty?)

			# The freed slot admits another push:
			next_promise = server.streams[1].send_push_promise(request_headers)
			client.read_frame

			expect(next_promise.id).to be == 4
			expect(client.streams).to have_keys(4)
			expect(client.push_reservations.keys).to be == [4]
			expect(client.reserved_push_count).to be == 1
		end

		it "returns the reservation when the remote resets the push" do
			origin = client.create_stream
			origin.send_headers(request_headers)
			server.read_frame

			promised_stream = server.streams[1].send_push_promise(request_headers)
			client.read_frame
			expect(client.reserved_push_count).to be == 1

			# The server abandons the push instead of fulfilling it:
			server.streams[promised_stream.id].send_reset_stream(Protocol::HTTP2::CANCEL)
			reset_frame = client.read_frame

			expect(reset_frame).to be_a(Protocol::HTTP2::ResetStreamFrame)
			expect(reset_frame.stream_id).to be == promised_stream.id
			expect(client.streams).not.to have_keys(promised_stream.id)
			expect(client.reserved_push_count).to be == 0
		end

		it "returns the reservation on orderly completion" do
			origin = client.create_stream
			origin.send_headers(request_headers)
			server.read_frame

			promised_stream = server.streams[1].send_push_promise(request_headers)
			client.read_frame

			# The pushed response moves the client stream to half-closed (local) but keeps the
			# reservation until the server ends its half of the stream:
			server.streams[promised_stream.id].send_headers(response_headers)
			client.read_frame
			expect(client.streams[promised_stream.id].state).to be == :half_closed_local
			expect(client.reserved_push_count).to be == 1

			server.streams[promised_stream.id].send_data("", Protocol::HTTP2::END_STREAM)
			client.read_frame

			expect(client.streams).not.to have_keys(promised_stream.id)
			expect(client.reserved_push_count).to be == 0
		end

		it "clears reservations when the connection closes" do
			origin = client.create_stream
			origin.send_headers(request_headers)
			server.read_frame

			server.streams[1].send_push_promise(request_headers)
			client.read_frame
			expect(client.reserved_push_count).to be == 1

			client.close

			expect(client.push_reservations).to be(:empty?)
		end
	end

	with "the default push limit" do
		let(:sockets) {Socket.pair(Socket::PF_UNIX, Socket::SOCK_STREAM)}
		let(:client) {Protocol::HTTP2::Client.new(Protocol::HTTP2::Framer.new(sockets.first))}
		let(:server) {Protocol::HTTP2::Server.new(Protocol::HTTP2::Framer.new(sockets.last))}

		def before
			client.open!
			server.open!

			super
		end

		it "leaves pushes unbounded" do
			expect(client.push_limit).to be_nil
			expect(client).to be(:can_reserve_push?)
		end

		it "accepts more pushes than any small fixed limit" do
			origin = client.create_stream
			origin.send_headers(request_headers)
			server.read_frame

			promised = []
			5.times do
				promised << server.streams[1].send_push_promise(request_headers)
			end
			5.times {client.read_frame}

			expect(promised.size).to be == 5
			promised.each do |stream|
				expect(client.streams).to have_keys(stream.id)
			end
			expect(client.reserved_push_count).to be == 5
			expect(client).not.to be(:closed?)
		end

		it "has no pushed streams or reservations before any push arrives" do
			expect(client.streams).to be(:empty?)
			expect(client.push_reservations).to be(:empty?)
			expect(client.reserved_push_count).to be == 0
		end
	end

	with "#reserve_push" do
		let(:stream) {StringIO.new}
		let(:framer) {Protocol::HTTP2::Framer.new(stream)}
		let(:connection) {subject.new(framer, 1, push_limit: 2)}

		it "raises when the bounded pool is exhausted" do
			connection.reserve_push(2)
			connection.reserve_push(4)

			expect(connection.reserved_push_count).to be == 2

			expect do
				connection.reserve_push(6)
			end.to raise_exception(Protocol::HTTP2::PushLimitExceeded, message: be =~ /Push limit of 2/)
		end

		it "returns exactly the released reservation and is safe to call twice" do
			connection.reserve_push(2)

			expect(connection.release_push(2)).to be == true
			expect(connection.release_push(2)).to be == false
			expect(connection.release_push(99)).to be == false
			expect(connection.reserved_push_count).to be == 0

			# The freed slot can be reused:
			connection.reserve_push(6)
			expect(connection.push_reservations.keys).to be == [6]
		end
	end
end
