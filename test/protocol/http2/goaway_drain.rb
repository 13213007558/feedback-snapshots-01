# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http2/connection_context"

describe Protocol::HTTP2::Connection do
	include_context Protocol::HTTP2::ConnectionContext
	
	# A client stream which records, for the upper layer, exactly what was
	# delivered and how the stream terminated.
	let(:stream_class) do
		Class.new(Protocol::HTTP2::Stream) do
			attr_reader :response_headers, :response_chunks, :close_error
			
			def initialize(...)
				super
				
				@response_headers = nil
				@response_chunks = []
				@close_error = nil
			end
			
			def process_headers(frame)
				@response_headers = super
			end
			
			def process_data(frame)
				data = super
				
				@response_chunks << data unless data.nil? || data.empty?
				
				return data
			end
			
			def closed(error = nil)
				@close_error = error
				
				super
			end
			
			def response_delivered?
				!@response_headers.nil?
			end
		end
	end
	
	# Upper-layer description of a request. A one-shot request body cannot be
	# produced again once it has been sent, so it is not replayable.
	Request = Struct.new(:method, :path, :idempotent, :body_replayable, keyword_init: true)
	
	# The caller's decision, derived only from the connection's real stream state.
	# The connection reports facts (state + terminal error); the caller decides
	# whether an operation is safe to run again.
	def redispatch_decision(stream, request)
		if stream.close_error.is_a?(Protocol::HTTP::RefusedError)
			# The peer proved via Last-Stream-ID that it never processed the stream.
			# Only a repeatable operation with a body that can be regenerated may be
			# redispatched. A consumed one-shot body is never retried automatically.
			if request.idempotent && request.body_replayable
				return :redispatch
			else
				return :surface_refused
			end
		elsif !stream.closed?
			# Inside the accepted boundary and still in flight: keep waiting.
			return :continue
		else
			# Closed cleanly with a delivered response: retain it, never replay.
			return :delivered
		end
	end
	
	let(:requests) do
		{
			# One-shot POST whose body cannot be regenerated:
			1 => Request.new(method: "POST", path: "/one", idempotent: false, body_replayable: false),
			# Repeatable request with a replayable body:
			3 => Request.new(method: "POST", path: "/two", idempotent: true, body_replayable: true),
			# Another one-shot POST, this one outside the reported boundary:
			5 => Request.new(method: "POST", path: "/three", idempotent: false, body_replayable: false),
		}
	end
	
	let(:streams) {Hash.new}
	
	def send_request(stream, request)
		headers = [[":method", request.method], [":path", request.path], [":authority", "localhost"]]
		
		# HEADERS then a DATA body carrying END_STREAM: writing the DATA frame
		# consumes the request body on the wire.
		stream.send_headers(headers)
		stream.send_data("request-#{stream.id}", Protocol::HTTP2::END_STREAM)
	end
	
	def before
		client.open!
		server.open!
		
		super
		
		# Three normal requests interleaved on one in-memory connection.
		requests.each do |id, request|
			stream = client.create_stream do |connection, stream_id|
				stream_class.create(connection, stream_id)
			end
			
			expect(stream.id).to be == id
			
			send_request(stream, request)
			streams[id] = stream
		end

		# The server accepts every stream (two frames per request).
		6.times {server.read_frame}
		expect(server.streams.keys.sort).to be == [1, 3, 5]
		
		# Stream 1: a fully completed response.
		server.streams[1].send_headers([[":status", "200"]])
		server.streams[1].send_data("first-body", Protocol::HTTP2::END_STREAM)
		
		# Stream 3: only the response headers, the body is still pending.
		server.streams[3].send_headers([[":status", "202"]])
		
		# Stream 5: the peer sends nothing at all.
		# Three response frames are delivered: two for stream 1, one for stream 3.
		3.times {client.read_frame}
	end
	
	it "classifies the three streams from their real state across two GOAWAY frames" do
		# Sanity check of the situation before any GOAWAY.
		expect(streams[1].state).to be == :closed
		expect(streams[3].state).to be == :half_closed_local
		expect(streams[5].state).to be == :half_closed_local
		
		expect(client.streams).not.to have_keys(1)
		expect(client.streams.keys.sort).to be == [3, 5]
		
		expect(streams[1].response_headers).to be == [[":status", "200"]]
		expect(streams[1].response_chunks).to be == ["first-body"]
		expect(streams[3].response_headers).to be == [[":status", "202"]]
		expect(streams[5]).not.to be(:response_delivered?)
		
		# First notice: a lenient boundary that still covers every request.
		goaway = Protocol::HTTP2::GoawayFrame.new
		goaway.pack(5, 0, "")
		server.write_frame(goaway)
		
		expect(client.read_frame).to be_a(Protocol::HTTP2::GoawayFrame)
		expect(client.goaway_stream_id).to be == 5
		expect(client).to be(:goaway_received?)
		expect(client).not.to be(:closed?)
		expect(streams[5].close_error).to be_nil
		expect(client.streams.keys.sort).to be == [3, 5]
		
		expect do
			client.create_stream
		end.to raise_exception(Protocol::HTTP2::ProtocolError, message: be =~ /Cannot create stream 7 after GOAWAY/)
		
		# Second notice: the smaller boundary leaves stream 5 outside it while the
		# accepted streams 1 (done) and 3 (headers only) remain inside.
		goaway = Protocol::HTTP2::GoawayFrame.new
		goaway.pack(3, 0, "")
		server.write_frame(goaway)
		
		expect(client.read_frame).to be_a(Protocol::HTTP2::GoawayFrame)
		expect(client.goaway_stream_id).to be == 3
		
		# Stream 5 was not received by the peer: refused and removed from the wait set.
		expect(streams[5].state).to be == :closed
		expect(streams[5].close_error).to be_a(Protocol::HTTP::RefusedError)
		expect(client.streams).not.to have_keys(5)
		
		# Stream 3 is still inside the boundary and keeps waiting for its body.
		expect(streams[3].state).to be == :half_closed_local
		expect(streams[3].close_error).to be_nil
		expect(client.streams.keys).to be == [3]
		
		# A later, larger GOAWAY cannot raise the effective cutoff again.
		goaway = Protocol::HTTP2::GoawayFrame.new
		goaway.pack(5, 0, "")
		server.write_frame(goaway)
		client.read_frame
		expect(client.goaway_stream_id).to be == 3
	end
	
	it "gives the caller reviewable conclusions and does not retry a consumed one-shot body" do
		# Deliver both GOAWAY notices.
		goaway = Protocol::HTTP2::GoawayFrame.new
		goaway.pack(5, 0, "")
		server.write_frame(goaway)
		client.read_frame
		
		goaway = Protocol::HTTP2::GoawayFrame.new
		goaway.pack(3, 0, "")
		server.write_frame(goaway)
		client.read_frame
		
		decisions = streams.transform_values do |stream|
			redispatch_decision(stream, requests[stream.id])
		end
		
		# Stream 1 delivered its response: retain it, never replay.
		expect(decisions[1]).to be == :delivered
		expect(streams[1].response_chunks).to be == ["first-body"]
		
		# Stream 3 is still accepted and in flight: keep waiting.
		expect(decisions[3]).to be == :continue
		
		# Stream 5 is confirmed not received, but its one-shot POST body is already
		# consumed and cannot be regenerated: surface the error, do not retry.
		expect(decisions[5]).to be == :surface_refused
		expect(streams[5].close_error).to be_a(Protocol::HTTP::RefusedError)
		
		# The same "not received" fact allows redispatch for a repeatable request
		# whose body can be replayed; that choice belongs to the caller.
		replayable = Request.new(method: "GET", path: "/r", idempotent: true, body_replayable: true)
		expect(redispatch_decision(streams[5], replayable)).to be == :redispatch
		
		# Even a nominally idempotent, replayable request is never replayed once a
		# response has been delivered.
		expect(redispatch_decision(streams[1], replayable)).to be == :delivered
	end
	
	it "finishes the accepted headers-only stream and drains the connection" do
		goaway = Protocol::HTTP2::GoawayFrame.new
		goaway.pack(5, 0, "")
		server.write_frame(goaway)
		client.read_frame
		
		goaway = Protocol::HTTP2::GoawayFrame.new
		goaway.pack(3, 0, "")
		server.write_frame(goaway)
		client.read_frame
		
		# Stream 5 was refused; stream 3 remains the only thing being waited on.
		expect(client.streams.keys).to be == [3]
		expect(client).not.to be(:closed?)
		
		# The outstanding body of the accepted stream still arrives after GOAWAY.
		server.streams[3].send_data("second-body", Protocol::HTTP2::END_STREAM)
		client.read_frame
		
		expect(streams[3].state).to be == :closed
		expect(streams[3].close_error).to be_nil
		expect(streams[3].response_headers).to be == [[":status", "202"]]
		expect(streams[3].response_chunks).to be == ["second-body"]
		
		# The last accepted stream completed, so there is nothing left to drain.
		expect(client).to be(:closed?)
	end
end
