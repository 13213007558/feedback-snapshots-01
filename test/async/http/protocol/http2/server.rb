# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/http/protocol/http2"
require "async/http/body/hijack"
require "protocol/http/middleware"
require "sus/fixtures/async/scheduler_context"
require "protocol/http2/client"
require "socket"

describe Async::HTTP::Protocol::HTTP2::Server do
	include Sus::Fixtures::Async::SchedulerContext
	
	let(:sockets) {Socket.pair(Socket::PF_UNIX, Socket::SOCK_STREAM)}
	let(:stream) {IO::Stream(sockets.first)}
	let(:server) {subject.new(stream)}
	let(:request) do
		Object.new.tap do |request|
			def request.method = "GET"
			def request.path = "/"
			def request.send_response(response) = nil
		end
	end
	
	it "closes the request queue" do
		request = Object.new
		server.requests.enqueue(request)
		
		server.close
		
		expect(server.requests).to be(:closed?)
		expect(server.requests.dequeue).to be == request
		expect(server.requests.dequeue).to be_nil
		
		expect do
			server.requests.enqueue(Object.new)
		end.to raise_exception(Async::Queue::ClosedError)
	end
	
	it "waits for active requests to finish" do
		handler_started = Async::Promise.new
		handler_release = Async::Promise.new
		each_finished = Async::Promise.new
		
		server.requests.enqueue(request)
		
		each_task = Async do
			server.each do |incoming_request|
				expect(incoming_request).to be == request
				handler_started.resolve(nil)
				handler_release.wait
			end
			
			each_finished.resolve(nil)
		end
		
		handler_started.wait
		server.requests.close
		Fiber.scheduler.yield
		
		expect(each_finished).not.to be(:resolved?)
		
		handler_release.resolve(nil)
		each_task.wait
		
		expect(each_finished).to be(:resolved?)
	end
	
	with "graceful shutdown" do
		let(:app) do
			Protocol::HTTP::Middleware.for do |request|
				if request.connect?
					Async::HTTP::Body::Hijack.response(request, 200, {}) do |stream|
						while chunk = stream.read_partial(1024)
							stream.write(chunk)
							stream.flush
						end
						
						stream.close_write
					end
				else
					Protocol::HTTP::Response[200, {}, ["OK"]]
				end
			end
		end
		
		let(:client) do
			framer = Protocol::HTTP2::Framer.new(IO::Stream(sockets.last))
			Protocol::HTTP2::Client.new(framer)
		end
		
		def read_frame_until(client, limit = 100, &block)
			limit.times do
				frame = client.read_frame
				
				if frame.is_a?(Protocol::HTTP2::GoawayFrame)
					@goaway = frame
				end
				
				return frame if block.call(frame)
			end
			
			raise "Did not receive expected frame within #{limit} frames!"
		end
		
		it "drains in-flight streams, refuses new streams, and closes once drained" do
			connection = nil
			
			server_task = Async do
				connection = Async::HTTP::Protocol::HTTP2.server(stream)
				
				connection.each do |request|
					app.call(request)
				end
			ensure
				connection&.close
			end
			
			client.send_connection_preface(Async::HTTP::Protocol::HTTP2::CLIENT_SETTINGS)
			
			# Open a bidirectional CONNECT tunnel:
			tunnel = client.create_stream
			tunnel.send_headers([
				[":method", "CONNECT"],
				[":scheme", "http"],
				[":path", "/"],
				[":authority", "upstream:80"],
				[":protocol", "connect"],
			], Protocol::HTTP2::END_HEADERS)
			
			read_frame_until(client){|frame| frame.is_a?(Protocol::HTTP2::HeadersFrame) && frame.stream_id == tunnel.id}
			
			tunnel.send_data("hello ")
			read_frame_until(client){|frame| frame.is_a?(Protocol::HTTP2::DataFrame) && frame.stream_id == tunnel.id}
			
			# Stop the server: no new connections are accepted, and the connection starts a graceful shutdown:
			server_task.stop
			
			# A racy stream started before the GOAWAY is processed:
			racy = client.create_stream
			racy.send_headers([
				[":method", "GET"],
				[":scheme", "http"],
				[":path", "/"],
				[":authority", "localhost"],
			], Protocol::HTTP2::END_HEADERS | Protocol::HTTP2::END_STREAM)
			
			# The server tells the client not to start new streams:
			read_frame_until(client){|frame| frame.is_a?(Protocol::HTTP2::GoawayFrame)}
			expect(@goaway).not.to be_nil
			
			# The racy stream is refused, so the client can safely retry it elsewhere:
			frame = read_frame_until(client){|frame| frame.is_a?(Protocol::HTTP2::ResetStreamFrame) && frame.stream_id == racy.id}
			expect(frame.unpack).to be == Protocol::HTTP2::REFUSED_STREAM
			
			# The existing tunnel continues bidirectionally:
			tunnel.send_data("tail")
			frame = read_frame_until(client){|frame| frame.is_a?(Protocol::HTTP2::DataFrame) && frame.stream_id == tunnel.id}
			expect(frame.unpack).to be == "tail"
			
			# After a half-close, the tail bytes committed by the server are still delivered:
			tunnel.send_data("last")
			tunnel.send_data(nil, Protocol::HTTP2::END_STREAM)
			
			frame = read_frame_until(client){|frame| frame.is_a?(Protocol::HTTP2::DataFrame) && frame.stream_id == tunnel.id && frame.end_stream?}
			expect(frame).not.to be_nil
			
			# Once every accepted stream is done, the connection is closed rather than lingering:
			expect(connection).to be(:closed?)
			server_task.wait
		ensure
			client.close
			sockets.each{|socket| socket.close unless socket.closed?}
		end
	end
end
