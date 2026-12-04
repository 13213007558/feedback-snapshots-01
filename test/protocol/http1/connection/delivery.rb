# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http1/connection"
require "protocol/http1/delivery"
require "protocol/http/body/buffered"
require "protocol/http/body/wrapper"
		
require "stringio"
		
# A body wrapper which counts how many times it was closed, and can report an unknown length so that the connection selects a streamed form.
class DeliveryTestBody < Protocol::HTTP::Body::Wrapper
	attr_reader :close_count
	attr_reader :close_error
	
	def initialize(body, length: body.length)
		super(body)
		@length = length
		@close_count = 0
		@close_error = nil
	end
	
	def length
		@length
	end
	
	def close(error = nil)
		@close_count += 1
		@close_error = error
		
		super
	end
end
		
describe Protocol::HTTP1::Connection do
	with "delivery approval" do
		let(:stream) {StringIO.new}
		let(:server) {Protocol::HTTP1::Connection.new(stream)}
		let(:chunks) {["Hello ", "World"]}
		
		def create_client
			stream.rewind
			
			client = Protocol::HTTP1::Connection.new(stream)
			client.open!
			
			return client
		end
		
		before do
			server.open!
		end
		
		it "writes an approved fixed length response" do
			body = DeliveryTestBody.new(Protocol::HTTP::Body::Buffered.new(chunks))
			
			server.write_response("HTTP/1.1", 200, {"content-type" => "text/plain"})
			server.write_body("HTTP/1.1", body, delivery: Protocol::HTTP1::Delivery.fixed(11))
			
			expect(body.close_count).to be == 1
			
			client = create_client
			version, status, reason, headers, response_body = client.read_response("GET")
			
			expect(version).to be == "HTTP/1.1"
			expect(status).to be == 200
			expect(headers["content-type"]).to be == "text/plain"
			
			# The content length is consumed by the response body:
			expect(response_body).to be_a(Protocol::HTTP1::Body::Fixed)
			expect(response_body.length).to be == 11
			expect(response_body.join).to be == "Hello World"
		end
		
		it "writes an approved streamed response" do
			body = DeliveryTestBody.new(Protocol::HTTP::Body::Buffered.new(chunks), length: nil)
			
			server.write_response("HTTP/1.1", 200, {"content-type" => "text/plain"})
			server.write_body("HTTP/1.1", body, delivery: Protocol::HTTP1::Delivery.stream)
			
			expect(body.close_count).to be == 1
			
			client = create_client
			version, status, reason, headers, response_body = client.read_response("GET")
			
			expect(version).to be == "HTTP/1.1"
			expect(status).to be == 200
			
			# The transfer encoding is consumed by the response body:
			expect(response_body).to be_a(Protocol::HTTP1::Body::Chunked)
			expect(response_body.join).to be == "Hello World"
		end
		
		it "rejects a fixed delivery which became a stream before writing the body framing headers" do
			body = DeliveryTestBody.new(Protocol::HTTP::Body::Buffered.new(chunks), length: nil)
			
			server.write_response("HTTP/1.1", 200, {"content-type" => "text/plain"})
			
			expect do
				server.write_body("HTTP/1.1", body, delivery: Protocol::HTTP1::Delivery.fixed(11))
			end.to raise_exception(Protocol::HTTP1::DeliveryError)
			
			# The established body is closed exactly once, even though the delivery was rejected:
			expect(body.close_count).to be == 1
			expect(body.close_error).to be_a(Protocol::HTTP1::DeliveryError)
			
			# The decision happens before the body framing headers are written, so the client sees the preliminary response headers but no content length, transfer encoding, or body:
			client = create_client
			expect do
				client.read_response("GET")
			end.to raise_exception(EOFError)
			
			stream.rewind
			expect(stream.read).to be == "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
		end
		
		it "writes without a delivery when no policy is given" do
			body = DeliveryTestBody.new(Protocol::HTTP::Body::Buffered.new(chunks), length: nil)
			
			server.write_response("HTTP/1.1", 200, {"content-type" => "text/plain"})
			server.write_body("HTTP/1.1", body)
			
			expect(body.close_count).to be == 1
			
			client = create_client
			version, status, reason, headers, response_body = client.read_response("GET")
			
			expect(version).to be == "HTTP/1.1"
			expect(status).to be == 200
			expect(response_body).to be_a(Protocol::HTTP1::Body::Chunked)
			expect(response_body.join).to be == "Hello World"
		end
		
		it "rejects a stream delivery which became fixed before writing the body framing headers" do
			body = DeliveryTestBody.new(Protocol::HTTP::Body::Buffered.new(chunks))
			
			server.write_response("HTTP/1.1", 200, {"content-type" => "text/plain"})
			
			expect do
				server.write_body("HTTP/1.1", body, delivery: Protocol::HTTP1::Delivery.stream)
			end.to raise_exception(Protocol::HTTP1::DeliveryError)
			
			expect(body.close_count).to be == 1
			
			stream.rewind
			expect(stream.read).to be == "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
		end
	end
end
