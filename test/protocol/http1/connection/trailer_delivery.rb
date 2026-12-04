# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http1/connection"
require "protocol/http/body/buffered"
require "protocol/http/body/wrapper"

# An in-memory stream that keeps bytes in a write queue until they are flushed.
#
# `written` holds the queue: bytes handed to `write` but not yet flushed, which the peer has not received. `sent` holds bytes that have actually been flushed and therefore delivered.
class InMemoryStream
	def initialize
		@written = +""
		@sent = +""
	end
	
	# @attribute [String] bytes still sitting in the write queue (not delivered).
	attr_reader :written
	
	# @attribute [String] bytes that have actually been flushed (delivered).
	attr_reader :sent
	
	def write(data)
		@written << data
		return @written.bytesize
	end
	
	def flush
		@sent << @written
		@written = +""
		return @sent.bytesize
	end
	
	def close
	end
	
	def close_write
		flush
	end
end

# An {InMemoryStream} that raises a connection error on a specific numbered `write` call.
class WriteFailingStream < InMemoryStream
	# @parameter fail_on_write [Integer] the 1-based write call on which to raise.
	def initialize(fail_on_write:)
		super()
		
		@fail_on_write = fail_on_write
		@write_count = 0
	end
	
	attr_reader :write_count
	
	def write(data)
		@write_count += 1
		
		if @write_count == @fail_on_write
			raise Errno::EPIPE
		end
		
		super
	end
end

# An {InMemoryStream} that raises a connection error on a specific numbered `flush` call.
class FlushFailingStream < InMemoryStream
	# @parameter fail_on_flush [Integer] the 1-based flush call on which to raise.
	def initialize(fail_on_flush:)
		super()
		
		@fail_on_flush = fail_on_flush
		@flush_count = 0
	end
	
	attr_reader :flush_count
	
	def flush
		@flush_count += 1
		
		if @flush_count == @fail_on_flush
			raise Errno::EPIPE
		end
		
		super
	end
end

# A body wrapper that is never ready, forcing the connection to flush after every chunk so that partially sent bytes are distinguishable from queued bytes.
class NeverReadyBody < Protocol::HTTP::Body::Wrapper
	def ready?
		false
	end
end

describe Protocol::HTTP1::Connection do
	let(:trailer) {{"digest" => "sha-256=integrity-digest"}}
	let(:chunks) {["Hello", "World"]}
	let(:body) {Protocol::HTTP::Body::Buffered.wrap(chunks)}
	
	with "trailer delivery tracking" do
		with "a fully written chunked response" do
			let(:stream) {InMemoryStream.new}
			let(:server) {Protocol::HTTP1::Connection.new(stream)}
			
			it "marks the trailer complete and delivers every byte" do
				server.open!
				server.write_response("HTTP/1.1", 200, {})
				server.write_chunked_body(body, false, trailer)
				
				expect(server.trailer).to be(:complete?)
				expect(server.trailer).not.to be(:failed?)
				expect(server.trailer.names).to be == ["digest"]
				
				# Everything was flushed, so nothing remains in the write queue:
				expect(stream.written).to be == ""
				
				expected =
					"HTTP/1.1 200 OK\r\n" \
					"transfer-encoding: chunked\r\n\r\n" \
					"5\r\nHello\r\n" \
					"5\r\nWorld\r\n" \
					"0\r\n" \
					"digest: sha-256=integrity-digest\r\n" \
					"\r\n"
				
				expect(stream.sent).to be == expected
				expect(stream.sent).to be(:include?, "0\r\ndigest: sha-256=integrity-digest\r\n\r\n")
			end
		end
		
		with "exiting before the last chunk is flushed" do
			# A never-ready body flushes once before the loop, then after every chunk. The flush that would deliver the second (last) chunk is therefore the third flush; failing there leaves that chunk in the queue.
			let(:stream) {FlushFailingStream.new(fail_on_flush: 3)}
			let(:server) {Protocol::HTTP1::Connection.new(stream)}
			
			it "keeps the digest in the ready phase and records the failure location" do
				server.open!
				server.write_response("HTTP/1.1", 200, {})
				
				never_ready = NeverReadyBody.new(body)
				
				expect do
					server.write_chunked_body(never_ready, false, trailer)
				end.to raise_exception(Protocol::HTTP::RemoteError)
				
				# The digest was accepted but the terminal section was never written:
				expect(server.trailer).to be(:ready?)
				expect(server.trailer).to be(:failed?)
				expect(server.trailer.error).to be_a(Protocol::HTTP::RemoteError)
				
				# Only the response head and the first chunk were delivered:
				expect(stream.sent).to be ==
					"HTTP/1.1 200 OK\r\n" \
					"transfer-encoding: chunked\r\n\r\n" \
					"5\r\nHello\r\n"
				
				# The second chunk is still queued and must not count as sent:
				expect(stream.written).to be == "5\r\nWorld\r\n"
				expect(stream.sent).not.to be(:include?, "World")
				expect(stream.sent).not.to be(:include?, "0\r\n")
			end
		end
		
		with "the body finishing but only part of the trailer being written" do
			# With a ready body, all chunk frames and the trailer section are queued before a single flush. Writes after the body loop are, in global order:
			#   9 -> "0\r\n", 10 -> the digest header, 11 -> the terminating blank line.
			# Failing on write 11 leaves the body and a partial trailer queued, with nothing delivered yet.
			let(:stream) {WriteFailingStream.new(fail_on_write: 11)}
			let(:server) {Protocol::HTTP1::Connection.new(stream)}
			
			it "marks the trailer as writing and keeps the undelivered bytes in the queue" do
				server.open!
				server.write_response("HTTP/1.1", 200, {})
				
				expect do
					server.write_chunked_body(body, false, trailer)
				end.to raise_exception(Protocol::HTTP::RemoteError)
				
				# The body was consumed and trailer writing started, but the blank terminator was never written:
				expect(server.trailer).to be(:writing?)
				expect(server.trailer).to be(:failed?)
				expect(server.trailer.error).to be_a(Protocol::HTTP::RemoteError)
				
				# Nothing reached the peer because the only flush never ran:
				expect(stream.sent).to be == ""
				
				# The body, terminal chunk and partial trailer are still in the write queue:
				expect(stream.written).to be ==
					"HTTP/1.1 200 OK\r\n" \
					"transfer-encoding: chunked\r\n\r\n" \
					"5\r\nHello\r\n" \
					"5\r\nWorld\r\n" \
					"0\r\n" \
					"digest: sha-256=integrity-digest\r\n"
				
				expect(stream.written).to be(:include?, "digest: sha-256=integrity-digest\r\n")
				expect(stream.written).not.to be(:include?, "digest: sha-256=integrity-digest\r\n\r\n")
			end
		end
		
		with "a chunked response without a trailer" do
			let(:stream) {InMemoryStream.new}
			let(:server) {Protocol::HTTP1::Connection.new(stream)}

			it "does not create a tracker and still completes the terminal chunk" do
				server.open!
				server.write_response("HTTP/1.1", 200, {})
				server.write_chunked_body(body, false, nil)

				expect(server.trailer).to be_nil

				expect(stream.sent).to be(:include?, "5\r\nHello\r\n5\r\nWorld\r\n0\r\n\r\n")
				expect(stream.written).to be == ""
			end
		end

		with "a normal response without a body" do
			let(:stream) {InMemoryStream.new}
			let(:server) {Protocol::HTTP1::Connection.new(stream)}
			
			it "does not record a trailer or a delivery failure" do
				server.open!
				server.write_response("HTTP/1.1", 200, {})
				server.write_body("HTTP/1.1", nil)
				
				# There was no trailer section, so there is no tracker and hence no failure:
				expect(server.trailer).to be_nil
				expect(server).to be(:half_closed_local?)
				
				expect(stream.sent).to be ==
					"HTTP/1.1 200 OK\r\n" \
					"content-length: 0\r\n\r\n"
				expect(stream.written).to be == ""
			end
		end
	end
	
	with "trailer field filtering" do
		it "only retains field names whose policy permits trailers" do
			built = Protocol::HTTP1::Trailer.build({
				"digest" => "secret-digest-value",
				"content-length" => "10",
				"host" => "example.com",
				"DIGEST" => "another"
			})
			
			# content-length and host have a `false` policy and are rejected; digest is kept once:
			expect(built.names).to be == ["digest"]
			expect(built).to be(:ready?)
		end
		
		it "returns nil when no field is permitted in a trailer" do
			expect(Protocol::HTTP1::Trailer.build({"content-length" => "10"})).to be_nil
			expect(Protocol::HTTP1::Trailer.build(nil)).to be_nil
			expect(Protocol::HTTP1::Trailer.build({})).to be_nil
		end
	end
end
