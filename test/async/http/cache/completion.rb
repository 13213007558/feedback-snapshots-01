# frozen_string_literal: true

require "async/http/cache/general"
require "async/http/cache/store"

require "sus/fixtures/async"
require "sus/fixtures/console"

# A fake upstream which keeps the real response it returns, along with a call count.
class FakeUpstream
	CHUNKS = ["Hello", " ", "World"].freeze
	
	def initialize
		@count = 0
	end
	
	# The number of times the upstream was called.
	attr :count
	
	def call(request)
		@count += 1
		
		Protocol::HTTP::Response[200, [["cache-control", "max-age=60, public"]], Protocol::HTTP::Body::Buffered.new(CHUNKS.dup)]
	end
end

describe Async::HTTP::Cache::General do
	include Sus::Fixtures::Async::ReactorContext
	include Sus::Fixtures::Console::CapturedLogger
	
	with "completion record" do
		let(:upstream) {FakeUpstream.new}
		let(:store) {Async::HTTP::Cache::Store.default}
		let(:memory) {store.delegate}
		let(:completions) {Array.new}
		let(:cache) {subject.new(upstream, store: store, completion: completions.method(:push))}
		
		def request
			Protocol::HTTP::Request.new("http", "localhost", "GET", "/", nil, [], nil)
		end
		
		def read_body(response)
			chunks = []
			
			while chunk = response.body.read
				chunks << chunk
			end
			
			return chunks.join
		end
		
		it "records a completed response which can be re-read from the cache" do
			response = cache.call(request)
			expect(read_body(response)).to be == "Hello World"
			response.body.close
			
			# The upstream was called once, and the completion record captured a normal save:
			expect(upstream.count).to be == 1
			expect(completions.size).to be == 1
			
			key, saved_response, body, error = completions.first
			expect(error).to be_nil
			expect(body.join).to be == "Hello World"
			
			# The memory store kept a re-readable copy of the same response:
			expect(memory.index.size).to be == 1
			expect(memory.index[key].body.join).to be == "Hello World"
			
			# Re-reading the same request immediately is served from the cache:
			cached = cache.call(request)
			expect(cached.headers["x-cache"]).to be == ["hit"]
			expect(read_body(cached)).to be == "Hello World"
			
			# The upstream was not called again, and no further completion was recorded:
			expect(upstream.count).to be == 1
			expect(completions.size).to be == 1
		end
		
		it "records an early exit and re-fetches from upstream on re-read" do
			response = cache.call(request)
			
			# The business only consumes part of the response before exiting:
			expect(response.body.read).to be == "Hello"
			response.body.close(IOError.new("Reader exited early!"))
			
			# The completion record captured the early exit, along with the partial body:
			expect(upstream.count).to be == 1
			expect(completions.size).to be == 1
			
			key, failed_response, body, error = completions.first
			expect(error).to be_a(IOError)
			expect(body.join).to be == "Hello"
			
			# Nothing was saved to the memory store:
			expect(memory.index).to be(:empty?)
			
			expect_console.to have_logged(
				severity: be == :error,
				event: have_keys(message: be =~ /Reader exited early/)
			)
			
			# Re-reading the same request goes back to the upstream and completes normally:
			fresh = cache.call(request)
			expect(read_body(fresh)).to be == "Hello World"
			fresh.body.close
			
			expect(upstream.count).to be == 2
			expect(completions.size).to be == 2
			expect(completions.last[3]).to be_nil
			
			# The memory store now holds a re-readable copy of the full response:
			expect(memory.index.size).to be == 1
			expect(memory.index.values.first.body.join).to be == "Hello World"
		end
	end
end
