# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "sus/fixtures/async/scheduler_context"

require "protocol/http/request"
require "protocol/rack/adapter/rack31"

describe Protocol::Rack::Adapter::Rack31 do
	describe "optional diagnostics" do
		include Sus::Fixtures::Async::SchedulerContext
		
		# A non-array enumerable Rack body, so chunks stay separate rather than being
		# buffered into a single string.
		class CountedBody
			attr :read_calls, :close_calls
			
			def initialize(chunks)
				@chunks = chunks
				@read_calls = 0
				@close_calls = 0
			end
			
			def each
				@chunks.each do |chunk|
					@read_calls += 1
					yield chunk
				end
			end
			
			def close
				@close_calls += 1
			end
		end
		
		# A callable (streaming) Rack body.
		class CountedStream
			attr :close_calls
			
			def initialize(chunks)
				@chunks = chunks
				@close_calls = 0
			end
			
			def call(stream)
				@chunks.each { |chunk| stream.write(chunk)}
				stream.close
			end
			
			def close
				@close_calls += 1
			end
		end
		
		let(:headers) do
			{
				"content-type" => "text/plain",
				"set-cookie" => ["a=b", "x=y"],
				"x-secret" => "hide-me",
			}
		end
		let(:allowed_headers) {["content-type", "set-cookie"]}
		let(:snapshots) {Hash.new}
		let(:request) {Protocol::HTTP::Request["GET", "/", {}, nil]}
		
		let(:normal_body) {CountedBody.new(["one", "two", "three"])}
		let(:stream_body) {CountedStream.new(["chunk-1", "chunk-2", "chunk-3"])}
		
		let(:normal_adapter) do
			subject.new(
				->(env) {[201, headers, normal_body]},
				diagnostic_headers: allowed_headers,
				on_diagnostic: ->(snapshot) {snapshots[:normal] = snapshot},
			)
		end
		
		let(:stream_adapter) do
			subject.new(
				->(env) {[201, headers, stream_body]},
				diagnostic_headers: allowed_headers,
				on_diagnostic: ->(snapshot) {snapshots[:stream] = snapshot},
			)
		end
		
		it "keeps ordinary and streaming responses at the same status" do
			normal_response = normal_adapter.call(request)
			stream_response = stream_adapter.call(request)
			
			expect(normal_response.status).to be == stream_response.status
			expect(normal_response.status).to be == 201
		end
		
		it "wraps only observed responses and leaves output untouched" do
			response = normal_adapter.call(request)
			
			expect(response.body).to be_a(Protocol::Rack::Body::Observing)
			expect(response.diagnostics).not.to be_nil
			
			# The client still sees the original first chunk:
			expect(response.body.read).to be == "one"
		end
		
		it "records an aborted stage when the ordinary body stops after its first chunk" do
			response = normal_adapter.call(request)
			first = response.body.read
			response.body.close
			
			expect(first).to be == "one"
			snapshot = snapshots[:normal]
			
			expect(snapshot.stage).to be == Protocol::Rack::Adapter::Diagnostics::ABORTED
			expect(snapshot.chunks_read).to be == 1
			expect(snapshot.bytes_read).to be == "one".bytesize
			expect(snapshot.close_count).to be == 1
			expect(normal_body.read_calls).to be == 1
			expect(normal_body.close_calls).to be == 1
		end
		
		it "records an aborted stage when the stream stops after its first chunk" do
			response = stream_adapter.call(request)
			
			expect(response.body.stream?).to be == true
			
			first = response.body.read
			response.body.close
			
			expect(first).to be == "chunk-1"
			snapshot = snapshots[:stream]
			
			expect(snapshot.stage).to be == Protocol::Rack::Adapter::Diagnostics::ABORTED
			expect(snapshot.chunks_read).to be == 1
			expect(snapshot.bytes_read).to be == "chunk-1".bytesize
		end
		
		it "preserves approved duplicate headers and excludes the rest" do
			response = normal_adapter.call(request)
			response.body.read
			response.body.close

			snapshot = snapshots[:normal]

			expect(snapshot.headers["set-cookie"]).to be == ["a=b", "x=y"]
			expect(snapshot.headers["content-type"]).to be == "text/plain"
			expect(snapshot.headers).not.to be(:include?, "x-secret")
			expect(snapshot.headers).to be(:frozen?)
		end
		
		it "hands the recorder only primitive snapshots, never the response or stream" do
			response = stream_adapter.call(request)
			response.body.read
			response.body.close
			
			snapshot = snapshots[:stream]
			
			expect(snapshot).to be_a(Protocol::Rack::Adapter::Diagnostics::Snapshot)
			expect(snapshot).to be(:frozen?)
			expect(snapshot).not.to be_equal(response)
			expect(snapshot).not.to be_equal(response.body)
		end
		
		it "completes normally when the body is fully consumed" do
			response = normal_adapter.call(request)
			received = []
			while chunk = response.body.read
				received << chunk
			end
			response.body.close
			
			expect(received).to be == ["one", "two", "three"]
			expect(snapshots[:normal].stage).to be == Protocol::Rack::Adapter::Diagnostics::COMPLETED
			expect(snapshots[:normal].chunks_read).to be == 3
		end
		
		with "diagnostics disabled" do
			let(:plain_adapter) {subject.new(->(env) {[200, {}, ["a", "b"]]})}
			
			it "does not wrap the body or attach diagnostics" do
				response = plain_adapter.call(request)
				
				expect(response.diagnostics).to be_nil
				expect(response.body).not.to be_a(Protocol::Rack::Body::Observing)
				expect(response.read).to be == "ab"
			end
		end
		
		with "an empty body" do
			let(:empty_adapter) do
				subject.new(
					->(env) {[204, {}, []]},
					diagnostic_headers: allowed_headers,
					on_diagnostic: ->(snapshot) {snapshots[:empty] = snapshot},
				)
			end
			
			it "finalizes immediately with an empty stage and no wrapped stream" do
				response = empty_adapter.call(request)
				snapshot = snapshots[:empty]
				
				expect(response.body).to be_nil
				expect(snapshot.stage).to be == Protocol::Rack::Adapter::Diagnostics::EMPTY
				expect(snapshot.close_count).to be == 0
			end
		end
	end
end
