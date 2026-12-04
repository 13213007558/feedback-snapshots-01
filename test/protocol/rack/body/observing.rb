# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/rack/body/observing"
require "protocol/rack/adapter/diagnostics"
require "protocol/http/headers"
require "protocol/http/body/buffered"

describe Protocol::Rack::Body::Observing do
	let(:inner) {Protocol::HTTP::Body::Buffered.new(["one", "two", "three"])}
	let(:snapshots) {Array.new}
	let(:diagnostics) do
		Protocol::Rack::Adapter::Diagnostics.new(
			status: 200,
			headers: Protocol::HTTP::Headers.new,
			allowed_headers: [],
			callback: ->(snapshot) {snapshots << snapshot},
		)
	end
	let(:body) {subject.new(inner, diagnostics)}
	
	with "transparent reading" do
		it "passes chunks through unchanged while counting them" do
			expect(body.read).to be == "one"
			expect(body.read).to be == "two"
			
			expect(diagnostics.chunks_read).to be == 2
			expect(diagnostics.bytes_read).to be == 6
		end
		
		it "marks end-of-stream and completes when fully read then closed" do
			chunks = []
			while chunk = body.read
				chunks << chunk
			end
			body.close

			expect(chunks).to be == ["one", "two", "three"]
			expect(snapshots.last.stage).to be == Protocol::Rack::Adapter::Diagnostics::COMPLETED
		end
		
		it "does not change the client-visible output compared with the inner body" do
			reference = Protocol::HTTP::Body::Buffered.new(["one", "two", "three"])

			expect(body.join).to be == reference.join
		end
	end
	
	with "mid-stream abort" do
		it "records an aborted stage after the first chunk" do
			first = body.read
			body.close
			
			expect(first).to be == "one"
			snapshot = snapshots.last
			expect(snapshot.stage).to be == Protocol::Rack::Adapter::Diagnostics::ABORTED
			expect(snapshot.chunks_read).to be == 1
			expect(snapshot.bytes_read).to be == "one".bytesize
		end
		
		it "forwards close to the wrapped body" do
			expect(inner).to receive(:close).and_call_original
			
			body.read
			body.close
		end
	end
	
	with "idempotent close" do
		it "fires the callback once while counting every close" do
			body.read
			body.close
			body.close
			body.close
			
			expect(snapshots.size).to be == 1
			expect(body.close_count).to be == 3
		end
	end
	
	with "a read error" do
		let(:failing) do
			object = Object.new
			def object.read
				raise StandardError, "boom"
			end
			def object.close(error = nil)
			end
			object
		end
		let(:body) {subject.new(failing, diagnostics)}
		
		it "re-raises the original error and records an error stage" do
			expect do
				body.read
			end.to raise_exception(StandardError, message: be =~ /boom/)
			
			expect(snapshots.last.stage).to be == Protocol::Rack::Adapter::Diagnostics::ERROR
		end
	end
	
	with "streaming delegation" do
		let(:streaming_inner) do
			object = Object.new
			def object.stream?
				true
			end
			def object.read
				nil
			end
			def object.close(error = nil)
			end
			object
		end
		let(:body) {subject.new(streaming_inner, diagnostics)}
		
		it "preserves the wrapped body's streaming preference" do
			expect(body.stream?).to be == true
		end
	end
end
