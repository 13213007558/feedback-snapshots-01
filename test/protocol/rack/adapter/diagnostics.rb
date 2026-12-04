# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/rack/adapter/diagnostics"
require "protocol/http/headers"

describe Protocol::Rack::Adapter::Diagnostics do
	let(:headers) do
		Protocol::HTTP::Headers.new.tap do |headers|
			headers.add("content-type", "text/plain")
			headers.add("set-cookie", "a=b")
			headers.add("set-cookie", "x=y")
			headers.add("x-secret", "hide-me")
		end
	end
	
	let(:snapshots) {Array.new}
	let(:diagnostics) do
		subject.new(
			status: 201,
			headers: headers,
			allowed_headers: ["content-type", "set-cookie"],
			callback: ->(snapshot) {snapshots << snapshot},
		)
	end
	
	with "approved headers" do
		it "retains only approved fields and preserves duplicates" do
			captured = diagnostics.headers
			
			expect(captured["content-type"]).to be == "text/plain"
			expect(captured["set-cookie"]).to be == ["a=b", "x=y"]
			expect(captured).not.to be(:include?, "x-secret")
		end
		
		it "matches header names case-insensitively" do
			instance = subject.new(
				status: 200,
				headers: headers,
				allowed_headers: ["Content-Type", "Set-Cookie"],
			)
			
			expect(instance.headers.keys).to be == ["content-type", "set-cookie"]
		end
		
		it "does not mutate the live response headers" do
			expect(headers.to_h.keys).to be(:include?, "x-secret")
			expect(headers["set-cookie"]).to be == ["a=b", "x=y"]
		end
		
		it "freezes the captured header snapshot" do
			expect(diagnostics.headers).to be(:frozen?)
		end
	end
	
	with "read accounting" do
		it "counts chunks and bytes without retaining content" do
			diagnostics.record_read("hello")
			diagnostics.record_read("world")
			
			snapshot = diagnostics.snapshot
			
			expect(snapshot.chunks_read).to be == 2
			expect(snapshot.bytes_read).to be == 10
			expect(snapshot.stage).to be_nil
			expect(snapshot.close_count).to be_nil
		end
	end
	
	with "#finalize!" do
		it "reports a completed body at end-of-stream" do
			diagnostics.record_read("a")
			snapshot = diagnostics.finalize!(close_count: 1, eof: true)
			
			expect(snapshot.stage).to be == subject::COMPLETED
			expect(snapshot.close_count).to be == 1
		end
		
		it "reports an aborted body when closed after producing chunks" do
			diagnostics.record_read("a")
			snapshot = diagnostics.finalize!(close_count: 1)
			
			expect(snapshot.stage).to be == subject::ABORTED
		end
		
		it "reports an empty body when closed without any reads" do
			snapshot = diagnostics.finalize!(close_count: 0)
			
			expect(snapshot.stage).to be == subject::EMPTY
			expect(snapshot.chunks_read).to be == 0
		end
		
		it "reports an error stage when an error is given" do
			snapshot = diagnostics.finalize!(close_count: 1, error: StandardError.new("boom"))
			
			expect(snapshot.stage).to be == subject::ERROR
		end
		
		it "invokes the callback exactly once with an immutable snapshot" do
			diagnostics.record_read("a")
			diagnostics.finalize!(close_count: 1)
			diagnostics.finalize!(close_count: 2)
			
			expect(snapshots.size).to be == 1
			expect(snapshots.first).to be(:frozen?)
			expect(snapshots.first).to be_a(subject::Snapshot)
		end
		
		it "produces a primitive-only snapshot" do
			diagnostics.record_read("a")
			snapshot = diagnostics.finalize!(close_count: 1, eof: true)
			
			snapshot.to_h.each_value do |value|
				expect(value).to be_a(Integer).or be_a(Symbol).or be_a(Hash).or be_nil
			end
		end
	end
end
