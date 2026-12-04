# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Samuel Williams.

require "async"
require "async/http/cache"
require "protocol/http/request"
require "protocol/http/response"

describe Async::HTTP::Cache::Retention do
	class ControlledClock
		attr_accessor :now

		def initialize(now = 0)
			@now = now
		end
	end

	let(:clock) {ControlledClock.new(0)}

	it "bounds a variant by its retention window independently of HTTP age" do
		policy = Async::HTTP::Cache::Retention.new(10, clock: clock)

		expect(policy.window).to be == 10
		expect(policy.deadline(0)).to be == 10
		expect(policy.expired?(0, 9)).to be == false
		expect(policy.expired?(0, 10)).to be == false
		expect(policy.expired?(0, 11)).to be == true
	end

	it "accepts a callable clock" do
		current = 0
		policy = Async::HTTP::Cache::Retention.new(5, clock: -> {current})

		current = 6

		expect(policy.expired?(0)).to be == true
	end

	it "treats a nil window as no business cap" do
		policy = Async::HTTP::Cache::Retention.new(nil)

		expect(policy.enabled?).to be == false
		expect(policy.deadline(0)).to be_nil
		expect(policy.expired?(0, 10**9)).to be == false
	end

	it "coerces numerics, retention instances and purpose hashes" do
		expect(Async::HTTP::Cache::Retention.coerce(10)).to be_a(Async::HTTP::Cache::Retention)
		expect(Async::HTTP::Cache::Retention.coerce(nil)).to be_nil

		existing = Async::HTTP::Cache::Retention.new(7)
		expect(Async::HTTP::Cache::Retention.coerce(existing)).to be == existing

		convention = Async::HTTP::Cache::Retention.coerce({
			"audit" => 10,
			:internal => Async::HTTP::Cache::Retention.new(120)
		})

		expect(convention).to be_a(Async::HTTP::Cache::Retention::Convention)

		audit = Protocol::HTTP::Request.new("http", "x", "GET", "/", "HTTP/1.1",
			Protocol::HTTP::Headers.new([["x-cache-purpose", "audit"]]))
		internal = Protocol::HTTP::Request.new("http", "x", "GET", "/", "HTTP/1.1",
			Protocol::HTTP::Headers.new([["x-cache-purpose", "internal"]]))
		plain = Protocol::HTTP::Request.new("http", "x", "GET", "/", "HTTP/1.1",
			Protocol::HTTP::Headers.new([]))

		expect(convention.window_for(audit)).to be == 10
		expect(convention.key_component(audit)).to be == "audit"
		expect(convention.window_for(internal)).to be == 120
		expect(convention.key_component(internal)).to be == "internal"
		expect(convention.window_for(plain)).to be_nil
		expect(convention.key_component(plain)).to be_nil
	end

	it "supports a default purpose window" do
		convention = Async::HTTP::Cache::Retention.coerce({"default" => 30})
		request = Protocol::HTTP::Request.new("http", "x", "GET", "/", "HTTP/1.1",
			Protocol::HTTP::Headers.new([["x-cache-purpose", "unknown"]]))

		expect(convention.window_for(request)).to be == 30
		expect(convention.key_component(request)).to be == "unknown"
	end
end

describe Async::HTTP::Cache::Response do
	class ControlledClock
		attr_accessor :now

		def initialize(now = 0)
			@now = now
		end
	end

	let(:clock) {ControlledClock.new(0)}

	def cached_response(headers: [["cache-control", "max-age=5, public"]], body: "payload", **options)
		upstream = Protocol::HTTP::Response[200, headers, [body]]
		Async::HTTP::Cache::Response.new(upstream, upstream.body, clock: clock, **options)
	end

	it "combines HTTP freshness and the retention window" do
		response = cached_response(retention_window: 10)

		expect(response.retained_at).to be == 0
		expect(response.retention_window).to be == 10
		expect(response.eligible?(0)).to be == true

		clock.now = 6
		expect(response.expired?).to be == true
		expect(response.retention_expired?).to be == false
		expect(response.eligible?).to be == false

		clock.now = 11
		expect(response.expired?).to be == true
		expect(response.retention_expired?).to be == true
		expect(response.eligible?).to be == false
	end

	it "does not apply a retention cap without a window" do
		response = cached_response(headers: [])

		expect(response.retention_expired?(10**9)).to be == false
		expect(response.eligible?(10**9)).to be == true
	end

	it "recomputes HTTP freshness on 304 revalidation while preserving the retention anchor" do
		stored = cached_response(
			headers: [["cache-control", "max-age=5, public"], ["etag", %("v1")]],
			retention_window: 10
		)

		clock.now = 6
		validation = Protocol::HTTP::Response[304, [
			["cache-control", "max-age=120, public"],
			["etag", %("v1")]
		], []]

		refreshed = Async::HTTP::Cache::Response.revalidated(stored, validation, clock: clock)

		expect(refreshed.generated_at).to be == 6
		expect(refreshed.instance_variable_get(:@max_age)).to be == 120
		expect(refreshed.expired?(6)).to be == false
		expect(refreshed.retention_window).to be == 10
		expect(refreshed.retained_at).to be == 0
		expect(refreshed.retention_expired?(6)).to be == false

		clock.now = 11
		expect(refreshed.expired?(11)).to be == false
		expect(refreshed.retention_expired?(11)).to be == true
		expect(refreshed.eligible?(11)).to be == false
	end
end

describe Async::HTTP::Cache::Store::Memory do
	class ControlledClock
		attr_accessor :now

		def initialize(now = 0)
			@now = now
		end
	end

	let(:clock) {ControlledClock.new(0)}
	let(:store) {Async::HTTP::Cache::Store::Memory.new}

	def request
		Protocol::HTTP::Request.new("http", "example.test", "GET", "/resource", "HTTP/1.1",
			Protocol::HTTP::Headers.new([]))
	end

	def response(window: nil, max_age: 5, etag: %("v1"))
		upstream = Protocol::HTTP::Response[200, [
			["cache-control", "max-age=#{max_age}, public"],
			["etag", etag]
		], ["body"]]
		Async::HTTP::Cache::Response.new(upstream, upstream.body, clock: clock, retention_window: window)
	end

	it "keeps retention-expired entries in the index while reporting no hit" do
		Async do
			key = ["example.test", "GET", "/resource"]
			store.insert(key, request, response(window: 10))

			expect(store.lookup(key, request)).not.to be_nil

			clock.now = 11

			expect(store.lookup(key, request)).to be_nil
			expect(store.index.size).to be == 1
			expect(store.index[key]).not.to be_nil
			expect(store.index[key].retention_expired?(11)).to be == true

			store.close
		end.wait
	end

	it "exposes HTTP-stale but retention-valid entries for revalidation" do
		Async do
			key = ["example.test", "GET", "/resource"]
			store.insert(key, request, response(window: 120))

			clock.now = 6

			expect(store.lookup(key, request)).to be_nil
			stale = store.stale(key, request)
			expect(stale).not.to be_nil
			expect(stale.etag).to be == %("v1")

			clock.now = 121
			expect(store.stale(key, request)).to be_nil

			store.close
		end.wait
	end

	it "prunes retention-ended variants but protects active-retention neighbours" do
		Async do
			short_key = ["example.test", "GET", "/short"]
			long_key = ["example.test", "GET", "/long"]
			store.insert(short_key, request, response(window: 10, etag: %("short")))
			store.insert(long_key, request, response(window: 120, etag: %("long")))

			clock.now = 11

			expect(store.prune).to be == 1
			expect(store.index.key?(short_key)).to be == false
			expect(store.index.key?(long_key)).to be == true

			store.close
		end.wait
	end
end

describe Async::HTTP::Cache::General do
	class ControlledClock
		attr_accessor :now

		def initialize(now = 0)
			@now = now
		end
	end

	class FakeAuditUpstream
		def initialize
			@calls = []
		end

		def close
		end

		attr_reader :calls

		def call(request)
			purpose = Array(request.headers[Async::HTTP::Cache::Retention::PURPOSE_HEADER]).first
			validator = request.headers["if-none-match"]

			@calls << [purpose, validator]

			if validator
				return Protocol::HTTP::Response[304, [
					["cache-control", "max-age=120, public"],
					["etag", %("#{purpose}-v1")]
				], []]
			end

			Protocol::HTTP::Response[200, [
				["cache-control", "max-age=5, public"],
				["vary", Async::HTTP::Cache::Retention::PURPOSE_HEADER],
				["etag", %("#{purpose}-v1")]
			], ["#{purpose}-body"]]
		end
	end

	let(:clock) {ControlledClock.new(0)}
	let(:upstream) {FakeAuditUpstream.new}
	let(:cache) do
		Async::HTTP::Cache::General.new(upstream, clock: clock, retention: {
			"audit" => 10,
			"internal" => 120
		})
	end

	def purpose_request(purpose)
		Protocol::HTTP::Request.new("http", "audit.example", "GET", "/report", "HTTP/1.1",
			Protocol::HTTP::Headers.new([["x-cache-purpose", purpose]]))
	end

	it "enforces the per-variant retention window across revalidation" do
		Async do
			audit = "audit"
			internal = "internal"

			audit_first = cache.call(purpose_request(audit))
			expect(audit_first.read).to be == "audit-body"

			internal_first = cache.call(purpose_request(internal))
			expect(internal_first.read).to be == "internal-body"

			expect(cache.store.delegate.index.size).to be == 2

			# Revalidate the short variant once; its HTTP freshness is renewed.
			clock.now = 6
			revalidated = cache.call(purpose_request(audit))
			expect(revalidated.status).to be == 200
			expect(revalidated.read).to be == "audit-body"

			# The short retention window ends while the 304 says HTTP-fresh.
			clock.now = 11
			blocked_request = purpose_request(audit)
			blocked = cache.store.lookup(cache.key(blocked_request), blocked_request)
			expect(blocked).to be_nil

			short_entry = cache.store.delegate.index.each_value.find do |response|
				response.retention_window == 10
			end
			expect(short_entry.expired?(11)).to be == false
			expect(short_entry.retention_expired?(11)).to be == true

			# The long variant remains usable through its own revalidation.
			long_response = cache.call(purpose_request(internal))
			expect(long_response.read).to be == "internal-body"

			long_request = purpose_request(internal)
			long_hit = cache.store.lookup(cache.key(long_request), long_request)
			expect(long_hit).to be_a(Async::HTTP::Cache::Response)
			expect(long_hit.read).to be == "internal-body"

			expect(upstream.calls.size).to be == 4
			expect(upstream.calls.map(&:first)).to be == [audit, internal, audit, internal]

			cache.close
		end.wait
	end
end
