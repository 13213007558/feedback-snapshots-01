# frozen_string_literal: true

# Offline verification of Vary-based cache partitioning plus conditional
# revalidation. Runs without a network port or the `sus` test dependency:
# the "upstream" is an in-process fake that records how often each
# representation is requested and what `If-None-Match` value it received.
#
# Run with:
#   sh .feedback/ruby-env.sh ruby test/offline/vary_revalidation.rb

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "async"
require "async/http/cache"
require "protocol/http/request"
require "protocol/http/response"

module Async::HTTP::Cache
	# A deterministic, offline stand-in for an origin server.
	#
	# The same URL answers differently depending on the `x-role` request header
	# (the field named by `Vary`). Every representation is assigned its own
	# ETag, so a conditional request can be checked against the partition that
	# actually authorized it.
	class FakeUpstream
		REVIEWER = "reviewer"
		COLLEAGUE = "colleague"

		# response_mode:
		#   :conditional -> 304 when If-None-Match matches the partition's ETag
		#   :force_200   -> always answer conditional requests with a fresh 200
		def initialize(vary: "x-role", max_age: 1, response_mode: :conditional)
			@vary = vary
			@max_age = max_age
			@response_mode = response_mode

			# Total number of requests that reached the upstream.
			@total_calls = 0

			# Per-partition call counts and the conditional validators observed.
			@calls = Hash.new(0)
			@conditional_calls = Hash.new(0)
			@validators = Hash.new { |hash, key| hash[key] = [] }
		end

		attr :total_calls
		attr :calls
		attr :conditional_calls
		attr :validators

		def record_for(role)
			"record-for-#{role}"
		end

		def etag_for(role)
			%("#{record_for(role)}")
		end

		def call(request)
			role = Array(request.headers[@vary]).first || "anonymous"
			validator = request.headers["if-none-match"]

			@total_calls += 1
			@calls[role] += 1

			if validator
				@conditional_calls[role] += 1
				@validators[role] << validator

				if @response_mode == :conditional && Array(validator).include?(etag_for(role))
					# 304 carries no body; the cache must reuse the stored representation.
					return Protocol::HTTP::Response[304, [["etag", etag_for(role)]], []]
				end
			end

			body = record_for(role)
			Protocol::HTTP::Response[200, [
				["cache-control", "max-age=#{@max_age}, public"],
				["vary", @vary],
				["etag", etag_for(role)]
			], [body]]
		end
	end

	class Harness
		ROLE_HEADER = "x-role"

		def initialize
			@upstream = FakeUpstream.new
			@cache = General.new(@upstream)
			@checks = 0
			@failures = []
		end

		attr :upstream
		attr :cache

		def store
			@cache.store.delegate
		end

		def request(role: nil, authorization: nil, headers: {})
			fields = []
			fields << [ROLE_HEADER, role] if role
			fields << ["authorization", authorization] if authorization
			headers.each { |name, value| fields << [name, value] }

			Protocol::HTTP::Request.new(
				"http", "example.test", "GET", "/sensitive", "HTTP/1.1",
				Protocol::HTTP::Headers.new(fields)
			)
		end

		def get(**arguments)
			response = @cache.call(request(**arguments))
			body = response.read
			[response.status, body, response.headers["etag"], response.headers["x-cache"]]
		end

		def check(description, actual, expected)
			@checks += 1
			return if actual == expected

			@failures << "#{description}\n    expected: #{expected.inspect}\n    got:      #{actual.inspect}"
		end

		def report
			@failures.each { |failure| puts "  FAIL #{failure}" }
			if @failures.empty?
				puts "  #{@checks} assertions passed"
				true
			else
				puts "  #{@failures.size} of #{@checks} assertions failed"
				false
			end
		end

		def run
			puts "FakeUpstream: same URL, Vary on x-role (reviewer vs colleague)"

			# Phase 1: two users interleave their first (uncached) requests.
			reviewer = get(role: FakeUpstream::REVIEWER)
			colleague = get(role: FakeUpstream::COLLEAGUE)
			reviewer_again = get(role: FakeUpstream::REVIEWER)
			colleague_again = get(role: FakeUpstream::COLLEAGUE)

			check "reviewer first body", reviewer[1], "record-for-reviewer"
			check "colleague first body", colleague[1], "record-for-colleague"
			check "reviewer distinct etag", reviewer[2], '"record-for-reviewer"'
			check "colleague distinct etag", colleague[2], '"record-for-colleague"'

			# Each partition is stored separately even though the URL is identical.
			check "two vary partitions stored", store.index.size, 2
			check "upstream served two warm misses", upstream.total_calls, 2

			# Phase 2: while fresh, repeated interleaved reads are served from cache.
			check "reviewer fresh hit body", reviewer_again[1], "record-for-reviewer"
			check "colleague fresh hit body", colleague_again[1], "record-for-colleague"
			check "fresh hit marker", reviewer_again[3], ["hit"]
			check "no extra upstream traffic while fresh", upstream.total_calls, 2
			check "cache counted fresh hits", cache.count, 2

			# Phase 3: expire both partitions, then revalidate the reviewer once.
			sleep 1.1
			revalidated = get(role: FakeUpstream::REVIEWER)

			check "revalidation reaches upstream once", upstream.total_calls, 3
			check "revalidation is conditional",
				upstream.conditional_calls[FakeUpstream::REVIEWER], 1
			check "conditional uses reviewer's own validator",
				upstream.validators[FakeUpstream::REVIEWER].last,
				['"record-for-reviewer"']
			check "304 keeps reviewer's stored record",
				revalidated[1], "record-for-reviewer"
			check "revalidation counted as a hit", cache.count, 3
			check "partitions still intact after 304", store.index.size, 2

			# The colleague partition was never revalidated and keeps its own record.
			colleague_after = get(role: FakeUpstream::COLLEAGUE)
			check "colleague revalidates with its own validator",
				upstream.validators[FakeUpstream::COLLEAGUE].last,
				['"record-for-colleague"']
			check "colleague keeps its own record",
				colleague_after[1], "record-for-colleague"

			# Phase 4: a permission change is a new, recognizable partition rather
			# than a reuse of either previously authorized representation.
			auditor = get(role: "auditor")
			check "changed identity gets its own record", auditor[1], "record-for-auditor"
			check "changed identity opens a new partition", store.index.size, 3
			check "changed identity misses the cache", auditor[3], nil
			check "new partition contacts upstream", upstream.calls["auditor"], 1

			# Requests carrying credentials are never served from the shared cache.
			authed = get(role: FakeUpstream::REVIEWER, authorization: "Bearer token")
			check "authorized request passes through", authed[1], "record-for-reviewer"
			check "authorized request reaches upstream",
				upstream.calls[FakeUpstream::REVIEWER], 3
			check "authorized request is not a cache hit", authed[3], nil

			report
		end
	end

	# A second harness proving ordinary, non-partitioned caching is unchanged.
	class PlainHarness < Harness
		def initialize
			@upstream = PlainUpstream.new
			@cache = General.new(@upstream)
			@checks = 0
			@failures = []
		end

		class PlainUpstream
			attr :total_calls

			def initialize
				@total_calls = 0
			end

			def call(_request)
				@total_calls += 1
				Protocol::HTTP::Response[200,
					[["cache-control", "max-age=1, public"]], ["same for everyone"]]
			end
		end

		def run
			puts "Plain upstream: no Vary, ordinary shared caching"

			first = get
			second = get

			check "first miss body", first[1], "same for everyone"
			check "second hit body", second[1], "same for everyone"
			check "single cache entry", store.index.size, 1
			check "upstream called once", upstream.total_calls, 1
			check "one cache hit counted", cache.count, 1

			report
		end
	end
end

success = Async do
	results = [
		Async::HTTP::Cache::Harness.new.run,
		Async::HTTP::Cache::PlainHarness.new.run
	]
	results.all?
end.wait

exit(success ? 0 : 1)
