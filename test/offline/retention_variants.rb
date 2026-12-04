# frozen_string_literal: true

# Offline acceptance for per-variant business retention conventions.
#
# Two audit usages share one cache URL: the external (short) review window
# and the internal (long) retention window. An in-memory store and a
# controllable clock drive the sequence:
#
#   1. Create the two normal variants at t=0 with identical upstream HTTP
#      freshness (`max-age=5`) but different retention windows (10s vs 120s).
#   2. Revalidate the short-window variant once at t=6; the normal 304
#      recomputes its HTTP freshness (`max-age=120`) while the retention
#      anchor stays at t=0.
#   3. Advance the clock to t=11, past the short window. The short variant
#      is no longer hit-able even though upstream rules still consider it
#      fresh; its data remains in the store. The ordinary HTTP-stale long
#      variant is also retained and can be revalidated under its longer window.
#   4. Explicit reclamation prunes only the retention-ended variant and
#      leaves the legitimate neighbouring variant untouched.
#
# Runs without a network port or the `sus` test dependency:
#
#   sh .feedback/ruby-env.sh ruby test/offline/retention_variants.rb

$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))

require "async"
require "async/http/cache"
require "protocol/http/request"
require "protocol/http/response"

module Async::HTTP::Cache
	# A deterministic seconds clock for retention/freshness timelines.
	class ControlledClock
		attr_accessor :now

		def initialize(now = 0)
			@now = now
		end
	end

	# In-process origin for the shared-URL, two-purpose scenario. It records
	# every upstream call and the conditional validators observed.
	class RetentionUpstream
		SHORT_PURPOSE = "audit"
		LONG_PURPOSE = "internal"

		def initialize
			# Each entry is [purpose, if-none-match value or nil].
			@calls = []
			@conditional = Hash.new(0)
			@validators = Hash.new {|hash, key| hash[key] = []}
		end

		def close
		end

		attr_reader :calls, :conditional, :validators

		def total_calls
			@calls.size
		end

		def record_for(purpose)
			"report-#{purpose}"
		end

		def etag_for(purpose)
			%("#{record_for(purpose)}-v1")
		end

		def call(request)
			purpose = Array(request.headers[Retention::PURPOSE_HEADER]).first.to_s
			raw_validator = request.headers["if-none-match"]
			validator = raw_validator && Array(raw_validator).first

			@calls << [purpose, validator]

			if validator
				@conditional[purpose] += 1
				@validators[purpose] << validator.to_s
			end

			# A normal revalidation: the origin confirms the representation and
			# supplies a fresh HTTP freshness rule.
			if validator && validator.to_s == etag_for(purpose)
				return Protocol::HTTP::Response[304, [
					["cache-control", "max-age=120, public"],
					["vary", Retention::PURPOSE_HEADER],
					["etag", etag_for(purpose)]
				], []]
			end

			# Initial representation: both variants start with the same HTTP
			# cache age, so only the business retention windows differ.
			Protocol::HTTP::Response[200, [
				["cache-control", "max-age=5, public"],
				["vary", Retention::PURPOSE_HEADER],
				["etag", etag_for(purpose)]
			], [record_for(purpose)]]
		end
	end

	# Drives the cache through the acceptance sequence and collects assertions.
	class RetentionAcceptance
		SHORT_WINDOW = 10
		LONG_WINDOW = 120

		def initialize
			@clock = ControlledClock.new(0)
			@upstream = RetentionUpstream.new
			@cache = General.new(
				@upstream,
				clock: @clock,
				retention: {
					RetentionUpstream::SHORT_PURPOSE => SHORT_WINDOW,
					RetentionUpstream::LONG_PURPOSE => LONG_WINDOW
				}
			)
			@checks = 0
			@failures = []
		end

		attr_reader :cache, :clock, :upstream

		def store
			@cache.store.delegate
		end

		def run
			phase_create_variants
			phase_revalidate_short
			phase_short_window_ends
			phase_long_variant_still_usable
			phase_reclamation

			report
		ensure
			@cache&.close rescue nil
		end

		private

		def request_for(purpose)
			Protocol::HTTP::Request.new(
				"http", "audit.example.test", "GET", "/audit/report", "HTTP/1.1",
				Protocol::HTTP::Headers.new([[Retention::PURPOSE_HEADER, purpose]])
			)
		end

		def get(purpose)
			response = @cache.call(request_for(purpose))
			[response.status, response.read, response.headers["x-cache"]]
		end

		def lookup(purpose)
			request = request_for(purpose)
			@cache.store.lookup(@cache.key(request), request)
		end

		def entry_for_window(window)
			store.index.each_value.find {|response| response.retention_window == window}
		end

		def check(description, expected, actual)
			@checks += 1

			return if expected == actual

			@failures << "#{description}\n    expected: #{expected.inspect}\n    actual:   #{actual.inspect}"
		end

		def phase_create_variants
			puts "Phase 1: create two normal variants at t=0"

			short_first = get(RetentionUpstream::SHORT_PURPOSE)
			long_first = get(RetentionUpstream::LONG_PURPOSE)

			check("short variant initial status", 200, short_first[0])
			check("short variant body", "report-audit", short_first[1])
			check("long variant body", "report-internal", long_first[1])
			check("two physical variants in the memory store", 2, store.index.size)
			check("upstream served two warm misses", 2, @upstream.total_calls)
			check("audit purpose reached upstream once", 1, @upstream.calls.count {|purpose, _| purpose == RetentionUpstream::SHORT_PURPOSE })
			check("internal purpose reached upstream once", 1, @upstream.calls.count {|purpose, _| purpose == RetentionUpstream::LONG_PURPOSE })

			short_entry = entry_for_window(SHORT_WINDOW)
			long_entry = entry_for_window(LONG_WINDOW)

			check("short variant carries its retention window", SHORT_WINDOW, short_entry&.retention_window)
			check("long variant carries its retention window", LONG_WINDOW, long_entry&.retention_window)
			check("short retention anchored at first storage t=0", 0, short_entry&.retained_at)
			check("long retention anchored at first storage t=0", 0, long_entry&.retained_at)
			check("both variants eligible at t=0", true, !!(short_entry&.eligible? && long_entry&.eligible?))

			short_repeat = get(RetentionUpstream::SHORT_PURPOSE)
			long_repeat = get(RetentionUpstream::LONG_PURPOSE)

			check("short repeat is a cache hit", ["hit"], short_repeat[2])
			check("long repeat is a cache hit", ["hit"], long_repeat[2])
			check("repeat bodies match their variants",
				["report-audit", "report-internal"], [short_repeat[1], long_repeat[1]])
			check("fresh repeats add no upstream calls", 2, @upstream.total_calls)
			check("middleware counted the two repeat hits", 2, @cache.count)
		end

		def phase_revalidate_short
			puts "Phase 2: normal revalidation of the short-window variant at t=6"

			# HTTP max-age=5 has elapsed, but the 10s retention window is still open.
			@clock.now = 6

			revalidated = get(RetentionUpstream::SHORT_PURPOSE)

			check("revalidated short variant keeps status 200", 200, revalidated[0])
			check("revalidated short variant reuses stored body", "report-audit", revalidated[1])
			check("revalidation result is marked as a cache hit", ["hit"], revalidated[2])
			check("revalidation adds one upstream call", 3, @upstream.total_calls)
			check("short variant made one conditional request", 1, @upstream.conditional[RetentionUpstream::SHORT_PURPOSE])
			check("conditional request used the short variant's own validator",
				[%("report-audit-v1")], @upstream.validators[RetentionUpstream::SHORT_PURPOSE])
			check("long variant was not conditionally revalidated", 0, @upstream.conditional[RetentionUpstream::LONG_PURPOSE] || 0)
			check("middleware counted the revalidation as a hit", 3, @cache.count)

			short_entry = entry_for_window(SHORT_WINDOW)

			check("304 recomputes HTTP max-age from upstream rules", 120, short_entry&.instance_variable_get(:@max_age))
			check("HTTP freshness anchor restarts at t=6", 6, short_entry&.generated_at)
			check("short variant is HTTP-fresh after the 304", false, short_entry&.expired?(6))
			check("retention anchor is preserved at first storage t=0", 0, short_entry&.retained_at)
			check("retention window is preserved as 10s", SHORT_WINDOW, short_entry&.retention_window)
			check("short variant still inside retention at t=6", false, short_entry&.retention_expired?(6))
		end

		def phase_short_window_ends
			puts "Phase 3: the shorter retention window ends at t=11"

			@clock.now = 11

			short_hit = lookup(RetentionUpstream::SHORT_PURPOSE)

			check("short variant is not hit-able after its retention window", nil, short_hit)

			short_entry = entry_for_window(SHORT_WINDOW)
			long_entry = entry_for_window(LONG_WINDOW)

			check("short variant data remains physically stored", true, !short_entry.nil?)
			check("short variant is still HTTP-fresh after revalidation", false, short_entry&.expired?(11))
			check("short variant retention window has ended", true, short_entry&.retention_expired?(11))
			check("store still contains both variants", 2, store.index.size)

			# The long variant never revalidated: its ordinary HTTP freshness
			# (max-age=5) has expired, but the entry must be retained rather
			# than deleted on lookup.
			check("ordinary HTTP-expired long entry remains stored", true, !long_entry.nil?)
			check("long entry is HTTP-stale at t=11", true, long_entry&.expired?(11))
			check("long entry remains within its longer retention window", false, long_entry&.retention_expired?(11))
			check("long entry keeps its own validator", %("report-internal-v1"), long_entry&.etag)
			check("blocked lookup does not increase middleware hit count", 3, @cache.count)
		end

		def phase_long_variant_still_usable
			puts "Phase 4: the long-purpose variant revalidates and stays hit-able"

			long_revalidated = get(RetentionUpstream::LONG_PURPOSE)

			check("long revalidation serves its stored body", "report-internal", long_revalidated[1])
			check("long revalidation keeps status 200", 200, long_revalidated[0])
			check("long conditional used the long variant's own validator",
				[%("report-internal-v1")], @upstream.validators[RetentionUpstream::LONG_PURPOSE])
			check("upstream call sequence totals four calls", 4, @upstream.total_calls)
			check("middleware count after long revalidation", 4, @cache.count)

			long_hit = lookup(RetentionUpstream::LONG_PURPOSE)

			check("long variant is hit-able after revalidation", true, !long_hit.nil?)
			check("long hit returns the stored body", "report-internal", long_hit&.read)
			check("store still holds exactly two physical variants", 2, store.index.size)
		end

		def phase_reclamation
			puts "Phase 5: explicit reclamation recognises retention categories"

			pruned = store.prune

			check("prune reclaims exactly the retention-ended short variant", 1, pruned)
			check("the legitimate long neighbouring variant survives pruning", 1, store.index.size)

			survivor = store.index.each_value.first
			check("surviving variant belongs to the long retention purpose", LONG_WINDOW, survivor&.retention_window)
		end

		def report
			@failures.each do |failure|
				puts "  FAIL #{failure}"
			end

			if @failures.empty?
				puts "  #{@checks} assertions passed"
				true
			else
				puts "  #{@failures.size} of #{@checks} assertions failed"
				false
			end
		end
	end
end

# Run the scenario only when executed directly. When the file is loaded by a
# test runner that globs `test/**/*.rb` (e.g. Sus), it only defines the
# harness classes and registers no tests, so the runner is not terminated.
if __FILE__ == $PROGRAM_NAME
	success = Async do
		Async::HTTP::Cache::RetentionAcceptance.new.run
	end.wait

	exit(success ? 0 : 1)
end
