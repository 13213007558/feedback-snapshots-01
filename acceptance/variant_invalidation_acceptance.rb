#!/usr/bin/env ruby
# frozen_string_literal: true

# Independent acceptance scenario for verifiable Vary variant invalidation
# (async-http-cache, task FB-20261207-WORK-57376).
#
# It reproduces the operational hand-off from the task:
#   * one URL varies on Accept-Language (`fr` is the variant to withdraw,
#     `en` is a different variant that must keep writing);
#   * the `fr` upstream response has its headers (and first chunk) delivered,
#     then its stream is paused before the final chunk;
#   * the `fr` variant is invalidated through the cache entry point and a
#     verifiable receipt is returned;
#   * the paused old stream is resumed and the original reader receives the
#     complete old body; its delayed commit is fenced by the generation ticket;
#   * the concurrent `en` variant completes and is actually stored;
#   * the real store keys and contents are checked, as are the old reader's
#     bytes and the upstream call counts per variant;
#   * a fresh legal `fr` write-back after the invalidation succeeds and is hit;
#   * URL-wide clear and exact delete (and store-wide clear) fence every
#     in-flight old commit, after which new writes succeed again.
#
# Run from the repository root with the locked local environment:
#   sh .feedback/ruby-env.sh ruby -Ilib acceptance/variant_invalidation_acceptance.rb
#
# Exits 0 on success, 1 on the first failed expectation (all checks run and
# are reported).

require "timeout"

require "async"
require "async/http/cache"

Failure = Class.new(StandardError)

$checks = 0
$failures = 0

def check(condition, message)
	$checks += 1
	if condition
		puts "  ok - #{message}"
	else
		$failures += 1
		puts "  FAIL - #{message}"
	end
end

def section(title)
	puts
	puts "== #{title} =="
end

# A fiber-cooperative gate: a paused body's read waits on `wait` and the
# scenario releases it with `open`. Unlike a bare Thread::Queue pop, the wait
# suspends the reader fiber and lets the scenario fiber run invalidation.
class Gate
	attr_reader :parked

	def initialize
		@condition = Async::Condition.new
		@parked = Async::Queue.new
		@opened = false
		@lock = Mutex.new
	end

	def wait
		@parked.push(:waiting)

		@condition.wait unless opened?
	end

	def open
		@lock.synchronize do
			return if @opened

			@opened = true
		end

		@condition.signal
	end

	def opened?
		@lock.synchronize { @opened }
	end
end

# A streaming response body that delivers `chunks[0..pause_before-1]` and then
# parks at the gate before returning `chunks[pause_before]`.
class PausableBody < ::Protocol::HTTP::Body::Readable
	def initialize(chunks, gate, pause_before: 1)
		@chunks = chunks
		@gate = gate
		@pause_before = pause_before
		@index = 0
	end

	def read
		return nil if @index >= @chunks.size

		if @index == @pause_before
			@gate.wait
		end

		chunk = @chunks[@index]
		@index += 1
		return chunk
	end
end

AUTHORITY = "variant-cache.example.test"
BASE_KEY = [AUTHORITY, "GET", "/"].freeze

def language_request(language, path: "/")
	::Protocol::HTTP::Request.new(
		"https", AUTHORITY, "GET", path, "http/1.1",
		::Protocol::HTTP::Headers.new([["accept-language", language]])
	)
end

def read_all(body)
	# `join` reads to EOF and then closes the body; for a cache-wrapped miss
	# response that close is what runs the Completable commit callback.
	result = body.join

	# Stored/cached Buffered bodies keep a read cursor; rewind so repeated
	# inspection of the same stored entry is possible.
	body.rewind if body.respond_to?(:rewindable?) && body.rewindable? && body.respond_to?(:rewind)

	return result
end

# Build a cache over a fake upstream whose behavior is driven by `plan`.
# `plan` receives (language, call_number) and returns a Hash with:
#   chunks:  Array(String) body chunks
#   gate:    Gate or nil (when set, the body pauses before chunk index 1)
#   status:  optional status (default 200)
#   headers: optional extra response headers
def build_cache(&plan)
	calls = Hash.new(0)
	gates = {}

	app = ::Protocol::HTTP::Middleware.for do |request|
		language = request.headers["accept-language"]&.first || "default"
		calls[language] += 1
		call_number = calls[language]

		spec = plan.call(language, call_number)

		headers = [
			["cache-control", "max-age=60, public"],
			["vary", "accept-language"]
		]
		headers.concat(spec[:headers] || [])

		body = if spec[:gate]
			gates[[language, call_number]] = spec[:gate]
			PausableBody.new(spec[:chunks], spec[:gate], pause_before: spec[:pause_before] || 1)
		else
			spec[:chunks]
		end

		::Protocol::HTTP::Response[spec[:status] || 200, headers, body]
	end

	store = ::Async::HTTP::Cache::Store.default
	cache = ::Async::HTTP::Cache::General.new(app, store: store)

	return cache, store, calls, gates
end

def storage_keys(store)
	store.delegate.index.keys
end

$scenario_error = nil

Timeout.timeout(30) do
	Async do |root|
		begin
		# ------------------------------------------------------------------
		# Phase 1: withdraw one Accept-Language variant while its stream is
		# paused, keep the old reader whole, let the other variant commit,
		# then prove counts and a fresh legal write-back.
		# ------------------------------------------------------------------
		section "Phase 1 - variant invalidation with a paused in-flight stream"

		fr_gate = Gate.new

		cache, store, calls, _gates = build_cache do |language, number|
			case [language, number]
			when ["fr", 1]
				# The withdrawn variant's first (still streaming) response:
				{chunks: ["fr-v1-part-1|", "fr-v1-part-2"], gate: fr_gate}
			when ["en", 1]
				# The different Accept-Language variant completes immediately:
				{chunks: ["en-body-1|", "en-body-2"]}
			when ["fr", 2]
				# The new legal write-back after invalidation:
				{chunks: ["fr-v2-fresh-write"]}
			else
				{chunks: ["other-#{language}-#{number}"]}
			end
		end

		memory = store.delegate
		fr_request = language_request("fr")
		en_request = language_request("en")
		fr_key = store.variant_key(BASE_KEY, fr_request, ["accept-language"])
		en_key = store.variant_key(BASE_KEY, en_request, ["accept-language"])

		check(fr_key == [AUTHORITY, "GET", "/", ["fr"]], "fr expands to the exact Vary storage key #{fr_key.inspect}")
		check(en_key == [AUTHORITY, "GET", "/", ["en"]], "en expands to the exact Vary storage key #{en_key.inspect}")

		first_chunk_events = ::Async::Queue.new
		finish_events = ::Async::Queue.new
		old_reader = {}

		reader_task = root.async do
			begin
				response = cache.call(fr_request)
				old_reader[:response] = response

				delivered = []
				body = response.body

				first = body.read
				delivered << first
				first_chunk_events.push(first)

				while chunk = body.read
					delivered << chunk
				end

				body.close # runs the Completable callback -> delayed commit attempt

				old_reader[:body] = delivered.join
				finish_events.push(:completed)
			rescue => error
				old_reader[:error] = error
				finish_events.push(:error)
			end
		end

		first_chunk = first_chunk_events.pop
		check(first_chunk == "fr-v1-part-1|", "old reader received the first chunk after headers (#{first_chunk.inspect})")
		check(fr_gate.parked.pop == :waiting, "fr stream is deterministically paused before its final chunk")
		check(calls["fr"] == 1, "upstream was called once for the paused fr response (calls=#{calls["fr"]})")

		# While the fr stream is parked, let the distinct en variant finish
		# and commit through the normal delayed-write path.
		en_response = cache.call(en_request)
		en_body = read_all(en_response.body)
		check(en_body == "en-body-1|en-body-2", "concurrent en reader got the complete en body (#{en_body.inspect})")

		check(calls["en"] == 1, "upstream called once for en (calls=#{calls["en"]})")
		check(storage_keys(store) == [en_key], "only the completed en variant is stored while fr is in flight (keys=#{storage_keys(store).inspect})")
		check(memory.index[en_key] && read_all(memory.index[en_key].body) == "en-body-1|en-body-2",
			"stored en key #{en_key.inspect} holds the actual en content")
		check(memory.generation_for(en_key) == 0, "en generation is untouched by the fr withdrawal")

		# The operational withdrawal with a verifiable receipt:
		receipt = cache.invalidate(fr_request)

		check(receipt.is_a?(::Async::HTTP::Cache::Store::InvalidationReceipt), "invalidate returns an InvalidationReceipt")
		check(receipt.scope == :variant, "receipt scope is :variant (#{receipt.scope.inspect})")
		check(receipt.key == fr_key, "receipt names the exact withdrawn key")
		check(receipt.base_key == BASE_KEY, "receipt names the base URL key")
		check(receipt.generation == 1, "receipt reports the advanced variant generation (#{receipt.generation.inspect})")
		check(receipt.removed_count == 0, "nothing was committed for fr yet, so zero entries removed (receipt signs the fence)")
		check(receipt.fenced_keys == [fr_key], "receipt records the fenced in-flight key")
		check(memory.generation_for(fr_key) == 1, "store ledger advanced the fr generation to 1")
		check(memory.index.key?(en_key), "the sibling en variant remains in storage after fr invalidation")

		# Resume the old stream; the old reader must finish with all old bytes.
		fr_gate.open
		finish_state = finish_events.pop
		reader_task.wait

		check(finish_state == :completed, "old fr reader completed without error (state=#{finish_state.inspect}, error=#{old_reader[:error].inspect})")
		check(old_reader[:body] == "fr-v1-part-1|fr-v1-part-2",
			"old reader delivered the complete pre-invalidation body (#{old_reader[:body].inspect})")
		check(memory.write_rejected == 1, "the stale pre-invalidation fr commit was refused exactly once (rejected=#{memory.write_rejected})")
		check(!memory.index.key?(fr_key), "the delayed old fr commit did not resurrect the withdrawn key")
		check(storage_keys(store) == [en_key], "store keys after old commit are exactly the en variant (#{storage_keys(store).inspect})")
		check(memory.index[en_key] && read_all(memory.index[en_key].body) == "en-body-1|en-body-2",
			"en content survived the fr invalidation and old commit")

		# A later fr request misses and triggers a fresh upstream round; its
		# legal write-back under the new generation must succeed.
		fr_fresh = cache.call(language_request("fr"))
		fr_fresh_body = read_all(fr_fresh.body)
		check(fr_fresh_body == "fr-v2-fresh-write", "new fr upstream response body is the fresh write (#{fr_fresh_body.inspect})")
		check(calls["fr"] == 2, "fr upstream access count is now 2: paused old + fresh legal round (#{calls["fr"]})")
		check(memory.index.key?(fr_key), "the new legal fr write-back was committed to the withdrawn key")
		stored_fr = read_all(memory.index[fr_key].body)
		check(stored_fr == "fr-v2-fresh-write" && !stored_fr.include?("fr-v1"),
			"stored fr content is the new round, never the withdrawn v1 (#{stored_fr.inspect})")

		# Subsequent requests are served from cache and do not touch upstream.
		fr_hit = cache.call(language_request("fr"))
		check(read_all(fr_hit.body) == "fr-v2-fresh-write", "later fr request hits the new write-back content")
		check(fr_hit.headers["x-cache"] == ["hit"], "later fr response carries X-Cache: hit")

		en_hit = cache.call(language_request("en"))
		check(read_all(en_hit.body) == "en-body-1|en-body-2", "later en request still hits the en variant")
		check(en_hit.headers["x-cache"] == ["hit"], "later en response carries X-Cache: hit")

		check(calls["fr"] == 2, "fr upstream count stays 2 after cache hits")
		check(calls["en"] == 1, "en upstream count stays 1 after its cache hit")
		check(cache.count == 2, "middleware hit counter records the two later hits (count=#{cache.count})")
		check(storage_keys(store).sort == [en_key, fr_key].sort, "final store holds exactly the two Accept-Language variants")

		puts "    store keys: #{storage_keys(store).map(&:inspect).join(", ")}"
		cache.close

		# ------------------------------------------------------------------
		# Phase 2: clearing a whole URL while TWO variants are in flight must
		# fence both old commits; new writes afterwards succeed.
		# ------------------------------------------------------------------
		section "Phase 2 - full URL clear fences every in-flight variant"

		fr_gate2 = Gate.new
		en_gate2 = Gate.new

		cache2, store2, calls2, _ = build_cache do |language, number|
			case [language, number]
			when ["fr", 1] then {chunks: ["url-fr-a|", "url-fr-b"], gate: fr_gate2}
			when ["en", 1] then {chunks: ["url-en-a|", "url-en-b"], gate: en_gate2}
			when ["fr", 2] then {chunks: ["url-fr-new"]}
			when ["en", 2] then {chunks: ["url-en-new"]}
			else {chunks: ["x"]}
			end
		end
		mem2 = store2.delegate
		fr_key2 = store2.variant_key(BASE_KEY, language_request("fr"), ["accept-language"])
		en_key2 = store2.variant_key(BASE_KEY, language_request("en"), ["accept-language"])

		events2 = ::Async::Queue.new
		done2 = ::Async::Queue.new
		readers2 = []
		results2 = {}

		%w[fr en].each do |language|
			readers2 << root.async do
				begin
					response = cache2.call(language_request(language))
					delivered = []
					body = response.body
					delivered << body.read
					events2.push([language, delivered.first])
					while chunk = body.read
						delivered << chunk
					end
					body.close
					results2[language.to_sym] = delivered.join
					done2.push(language)
				rescue => error
					results2[:"#{language}_error"] = error
					done2.push(:"#{language}_error")
				end
			end
		end

		first_events = 2.times.map { events2.pop }
		check(first_events.map(&:first).sort == %w[en fr], "both variant streams delivered their first chunk and are paused")
		check(fr_gate2.parked.pop == :waiting && en_gate2.parked.pop == :waiting, "both streams are deterministically parked at their gates")
		check(calls2["fr"] == 1 && calls2["en"] == 1, "both variants hit upstream once while paused")

		url_receipt = cache2.clear_url(BASE_KEY)
		check(url_receipt.is_a?(::Async::HTTP::Cache::Store::InvalidationReceipt), "clear_url returns a receipt")
		check(url_receipt.scope == :url, "URL clear receipt scope is :url")
		check(url_receipt.base_key == BASE_KEY, "URL clear receipt targets the base URL key")
		check(url_receipt.base_generation == 1, "URL generation advanced to 1 (#{url_receipt.base_generation.inspect})")
		check(url_receipt.removed_count == 0, "no variant had committed yet, so removed=0 while the fence is armed")

		fr_gate2.open
		en_gate2.open
		2.times { done2.pop }
		readers2.each(&:wait)

		check(results2[:fr] == "url-fr-a|url-fr-b", "old fr reader still received its full body after URL clear (#{results2[:fr].inspect})")
		check(results2[:en] == "url-en-a|url-en-b", "old en reader still received its full body after URL clear (#{results2[:en].inspect})")
		check(results2[:fr_error].nil? && results2[:en_error].nil?, "both old readers finished without errors")
		check(mem2.write_rejected == 2, "both stale commits were refused by the URL generation fence (rejected=#{mem2.write_rejected})")
		check(mem2.index.empty?, "store is empty after the two fenced late commits (keys=#{mem2.index.keys.inspect})")

		fr_new = read_all(cache2.call(language_request("fr")).body)
		en_new = read_all(cache2.call(language_request("en")).body)
		check(fr_new == "url-fr-new" && en_new == "url-en-new", "new rounds after URL clear write fresh content")
		check(mem2.index.key?(fr_key2) && mem2.index.key?(en_key2), "both new variant write-backs are stored after URL clear")
		check(calls2["fr"] == 2 && calls2["en"] == 2, "each variant went upstream exactly once more after the clear (counts=#{calls2.to_h})")
		check(read_all(cache2.call(language_request("fr")).body) == "url-fr-new", "post-clear fr request is served from the new write-back")
		check(calls2["fr"] == 2, "the post-write-back fr hit did not touch upstream")
		cache2.close

		# ------------------------------------------------------------------
		# Phase 3: deleting an already-committed variant must remove it and
		# fence a refresh stream that started before the deletion.
		# ------------------------------------------------------------------
		section "Phase 3 - exact delete removes committed entry and fences refresh"

		del_gate = Gate.new

		cache3, store3, calls3, _ = build_cache do |language, number|
			case [language, number]
			when ["fr", 1] then {chunks: ["warm-fr-content"]}
			when ["en", 1] then {chunks: ["warm-en-content"]}
			when ["fr", 2] then {chunks: ["delete-refresh-1|", "delete-refresh-2"], gate: del_gate}
			when ["fr", 3] then {chunks: ["fr-after-delete-ok"]}
			else {chunks: ["x"]}
			end
		end
		mem3 = store3.delegate
		fr_req3 = language_request("fr")
		en_req3 = language_request("en")
		fr_key3 = store3.variant_key(BASE_KEY, fr_req3, ["accept-language"])
		en_key3 = store3.variant_key(BASE_KEY, en_req3, ["accept-language"])

		check(read_all(cache3.call(fr_req3).body) == "warm-fr-content", "warm up committed fr variant")
		check(read_all(cache3.call(en_req3).body) == "warm-en-content", "warm up committed en variant")
		check(mem3.index.key?(fr_key3) && mem3.index.key?(en_key3), "both warm variants are stored")

		ev3 = ::Async::Queue.new
		done3 = ::Async::Queue.new
		res3 = {}
		# The warm fr entry exists, so the paused refresh uses `no-cache` to skip
		# the lookup and actually start a new upstream streaming write.
		fr_refresh_request = ::Protocol::HTTP::Request.new(
			"https", AUTHORITY, "GET", "/", "http/1.1",
			::Protocol::HTTP::Headers.new([
				["accept-language", "fr"],
				["cache-control", "no-cache"]
			])
		)
		refresh_task = root.async do
			begin
				response = cache3.call(fr_refresh_request) # upstream refresh, paused
				delivered = []
				body = response.body
				delivered << body.read
				ev3.push(delivered.first)
				while chunk = body.read
					delivered << chunk
				end
				body.close
				res3[:body] = delivered.join
				done3.push(:ok)
			rescue => error
				res3[:error] = error
				done3.push(:error)
			end
		end

		check(ev3.pop == "delete-refresh-1|", "refresh stream paused after its first chunk")
		check(del_gate.parked.pop == :waiting, "refresh stream is deterministically parked before deletion")
		check(calls3["fr"] == 2, "refresh is the second fr upstream call")

		delete_receipt = cache3.invalidate(fr_req3)
		check(delete_receipt.scope == :variant, "delete/invalidate receipt is variant-scoped")
		check(delete_receipt.removed_count == 1, "the already-committed warm fr entry was removed (removed=#{delete_receipt.removed_count})")
		check(delete_receipt.removed_keys == [fr_key3], "receipt records the exact removed key")
		check(!mem3.index.key?(fr_key3), "fr key is gone from the index immediately")
		check(mem3.index.key?(en_key3), "en key is untouched by the fr deletion")

		del_gate.open
		check(done3.pop == :ok, "old refresh reader finished")
		refresh_task.wait

		check(res3[:body] == "delete-refresh-1|delete-refresh-2", "old refresh reader received its full body (#{res3[:body].inspect})")
		check(res3[:error].nil?, "old refresh reader had no error")
		check(mem3.write_rejected == 1, "the pre-delete refresh commit was fenced (rejected=#{mem3.write_rejected})")
		check(!mem3.index.key?(fr_key3), "fenced refresh did not re-create the deleted fr entry")
		check(read_all(mem3.index[en_key3].body) == "warm-en-content", "en content still readable after fr delete")

		fr_after_delete = read_all(cache3.call(language_request("fr")).body)
		check(fr_after_delete == "fr-after-delete-ok", "new fr write-back after delete succeeds")
		check(calls3["fr"] == 3, "fr upstream count is 3 (warm, paused refresh, new write-back)")
		check(read_all(cache3.call(language_request("fr")).body) == "fr-after-delete-ok", "subsequent fr hits the new entry")
		check(calls3["fr"] == 3, "the hit did not add an upstream call")
		cache3.close

		# ------------------------------------------------------------------
		# Phase 4: store-wide clear fences an in-flight write via the global
		# generation and a new write afterwards succeeds.
		# ------------------------------------------------------------------
		section "Phase 4 - store-wide clear fences all old commits"

		global_gate = Gate.new
		cache4, store4, calls4, _ = build_cache do |language, number|
			case [language, number]
			when ["fr", 1] then {chunks: ["global-old-1|", "global-old-2"], gate: global_gate}
			when ["fr", 2] then {chunks: ["global-new"]}
			else {chunks: ["x"]}
			end
		end
		mem4 = store4.delegate

		ev4 = ::Async::Queue.new
		done4 = ::Async::Queue.new
		res4 = {}
		task4 = root.async do
			begin
				response = cache4.call(language_request("fr"))
				delivered = []
				body = response.body
				delivered << body.read
				ev4.push(delivered.first)
				while chunk = body.read
					delivered << chunk
				end
				body.close
				res4[:body] = delivered.join
				done4.push(:ok)
			rescue => error
				res4[:error] = error
				done4.push(:error)
			end
		end

		check(ev4.pop == "global-old-1|", "phase 4 stream paused after first chunk")

		clear_receipt = cache4.clear
		check(clear_receipt.scope == :store, "cache.clear returns a store-scoped receipt")
		check(clear_receipt.global_generation == 1, "global generation advanced to 1")

		global_gate.open
		check(done4.pop == :ok, "phase 4 old reader finished")
		task4.wait

		check(res4[:body] == "global-old-1|global-old-2", "phase 4 old reader got the full body")
		check(mem4.write_rejected == 1, "the old commit was refused by the global generation")
		check(mem4.index.empty?, "store is empty after store-wide clear")

		new_body = read_all(cache4.call(language_request("fr")).body)
		check(new_body == "global-new", "new write after store-wide clear succeeds")
		check(calls4["fr"] == 2, "upstream count after clear is 2")
		cache4.close
		rescue => error
			$scenario_error = error
			puts "  SCENARIO ERROR: #{error.class}: #{error.message}"
			puts error.backtrace.first(25).join("\n")
			puts "Checks run: #{$checks}, failures: #{$failures}"
			exit!(1)
		end
	end
end

section "Summary"
puts "Checks run: #{$checks}, failures: #{$failures}"

if $scenario_error
	puts "VARIANT INVALIDATION ACCEPTANCE SCRIPT ERROR: #{$scenario_error.class}: #{$scenario_error.message}"
	exit 1
elsif $failures.zero?
	puts "ALL VARIANT INVALIDATION ACCEPTANCE CHECKS PASSED"
	exit 0
else
	puts "VARIANT INVALIDATION ACCEPTANCE FAILED"
	exit 1
end
