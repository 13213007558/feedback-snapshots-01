# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/http/cache/general"

INVALIDATION_AUTHORITY = "invalidation.example.test"
INVALIDATION_BASE_KEY = [INVALIDATION_AUTHORITY, "GET", "/"].freeze

# Fiber-cooperative gate used to park a paused streaming body.
class InvalidationGate
	def initialize
		@condition = Async::Condition.new
		@parked = Async::Queue.new
		@opened = false
	end

	attr_reader :parked

	def wait
		@parked.push(:waiting)
		@condition.wait unless @opened
	end

	def open
		return if @opened

		@opened = true
		@condition.signal
	end
end

# A response body that delivers its first chunk immediately and parks at the
# gate before returning its second chunk.
class InvalidationPausableBody < ::Protocol::HTTP::Body::Readable
	def initialize(chunks, gate)
		@chunks = chunks
		@gate = gate
		@index = 0
	end

	def read
		return nil if @index >= @chunks.size

		@gate.wait if @index == 1

		chunk = @chunks[@index]
		@index += 1
		return chunk
	end
end

# Helpers shared by the invalidation scenarios.
module InvalidationTestSupport
	def invalidation_base_key
		INVALIDATION_BASE_KEY
	end

	def language_request(language, cache_control: nil)
		fields = [["accept-language", language]]
		fields << ["cache-control", cache_control] if cache_control

		::Protocol::HTTP::Request.new(
			"https", INVALIDATION_AUTHORITY, "GET", "/", "http/1.1",
			::Protocol::HTTP::Headers.new(fields)
		)
	end

	def read_body(body)
		result = body.join
		body.rewind if body.respond_to?(:rewindable?) && body.rewindable? && body.respond_to?(:rewind)
		return result
	end

	# Build a cache whose fake upstream follows `plan.(language, call_number)`.
	def build_cache(&plan)
		calls = Hash.new(0)

		app = ::Protocol::HTTP::Middleware.for do |request|
			language = request.headers["accept-language"]&.first || "default"
			calls[language] += 1
			spec = plan.call(language, calls[language])

			headers = [
				["cache-control", "max-age=60, public"],
				["vary", "accept-language"]
			]
			headers.concat(spec[:headers] || [])

			body = if spec[:gate]
				InvalidationPausableBody.new(spec[:chunks], spec[:gate])
			else
				spec[:chunks]
			end

			::Protocol::HTTP::Response[spec[:status] || 200, headers, body]
		end

		store = ::Async::HTTP::Cache::Store.default
		cache = ::Async::HTTP::Cache::General.new(app, store: store)

		return cache, store, calls
	end

	# Run a reader task that reads a cache response to completion and closes the
	# body (triggering the delayed commit callback).
	def stream_reader(root, cache, request, first_queue, done_queue)
		result = {}

		task = root.async do
			begin
				response = cache.call(request)
				delivered = []
				body = response.body

				first = body.read
				delivered << first
				first_queue.push(first)

				while chunk = body.read
					delivered << chunk
				end

				body.close
				result[:body] = delivered.join
				done_queue.push(:completed)
			rescue => error
				result[:error] = error
				done_queue.push(:error)
			end
		end

		return task, result
	end
end

describe ::Async::HTTP::Cache::General do
	include InvalidationTestSupport

	it "returns a receipt and fences a variant commit started before invalidation" do
		Async do |root|
			gate = InvalidationGate.new

			cache, store, calls = build_cache do |language, number|
				case [language, number]
				when ["fr", 1] then {chunks: ["fr-old-1|", "fr-old-2"], gate: gate}
				when ["en", 1] then {chunks: ["en-1", "en-2"]}
				when ["fr", 2] then {chunks: ["fr-new-write"]}
				else {chunks: ["other"]}
				end
			end

			memory = store.delegate
			base_key = invalidation_base_key
			fr_request = language_request("fr")
			en_request = language_request("en")
			fr_key = store.variant_key(base_key, fr_request, ["accept-language"])
			en_key = store.variant_key(base_key, en_request, ["accept-language"])

			firsts = Async::Queue.new
			dones = Async::Queue.new
			reader_result = {}
			reader_task, reader_result = stream_reader(root, cache, fr_request, firsts, dones)

			expect(firsts.pop).to be == "fr-old-1|"
			expect(gate.parked.pop).to be == :waiting

			# The distinct Accept-Language variant completes while fr is paused.
			en_response = cache.call(en_request)
			expect(read_body(en_response.body)).to be == "en-1en-2"
			expect(memory.index.keys).to be == [en_key]
			expect(read_body(memory.index[en_key].body)).to be == "en-1en-2"

			receipt = cache.invalidate(fr_request)
			expect(receipt).to be_a(::Async::HTTP::Cache::Store::InvalidationReceipt)
			expect(receipt.scope).to be == :variant
			expect(receipt.key).to be == fr_key
			expect(receipt.base_key).to be == base_key
			expect(receipt.generation).to be == 1
			expect(receipt.removed_count).to be == 0
			expect(memory.generation_for(fr_key)).to be == 1
			expect(memory.index.key?(en_key)).to be == true

			# Resume the old stream: the old reader gets every byte, but the
			# pre-invalidation commit is refused by its generation ticket.
			gate.open
			expect(dones.pop).to be == :completed
			reader_task.wait

			expect(reader_result[:error]).to be_nil
			expect(reader_result[:body]).to be == "fr-old-1|fr-old-2"
			expect(memory.write_rejected).to be == 1
			expect(memory.index.key?(fr_key)).to be == false
			expect(memory.index.keys).to be == [en_key]

			# A fresh legal write-back under the new generation succeeds and hits.
			expect(read_body(cache.call(language_request("fr")).body)).to be == "fr-new-write"
			expect(calls["fr"]).to be == 2
			expect(read_body(cache.call(language_request("fr")).body)).to be == "fr-new-write"
			expect(calls["fr"]).to be == 2
			expect(calls["en"]).to be == 1
			expect(memory.index.keys.sort).to be == [en_key, fr_key].sort

			cache.close
		end
	end

	it "clears a whole URL and fences every in-flight variant commit" do
		Async do |root|
			fr_gate = InvalidationGate.new
			en_gate = InvalidationGate.new

			cache, store, calls = build_cache do |language, number|
				case [language, number]
				when ["fr", 1] then {chunks: ["url-fr-a|", "url-fr-b"], gate: fr_gate}
				when ["en", 1] then {chunks: ["url-en-a|", "url-en-b"], gate: en_gate}
				when ["fr", 2] then {chunks: ["url-fr-new"]}
				when ["en", 2] then {chunks: ["url-en-new"]}
				else {chunks: ["x"]}
				end
			end

			memory = store.delegate
			base_key = invalidation_base_key
			fr_key = store.variant_key(base_key, language_request("fr"), ["accept-language"])
			en_key = store.variant_key(base_key, language_request("en"), ["accept-language"])

			firsts = Async::Queue.new
			dones = Async::Queue.new
			results = {}
			tasks = []

			%w[fr en].each do |language|
				task, result = stream_reader(root, cache, language_request(language), firsts, dones)
				tasks << task
				results[language.to_sym] = result
			end

			expect(2.times.map { firsts.pop }.sort).to be == ["url-en-a|", "url-fr-a|"]
			expect(fr_gate.parked.pop).to be == :waiting
			expect(en_gate.parked.pop).to be == :waiting

			receipt = cache.clear_url(base_key)
			expect(receipt.scope).to be == :url
			expect(receipt.base_generation).to be == 1
			expect(receipt.removed_count).to be == 0

			fr_gate.open
			en_gate.open
			2.times { dones.pop }
			tasks.each(&:wait)

			expect(results[:fr][:body]).to be == "url-fr-a|url-fr-b"
			expect(results[:en][:body]).to be == "url-en-a|url-en-b"
			expect(results[:fr][:error]).to be_nil
			expect(results[:en][:error]).to be_nil
			expect(memory.write_rejected).to be == 2
			expect(memory.index.empty?).to be == true

			expect(read_body(cache.call(language_request("fr")).body)).to be == "url-fr-new"
			expect(read_body(cache.call(language_request("en")).body)).to be == "url-en-new"
			expect(memory.index.key?(fr_key)).to be == true
			expect(memory.index.key?(en_key)).to be == true
			expect(calls["fr"]).to be == 2
			expect(calls["en"]).to be == 2

			cache.close
		end
	end

	it "deletes a committed variant and fences a refresh started before deletion" do
		Async do |root|
			refresh_gate = InvalidationGate.new

			cache, store, calls = build_cache do |language, number|
				case [language, number]
				when ["fr", 1] then {chunks: ["warm-fr"]}
				when ["en", 1] then {chunks: ["warm-en"]}
				when ["fr", 2] then {chunks: ["refresh-1|", "refresh-2"], gate: refresh_gate}
				when ["fr", 3] then {chunks: ["fr-after-delete"]}
				else {chunks: ["x"]}
				end
			end

			memory = store.delegate
			base_key = invalidation_base_key
			fr_request = language_request("fr")
			en_request = language_request("en")
			fr_key = store.variant_key(base_key, fr_request, ["accept-language"])
			en_key = store.variant_key(base_key, en_request, ["accept-language"])

			expect(read_body(cache.call(fr_request).body)).to be == "warm-fr"
			expect(read_body(cache.call(en_request).body)).to be == "warm-en"

			refresh_request = language_request("fr", cache_control: "no-cache")
			firsts = Async::Queue.new
			dones = Async::Queue.new
			result = {}
			refresh_task, result = stream_reader(root, cache, refresh_request, firsts, dones)

			expect(firsts.pop).to be == "refresh-1|"
			expect(refresh_gate.parked.pop).to be == :waiting
			expect(calls["fr"]).to be == 2

			receipt = cache.invalidate(fr_request)
			expect(receipt.scope).to be == :variant
			expect(receipt.removed_count).to be == 1
			expect(receipt.removed_keys).to be == [fr_key]
			expect(memory.index.key?(fr_key)).to be == false
			expect(memory.index.key?(en_key)).to be == true

			refresh_gate.open
			expect(dones.pop).to be == :completed
			refresh_task.wait

			expect(result[:body]).to be == "refresh-1|refresh-2"
			expect(memory.write_rejected).to be == 1
			expect(memory.index.key?(fr_key)).to be == false

			expect(read_body(cache.call(language_request("fr")).body)).to be == "fr-after-delete"
			expect(calls["fr"]).to be == 3
			expect(read_body(cache.call(language_request("fr")).body)).to be == "fr-after-delete"
			expect(calls["fr"]).to be == 3

			cache.close
		end
	end

	it "issues checkable receipts and tickets for raw store operations" do
		Async do
			store = ::Async::HTTP::Cache::Store.default
			memory = store.delegate
			base_key = INVALIDATION_BASE_KEY
			key = [INVALIDATION_AUTHORITY, "GET", "/", ["de"]]

			ticket = memory.write_ticket(key, base_key)
			expect(ticket.key).to be == key
			expect(ticket.key_generation).to be == 0
			expect(memory.commit_allowed?(ticket)).to be == true

			removed = memory.delete(key)
			expect(removed).to be_nil
			expect(memory.generation_for(key)).to be == 1
			expect(memory.commit_allowed?(ticket)).to be == false

			fresh_ticket = memory.write_ticket(key, base_key)
			expect(memory.commit_allowed?(fresh_ticket)).to be == true

			url_receipt = store.clear_url(base_key)
			expect(url_receipt.scope).to be == :url
			expect(url_receipt.base_generation).to be == 1

			store.close
		end
	end
end
