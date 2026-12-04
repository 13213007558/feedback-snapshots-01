# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Samuel Williams.

require "sus/fixtures/async/http"

describe Async::HTTP::Cache::Store::Vary do
	include Sus::Fixtures::Async::HTTP::ServerContext

	let(:upstream_calls) {Hash.new(0)}
	let(:conditional_calls) {Hash.new(0)}

	let(:app) do
		calls = upstream_calls
		conditionals = conditional_calls

		Protocol::HTTP::Middleware.for do |request|
			role = request.headers["x-role"]&.first || "anonymous"
			calls[role] += 1

			etag = %("record-for-#{role}")
			body = "record-for-#{role}"

			if validator = request.headers["if-none-match"]
				conditionals[role] += 1

				if Array(validator).include?(etag)
					next Protocol::HTTP::Response[304, [["etag", etag]], []]
				end
			end

			Protocol::HTTP::Response[200, [
				["cache-control", "max-age=1, public"],
				["vary", "x-role"],
				["etag", etag]
			], [body]]
		end
	end

	let(:cache) {Async::HTTP::Cache::General.new(@client)}
	let(:store) {cache.store.delegate}
	alias client cache

	def get(role)
		response = client.get("/", {"x-role" => role})
		[response.status, response.read, response.headers["etag"], response.headers["x-cache"]]
	end

	it "partitions the same URL by the vary header" do
		reviewer = get("reviewer")
		colleague = get("colleague")

		expect(reviewer[1]).to be == "record-for-reviewer"
		expect(colleague[1]).to be == "record-for-colleague"
		expect(store.index.size).to be == 2
		expect(upstream_calls.values.sum).to be == 2

		# Fresh interleaved reads are served from the cache without touching upstream.
		expect(get("reviewer")[1]).to be == "record-for-reviewer"
		expect(get("colleague")[1]).to be == "record-for-colleague"
		expect(upstream_calls.values.sum).to be == 2
		expect(cache.count).to be == 2
	end

	it "revalidates a stale partition with its own validator and keeps the authorized record on 304" do
		get("reviewer")
		get("colleague")

		sleep(1.1)

		status, body, _etag, x_cache = get("reviewer")

		expect(status).to be == 200
		expect(body).to be == "record-for-reviewer"
		expect(x_cache).to be == ["hit"]

		# One conditional request reached upstream, carrying the reviewer partition's etag.
		expect(conditional_calls["reviewer"]).to be == 1
		expect(upstream_calls["reviewer"]).to be == 2

		# Both partitions remain intact after the 304.
		expect(store.index.size).to be == 2
	end

	it "treats a changed identity as a distinct partition" do
		get("reviewer")
		auditor = get("auditor")

		expect(auditor[1]).to be == "record-for-auditor"
		expect(store.index.size).to be == 2
		expect(upstream_calls["auditor"]).to be == 1
	end

	it "does not serve credentialed requests from the shared cache" do
		get("reviewer")
		sleep(1.1)

		response = client.get("/", {
			"x-role" => "reviewer",
			"authorization" => "Bearer token"
		})

		expect(response.read).to be == "record-for-reviewer"
		expect(response.headers["x-cache"]).to be_nil
	end
end
