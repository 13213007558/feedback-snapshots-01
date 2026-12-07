# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.

require "async"
require "protocol/http"

require "async/http/cache/store"

describe Async::HTTP::Cache::Store::Vary do
	let(:store) {subject.new(Async::HTTP::Cache::Store::Memory.new)}
	let(:key) {["example.com", "GET", "/"]}
	let(:internal_field) {Async::HTTP::Cache::Store::INTERNAL_FIELD}

	def request(headers = [])
		Protocol::HTTP::Request.new("http", "example.com", "GET", "/", nil, Protocol::HTTP::Headers.new(headers))
	end

	def cached_response(body, vary)
		response = Protocol::HTTP::Response[200, [
			["cache-control", "max-age=60, public"],
			["vary", vary]
		], body]

		Async::HTTP::Cache::Response.new(response, response.body)
	end

	it "exposes the original selecting value but not the internal marker value" do
		Sync do
			store.insert(key, request([["accept-language", "en"], [internal_field, "marker-a"]]), cached_response(["hello"], "accept-language"))

			decision = store.lookup_decision(key, request([["accept-language", "en"], [internal_field, "marker-b"]]))

			expect(decision).to be(:hit?)
			expect(decision.response.read).to be == "hello"
			expect(decision.fields).to be == {"accept-language" => ["en"]}
			expect(decision.internal_field).to be == {"name" => internal_field, "participated" => false}
			expect(decision.summary.to_s).not.to be(:include?, "marker-b")
		end
	end

	with "two normal requests with the same language but different internal markers" do
		it "selects the same variant and serves a complete response for both" do
			Sync do
				store.insert(key, request([["accept-language", "en"], [internal_field, "marker-a"]]), cached_response(["hello-en"], "accept-language"))

				decisions = ["marker-a", "marker-b"].map do |marker|
					store.lookup_decision(key, request([["accept-language", "en"], [internal_field, marker]]))
				end

				expect(decisions).to be(:all?, :hit?)
				expect(decisions.map(&:response).map(&:read)).to be == ["hello-en", "hello-en"]
				expect(decisions.map(&:selected_key).uniq).to be == [key + [["en"]]]
				expect(decisions.map {|decision| decision.internal_field["participated"]}.uniq).to be == [false]
			end
		end
	end

	with "a language that was never stored" do
		it "reports a miss without a response" do
			Sync do
				store.insert(key, request([["accept-language", "en"]]), cached_response(["hello-en"], "accept-language"))

				decision = store.lookup_decision(key, request([["accept-language", "fr"], [internal_field, "marker-a"]]))

				expect(decision).to be(:miss?)
				expect(decision.response).to be_nil
				expect(decision.fields).to be == {"accept-language" => ["fr"]}
				expect(decision.internal_field["participated"]).to be == false
			end
		end
	end

	with "a matching variant that has expired" do
		it "reports revalidation and prunes the stale representation" do
			Sync do
				response = cached_response(["hello-de"], "accept-language")
				store.insert(key, request([["accept-language", "de"]]), response)
				response.instance_variable_set(:@max_age, 0)

				sleep(0.01)

				decision = store.lookup_decision(key, request([["accept-language", "de"]]))

				expect(decision).to be(:revalidate?)
				expect(decision.response).to be_nil
				expect(store.delegate.index).not.to be(:include?, key + [["de"]])
			end
		end
	end

	with "#summary" do
		it "produces a tiered public summary" do
			Sync do
				store.insert(key, request([["accept-language", "en"]]), cached_response(["hello-en"], "accept-language"))

				summary = store.lookup_decision(key, request([["accept-language", "en"], [internal_field, "marker-a"]])).summary

				expect(summary).to have_keys(
					"outcome" => be == "hit",
					"reason" => be =~ /matched/,
					"vary" => be == ["accept-language"],
					"fields" => be == {"accept-language" => ["en"]},
					"internal_field" => be == {"name" => internal_field, "participated" => false}
				)
			end
		end
	end
end
