# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/cache/store"
require "protocol/http/request"
require "protocol/http/response"

describe Protocol::HTTP::Cache::Store do
	class FixedClock
		def initialize(time = 0.0)
			@time = time
		end
		
		attr_accessor :time
		
		def call
			@time
		end
	end
	
	let(:clock) {FixedClock.new}
	let(:store) {subject.new(clock: clock)}
	
	def request(accept = "application/json")
		Protocol::HTTP::Request["GET", "/resource", {"accept" => accept}]
	end
	
	def response(headers, body = "body")
		Protocol::HTTP::Response[200, headers, [body]]
	end
	
	with "#key_for" do
		it "distinguishes methods, authorities and paths" do
			request = Protocol::HTTP::Request["GET", "/resource", {"accept" => "text/html"}, scheme: "http", authority: "example.com"]
			expect(store.key_for(request)).to be == "GET example.com /resource"
		end
	end
	
	with "multiple representations" do
		it "selects an entry by its Vary request header values" do
			json = request("application/json")
			html = request("text/html")
			
			store.store(json, response([
				["content-type", "application/json"],
				["vary", "accept"],
				["cache-control", "public"],
				["cache-control", "max-age=60"],
			], "json"))
			
			expect(store.lookup(json).status).to be == :hit
			
			mismatch = store.lookup(html)
			expect(mismatch.status).to be == :variant_miss
			expect(mismatch.reason).to be == :vary_mismatch
			expect(mismatch.entry).to be_nil
		end
		
		it "keeps a private representation out of the shared view" do
			html = request("text/html")
			
			result = store.store(html, response([
				["content-type", "text/html"],
				["vary", "accept"],
				["cache-control", "private"],
				["cache-control", "max-age=60"],
			], "html"))
			
			expect(result.accepted?).to be == false
			expect(result.reason).to be == :private
			expect(store.size).to be == 0
		end
		
		it "does not store a no-store response" do
			result = store.store(request, response([
				["cache-control", "public"],
				["cache-control", "max-age=60"],
				["cache-control", "no-store"],
			]))
			
			expect(result.accepted?).to be == false
			expect(result.reason).to be == :no_store
			expect(store.size).to be == 0
		end
		
		it "does not store a response without any cache-control" do
			result = store.store(request, response([["content-type", "text/plain"]]))
			
			expect(result.accepted?).to be == false
			expect(result.reason).to be == :uncacheable
		end
		
		it "stores a public response without a lifetime for revalidation" do
			result = store.store(request, response([["cache-control", "public"]]))
			
			expect(result.accepted?).to be == true
			
			# Without an explicit lifetime it is never considered fresh:
			expect(store.lookup(request).status).to be == :revalidate
		end
		
		it "does not store Vary: *" do
			result = store.store(request, response([
				["vary", "*"],
				["cache-control", "public"],
				["cache-control", "max-age=60"],
			]))
			
			expect(result.accepted?).to be == false
			expect(result.reason).to be == :vary_wildcard
		end
		
		it "replaces only the matching representation on a full response" do
			json = request("application/json")
			html = request("text/html")
			
			store.store(json, response([["vary", "accept"], ["cache-control", "public, max-age=60"]], "json-1"))
			store.store(html, response([["vary", "accept"], ["cache-control", "public, max-age=60"]], "html-1"))
			store.store(json, response([["vary", "accept"], ["cache-control", "public, max-age=60"]], "json-2"))
			
			expect(store.lookup(json).entry.body.read).to be == "json-2"
			expect(store.lookup(html).entry.body.read).to be == "html-1"
		end
	end
	
	with "stale entries" do
		it "selects a stale entry for revalidation" do
			request = request()
			store.store(request, response([
				["vary", "accept"],
				["cache-control", "public, max-age=10"],
			]))
			
			clock.time = 11.0
			result = store.lookup(request)
			
			expect(result.status).to be == :revalidate
			expect(result.reason).to be == :stale
			expect(result.entry).not.to be_nil
		end
		
		it "selects a no-cache entry for revalidation even while fresh" do
			request = request()
			store.store(request, response([
				["vary", "accept"],
				["cache-control", "public, max-age=60, no-cache"],
			]))
			
			result = store.lookup(request)
			expect(result.status).to be == :revalidate
			expect(result.reason).to be == :no_cache
		end
	end
	
	with "#revalidate with a partial 304" do
		it "retains stored directives which the 304 does not mention" do
			accept = request("application/json")
			result = store.store(accept, response([
				["vary", "accept"],
				["cache-control", "public"],
				["cache-control", "max-age=60"],
				["etag", '"v1"'],
			], "json-1"))
			
			entry = result.entry
			update = Protocol::HTTP::Response[304, [
				["cache-control", "max-age=0"],
				["cache-control", "private"],
				["etag", '"v2"'],
			], nil]
			
			updated = store.revalidate(accept, entry, update)
			
			expect(updated.accepted?).to be == false
			expect(updated.reason).to be == :private
			expect(store.size).to be == 0
			
			# The merged metadata is retained on the result, including the untouched `public` directive:
			fields = updated.entry.headers.fields.select{|key, _value| key == "cache-control"}
			expect(fields).to be == [
				["cache-control", "public"],
				["cache-control", "max-age=0"],
				["cache-control", "private"],
			]
			expect(updated.entry.headers["etag"]).to be == '"v2"'
		end
		
		it "keeps an unaffected representation available" do
			json = request("application/json")
			html = request("text/html")
			
			json_result = store.store(json, response([
				["vary", "accept"],
				["cache-control", "public, max-age=60"],
				["etag", '"json"'],
			], "json"))
			store.store(html, response([
				["vary", "accept"],
				["cache-control", "public, max-age=60"],
			], "html"))
			
			updated = store.revalidate(json, json_result.entry, Protocol::HTTP::Response[304, [
				["cache-control", "private"],
			], nil])
			
			expect(updated.accepted?).to be == false
			
			lookup = store.lookup(html)
			expect(lookup.status).to be == :hit
			expect(lookup.entry.body.read).to be == "html"
		end
		
		it "leaves the entry shareable when the 304 only changes its lifetime" do
			accept = request("application/json")
			result = store.store(accept, response([
				["vary", "accept"],
				["cache-control", "public, max-age=60, s-maxage=60"],
				["etag", '"v1"'],
			], "json"))
			
			updated = store.revalidate(accept, result.entry, Protocol::HTTP::Response[304, [
				["cache-control", "s-maxage=120"],
			], nil])
			
			expect(updated.accepted?).to be == true
			expect(updated.reason).to be == :revalidated
			expect(updated.entry.policy.s_maxage).to be == 120
			expect(updated.entry.policy.max_age).to be == 60
			expect(updated.entry.body.read).to be == "json"
		end
	end
	
	with "Vary: *" do
		it "never selects a stored wildcard entry" do
			request = request()
			store.store(request, response([
				["vary", "accept"],
				["cache-control", "public, max-age=60"],
			]))
			
			other = request("text/html")
			expect(store.lookup(other).status).to be == :variant_miss
		end
	end
end
