# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/cache"
require "protocol/http/request"
require "protocol/http/response"

describe Protocol::HTTP::Cache::Middleware do
	class ScriptedClock
		def initialize(time = 0.0)
			@time = time
		end
		
		attr_accessor :time
		
		def call
			@time
		end
	end
	
	# An origin whose responses are driven by an explicit call counter, so the
	# test can assert the exact sequence of requests which reached it.
	class ScriptedOrigin
		attr_reader :requests
		
		def initialize(&script)
			@requests = []
			@script = script
		end
		
		def call(request)
			@requests << request
			@script.call(@requests.size, request)
		end
		
		def count
			@requests.size
		end
	end
	
	let(:clock) {ScriptedClock.new}
	let(:store) {Protocol::HTTP::Cache::Store.new(clock: clock)}
	
	let(:origin) do
		ScriptedOrigin.new do |call, request|
			accept = request.headers["accept"].to_s
			
			case call
			when 1
				# First JSON representation:
				Protocol::HTTP::Response[200, [
					["content-type", "application/json"],
					["vary", "accept"],
					["cache-control", "public"],
					["cache-control", "max-age=60"],
					["etag", '"json-v1"'],
				], ['{"representation":"json","version":1}']]
			when 2
				# First HTML representation, private to the request:
				Protocol::HTTP::Response[200, [
					["content-type", "text/html"],
					["vary", "accept"],
					["cache-control", "private"],
					["cache-control", "max-age=60"],
				], ['<html>private</html>']]
			when 3
				# A normal origin update for the JSON representation:
				Protocol::HTTP::Response[200, [
					["content-type", "application/json"],
					["vary", "accept"],
					["cache-control", "public"],
					["cache-control", "s-maxage=10"],
					["etag", '"json-v2"'],
				], ['{"representation":"json","version":2}']]
			when 4
				# A 304 which changes only the shared policy of the JSON representation:
				Protocol::HTTP::Response[304, [
					["cache-control", "max-age=0"],
					["cache-control", "private"],
					["etag", '"json-v2"'],
				], nil]
			else
				# Any later request is a full fetch:
				Protocol::HTTP::Response[200, [
					["content-type", "application/json"],
					["vary", "accept"],
					["cache-control", "public"],
					["cache-control", "s-maxage=10"],
					["etag", '"json-v2"'],
				], ['{"representation":"json","version":2}']]
			end
		end
	end
	
	let(:middleware) {subject.new(origin, store: store)}
	
	def get(accept)
		middleware.call_with_metadata(Protocol::HTTP::Request["GET", "/resource", {"accept" => accept}])
	end
	
	it "replays two representations, a normal update and a partial 304 in order" do
		# 1. JSON miss, stores a shared entry:
		json = get("application/json")
		expect(json.cache_hit?).to be == false
		expect(json.response.read).to be == '{"representation":"json","version":1}'
		expect(json.response_type).to be == :shared
		expect(json.lookup.status).to be == :miss
		expect(json.store.accepted?).to be == true
		
		# 2. HTML is a different representation: a variant miss, not a new shared entry:
		html = get("text/html")
		expect(html.cache_hit?).to be == false
		expect(html.response.read).to be == "<html>private</html>"
		expect(html.lookup.status).to be == :variant_miss
		expect(html.lookup.reason).to be == :vary_mismatch
		expect(html.response_type).to be == :private
		expect(html.store.accepted?).to be == false
		expect(html.store.reason).to be == :private
		
		# Both representations are visible in the lookup record:
		expect(html.lookup.available).to be == [
			{vary: ["accept"], values: {"accept" => "application/json"}},
		]
		expect(store.size).to be == 1
		
		# 3. A repeat of the JSON request is a fresh shared hit:
		hit = get("application/json")
		expect(hit.cache_hit?).to be == true
		expect(hit.reason).to be == :fresh
		expect(hit.response.read).to be == '{"representation":"json","version":1}'
		expect(hit.response.headers["cache-control"]).to be == ["public", "max-age=60"]
		expect(origin.count).to be == 2
		
		# 4. After the shared lifetime, the normal update replaces only the JSON entry:
		clock.time = 70.0
		updated = get("application/json")
		expect(updated.cache_hit?).to be == false
		expect(updated.reason).to be == :origin_updated
		expect(updated.response.read).to be == '{"representation":"json","version":2}'
		expect(origin.requests.last.headers["if-none-match"].to_s).to be == '"json-v1"'
		
		# The replacement response's raw multi-value header is preserved verbatim:
		expect(updated.response.headers.fields).to be == [
			["content-type", "application/json"],
			["vary", "accept"],
			["cache-control", "public"],
			["cache-control", "s-maxage=10"],
			["etag", '"json-v2"'],
		]
		
		# 5. A 304 changes only the directives it names. The stored `public` and
		#    `s-maxage` remain until explicitly replaced; the 304's `private`
		#    makes the selected representation unshareable:
		clock.time = 80.0
		modified = get("application/json")
		expect(modified.revalidation[:not_modified]).to be == true
		expect(modified.revalidation[:store][:accepted]).to be == false
		expect(modified.revalidation[:store][:reason]).to be == :private
		expect(modified.response.read).to be == '{"representation":"json","version":2}'
		expect(modified.response.headers.fields.select{|key, _| key == "cache-control"}).to be == [
			["cache-control", "public"],
			["cache-control", "s-maxage=10"],
			["cache-control", "max-age=0"],
			["cache-control", "private"],
		]
		
		# The entry was removed from the shared store:
		expect(store.size).to be == 0
		expect(origin.count).to be == 4
		
		# 6. The next JSON request must be fetched in full, not served from a
		#    stale copy:
		refetched = get("application/json")
		expect(refetched.cache_hit?).to be == false
		expect(refetched.lookup.status).to be == :miss
		expect(refetched.response.read).to be == '{"representation":"json","version":2}'
		expect(origin.count).to be == 5
		
		# The recorded lookups and stores describe the actual sequence:
		expect(store.lookups.map{|lookup| [lookup.status, lookup.reason]}).to be == [
			[:miss, :no_entry],
			[:variant_miss, :vary_mismatch],
			[:hit, :fresh],
			[:revalidate, :stale],
			[:revalidate, :stale],
			[:miss, :no_entry],
		]
		expect(store.stores.map{|store| [store.accepted?, store.reason]}).to be == [
			[true, :stored],
			[false, :private],
			[true, :stored],
			[false, :private],
			[true, :stored],
		]
	end
end
