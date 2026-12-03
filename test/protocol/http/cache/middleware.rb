# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/cache"
require "protocol/http/request"
require "protocol/http/response"

describe Protocol::HTTP::Cache::Middleware do
	class FixedClock
		def initialize(time = 0.0)
			@time = time
		end
		
		attr_accessor :time
		
		def call
			@time
		end
	end
	
	# An origin which records the requests it receives and returns scripted responses.
	class Origin
		attr_reader :requests
		attr_accessor :handler
		
		def initialize(&handler)
			@requests = []
			@handler = handler
		end
		
		def call(request)
			@requests << request
			@handler.call(request)
		end
	end
	
	let(:clock) {FixedClock.new}
	let(:store) {Protocol::HTTP::Cache::Store.new(clock: clock)}
	
	def json_response(body: "json", etag: '"json-v1"', cache_control: ["public", "max-age=60"])
		Protocol::HTTP::Response[200, [
			["content-type", "application/json"],
			["vary", "accept"],
			["etag", etag],
			*cache_control.map{|value| ["cache-control", value]},
		], [body]]
	end
	
	def html_response(body: "html", cache_control: ["private", "max-age=60"])
		Protocol::HTTP::Response[200, [
			["content-type", "text/html"],
			["vary", "accept"],
			*cache_control.map{|value| ["cache-control", value]},
		], [body]]
	end
	
	with "two negotiated representations" do
		let(:origin) do
			Origin.new do |request|
				if request.headers["accept"].to_s == "application/json"
					json_response
				else
					html_response
				end
			end
		end
		
		let(:middleware) {subject.new(origin, store: store)}
		
		it "selects each representation by Accept and only shares the shareable one" do
			json = middleware.call_with_metadata(Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}])
			html = middleware.call_with_metadata(Protocol::HTTP::Request["GET", "/resource", {"accept" => "text/html"}])
			
			expect(json.response.read).to be == "json"
			expect(json.response_type).to be == :shared
			expect(json.reason).to be == :stored
			expect(json.entry_selection).to be == {vary: ["accept"], values: {"accept" => "application/json"}}
			
			expect(html.response.read).to be == "html"
			expect(html.response_type).to be == :private
			expect(html.reason).to be == :private
			expect(html.entry_selection).to be_nil
			
			expect(origin.requests.size).to be == 2
			expect(store.size).to be == 1
		end
		
		it "returns the shareable representation from the cache on a repeated request" do
			middleware.call_with_metadata(Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}])
			middleware.call_with_metadata(Protocol::HTTP::Request["GET", "/resource", {"accept" => "text/html"}])
			
			repeated = middleware.call_with_metadata(Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}])
			
			expect(repeated.cache_hit?).to be == true
			expect(repeated.reason).to be == :fresh
			expect(repeated.response.read).to be == "json"
			expect(repeated.response.headers["cache-control"]).to be == ["public", "max-age=60"]
			expect(origin.requests.size).to be == 2
		end
		
		it "does not turn the private representation into a shared one" do
			middleware.call_with_metadata(Protocol::HTTP::Request["GET", "/resource", {"accept" => "text/html"}])
			
			repeated = middleware.call_with_metadata(Protocol::HTTP::Request["GET", "/resource", {"accept" => "text/html"}])
			
			expect(repeated.origin?).to be == true
			expect(repeated.response.read).to be == "html"
			expect(origin.requests.size).to be == 2
		end
	end
	
	with "a normal revalidation which returns a new response" do
		let(:origin) do
			Origin.new do |request|
				if request.headers["if-none-match"].to_s == '"json-v2"'
					raise "unexpected conditional request"
				end
				
				if request.headers["if-none-match"]
					json_response(body: "json-v2", etag: '"json-v2"', cache_control: ["public", "max-age=60"])
				else
					json_response(body: "json-v1", etag: '"json-v1"', cache_control: ["public", "max-age=10"])
				end
			end
		end
		
		let(:middleware) {subject.new(origin, store: store)}
		let(:request) {Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}]}
		
		it "replaces the stored entry while preserving the Vary selection" do
			first = middleware.call_with_metadata(request)
			expect(first.response.read).to be == "json-v1"
			
			clock.time = 11.0
			second = middleware.call_with_metadata(request)
			
			expect(second.cache_hit?).to be == false
			expect(second.reason).to be == :origin_updated
			expect(second.response.read).to be == "json-v2"
			expect(second.revalidation[:not_modified]).to be == false
			
			# The conditional request carried the stored validator, and the full response replaced the entry:
			expect(origin.requests.last.headers["if-none-match"].to_s).to be == '"json-v1"'
			expect(store.lookup(request).entry.headers["etag"]).to be == '"json-v2"'
			
			third = middleware.call_with_metadata(request)
			expect(third.cache_hit?).to be == true
			expect(third.response.read).to be == "json-v2"
			expect(origin.requests.size).to be == 2
		end
	end
	
	with "a 304 which changes the shared policy" do
		let(:origin) do
			Origin.new do |request|
				next json_response(body: "json-v2", etag: '"json-v2"') unless request.headers["if-none-match"]
				
				Protocol::HTTP::Response[304, [
					["cache-control", "max-age=0"],
					["cache-control", "private"],
					["etag", '"json-v2"'],
				], nil]
			end
		end
		
		let(:middleware) {subject.new(origin, store: store)}
		let(:request) {Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}]}
		
		it "updates only the named directives and removes the entry from shared storage" do
			middleware.call_with_metadata(request)
			clock.time = 70.0
			
			result = middleware.call_with_metadata(request)
			
			# The client still receives the stored representation with the updated metadata:
			expect(result.response.status).to be == 200
			expect(result.response.read).to be == "json-v2"
			expect(result.response.headers.fields.select{|key, _value| key == "cache-control"}).to be == [
				["cache-control", "public"],
				["cache-control", "max-age=0"],
				["cache-control", "private"],
			]
			expect(result.response.headers["etag"]).to be == '"json-v2"'
			
			# The 304 was the only origin request, and the entry is no longer shared:
			expect(origin.requests.size).to be == 2
			expect(result.revalidation[:not_modified]).to be == true
			expect(result.revalidation[:store][:accepted]).to be == false
			expect(result.revalidation[:store][:reason]).to be == :private
			expect(result.response_type).to be == :private
			expect(store.size).to be == 0
			
			# The next request must go to the origin because no shared representation remains:
			following = middleware.call_with_metadata(request)
			expect(following.cache_hit?).to be == false
			expect(following.response.read).to be == "json-v2"
			expect(origin.requests.size).to be == 3
		end
	end
	
	with "a 304 which only extends the lifetime" do
		let(:origin) do
			Origin.new do |request|
				if request.headers["if-none-match"]
					Protocol::HTTP::Response[304, [["cache-control", "s-maxage=120"]], nil]
				else
					json_response(cache_control: ["public", "max-age=10", "s-maxage=10"])
				end
			end
		end
		
		let(:middleware) {subject.new(origin, store: store)}
		let(:request) {Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}]}
		
		it "keeps the representation shareable and fresh" do
			middleware.call_with_metadata(request)
			clock.time = 11.0
			
			revalidated = middleware.call_with_metadata(request)
			expect(revalidated.cache_hit?).to be == false
			expect(revalidated.reason).to be == :revalidated
			expect(revalidated.response.read).to be == "json"
			expect(revalidated.revalidation[:store][:accepted]).to be == true
			
			hit = middleware.call_with_metadata(request)
			expect(hit.cache_hit?).to be == true
			expect(store.entries_for("GET  /resource").first.policy.s_maxage).to be == 120
			expect(origin.requests.size).to be == 2
		end
	end
	
	with "a changed representation and an unchanged sibling" do
		let(:origin) do
			Origin.new do |request|
				if request.headers["accept"].to_s == "application/json"
					if request.headers["if-none-match"]
						Protocol::HTTP::Response[304, [["cache-control", "private"], ["etag", '"json-v2"']], nil]
					else
						json_response(body: "json-v1", etag: '"json-v1"')
					end
				else
					html_response(cache_control: ["public", "max-age=120"])
				end
			end
		end
		
		let(:middleware) {subject.new(origin, store: store)}
		
		it "keeps the other representation usable" do
			json = Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}]
			html = Protocol::HTTP::Request["GET", "/resource", {"accept" => "text/html"}]
			
			middleware.call_with_metadata(json)
			middleware.call_with_metadata(html)
			
			clock.time = 70.0
			json_result = middleware.call_with_metadata(json)
			expect(json_result.revalidation[:store][:reason]).to be == :private
			
			# The HTML representation was unaffected by the JSON 304:
			html_result = middleware.call_with_metadata(html)
			expect(html_result.cache_hit?).to be == true
			expect(html_result.response.read).to be == "html"
			
			# And the JSON representation must now be fetched from the origin in full:
			json_following = middleware.call_with_metadata(json)
			expect(json_following.cache_hit?).to be == false
			expect(json_following.response.read).to be == "json-v1"
		end
	end
	
	with "a full update which makes one representation private" do
		let(:origin) do
			Origin.new do |request|
				if request.headers["accept"].to_s == "application/json"
					if request.headers["if-none-match"]
						json_response(body: "json-v2", etag: '"json-v2"', cache_control: ["private", "max-age=60"])
					else
						json_response(body: "json-v1", etag: '"json-v1"')
					end
				else
					html_response(cache_control: ["public", "max-age=120"])
				end
			end
		end
		
		let(:middleware) {subject.new(origin, store: store)}
		
		it "retires only the changed representation" do
			json = Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}]
			html = Protocol::HTTP::Request["GET", "/resource", {"accept" => "text/html"}]
			
			middleware.call_with_metadata(json)
			middleware.call_with_metadata(html)
			
			clock.time = 70.0
			updated = middleware.call_with_metadata(json)
			
			expect(updated.reason).to be == :origin_updated
			expect(updated.response_type).to be == :private
			expect(updated.response.read).to be == "json-v2"
			expect(store.entries_for("GET  /resource").map(&:selection)).to be == [
				{vary: ["accept"], values: {"accept" => "text/html"}},
			]
			
			hit = middleware.call_with_metadata(html)
			expect(hit.cache_hit?).to be == true
			expect(hit.response.read).to be == "html"
		end
	end
	
	with "request types which bypass shared storage" do
		let(:origin) {Origin.new{|request| json_response}}
		let(:middleware) {subject.new(origin, store: store)}
		
		it "does not cache a request carrying authorization" do
			request = Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json", "authorization" => "Bearer token"}]
			result = middleware.call_with_metadata(request)
			
			expect(result.reason).to be == :bypass
			expect(result.response.read).to be == "json"
			expect(store.size).to be == 0
		end
		
		it "revalidates rather than bypasses for a no-cache request" do
			cached = Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json"}]
			middleware.call_with_metadata(cached)
			
			request = Protocol::HTTP::Request["GET", "/resource", {"accept" => "application/json", "cache-control" => "no-cache"}]
			result = middleware.call_with_metadata(request)
			
			expect(result.cache_hit?).to be == false
			expect(result.reason).to be == :origin_updated
			expect(result.response.read).to be == "json"
			expect(origin.requests.size).to be == 2
			expect(origin.requests.last.headers["if-none-match"].to_s).to be == '"json-v1"'
		end
	end
end
