# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

# This example shows a shared cache handling two negotiated representations for
# the same URI, a normal origin update, and a 304 which changes the cache policy
# of only one representation.
#
# Run with:
#
#   ruby examples/cache/shared_cache.rb

require "protocol/http"

include Protocol::HTTP

class Clock
	attr_accessor :time
	
	def initialize
		@time = 0.0
	end
	
	def call
		@time
	end
end

class Origin
	attr_reader :requests
	attr_accessor :version, :mode
	
	def initialize
		@requests = []
		@version = 1
		@mode = :normal
	end
	
	def call(request)
		@requests << request
		
		accept = request.headers["accept"].to_s
		conditional = request.headers["if-none-match"]
		
		if @mode == :not_modified && conditional
			return Response[304, [
				["cache-control", "max-age=0"],
				["cache-control", "private"],
				["etag", %Q{"json-v#{@version}"}],
			], nil]
		end
		
		if accept == "application/json"
			Response[200, [
				["content-type", "application/json"],
				["vary", "accept"],
				["cache-control", "public"],
				["cache-control", "max-age=60"],
				["etag", '"json-v#{@version}"'],
			], ["{\"representation\":\"json\",\"version\":#{@version}}"]]
		else
			Response[200, [
				["content-type", "text/html"],
				["vary", "accept"],
				["cache-control", "private"],
				["cache-control", "max-age=60"],
			], ["<html>private representation</html>"]]
		end
	end
end

clock = Clock.new
store = Cache::Store.new(clock: clock)
origin = Origin.new
cache = Cache::Middleware.new(origin, store: store)

def request(accept)
	Request["GET", "/resource", {"accept" => accept}]
end

json = request("application/json")
html = request("text/html")

puts "1. Prime the JSON representation"
result = cache.call_with_metadata(json)
puts "   status=#{result.response.status} body=#{result.response.read.inspect}"
puts "   #{result.to_h.inspect}"

puts "\n2. Request the HTML representation"
result = cache.call_with_metadata(html)
puts "   status=#{result.response.status} body=#{result.response.read.inspect}"
puts "   #{result.to_h.inspect}"

puts "\n3. Repeat the JSON request: served from the shared cache"
result = cache.call_with_metadata(json)
puts "   cache_hit=#{result.cache_hit?} body=#{result.response.read.inspect}"

puts "\n4. A normal origin update for JSON"
origin.version = 2
clock.time = 70.0
result = cache.call_with_metadata(json)
puts "   status=#{result.response.status} body=#{result.response.read.inspect}"
puts "   #{result.to_h.inspect}"

puts "\n5. A 304 which makes only JSON private"
origin.mode = :not_modified
clock.time = 140.0
result = cache.call_with_metadata(json)
puts "   status=#{result.response.status} body=#{result.response.read.inspect}"
puts "   cache-control=#{result.response.headers.fields.select{|key, _| key == "cache-control"}.inspect}"
puts "   #{result.to_h.inspect}"

puts "\n6. The HTML representation remains available"
result = cache.call_with_metadata(html)
puts "   cache_hit=#{result.cache_hit?} body=#{result.response.read.inspect}"

puts "\nOrigin requests: #{origin.requests.size}"
store.lookups.each_with_index do |lookup, index|
	puts "  lookup #{index}: #{lookup.to_h.inspect}"
end
store.stores.each_with_index do |store, index|
	puts "  store  #{index}: #{store.to_h.inspect}"
end
