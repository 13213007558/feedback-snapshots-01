# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "json"

require "async"
require "async/http/mock/endpoint"
require "protocol/http/middleware/builder"
require "protocol/rack/adapter"

require "async/websocket/client"
require "async/websocket/server"
require "async/websocket/adapters/http"
require "async/websocket/adapters/rack"
require "async/websocket/handshake_policy"

# Drives an app through an in-memory endpoint: connections are socket pairs, so
# the full HTTP/1 upgrade and WebSocket framing run without binding a port.
ECHO_SERVICE = proc do |connection|
	while message = connection.read
		connection.write(message)
		connection.flush
	end
end

TRUSTED_HEADER = "x-server-source"

BUSINESS_HEADERS = {
	"x-business-field" => "tenant-42",
	"x-source" => "edge-gateway-7",
}.freeze

def with_memory_entry(app)
	Sync do
		endpoint = Async::HTTP::Mock::Endpoint.new(Async::HTTP::Protocol::HTTP1)
		server_task = Async(transient: true) do
			endpoint.run {|request| app.call(request)}
		end

		begin
			yield endpoint
		ensure
			server_task.stop
		end
	end
end

def connect_to_entry(endpoint, headers:, protocols: nil)
	options = {headers: headers}
	options[:protocols] = protocols if protocols

	Async::WebSocket::Client.open(endpoint) do |client|
		connection = client.connect(endpoint.authority, "/socket", **options)
		protocol = connection.protocol

		connection.send_text("ping")
		reply = connection.read
		connection.close

		return {upgraded: true, reply: reply&.to_str, protocol: protocol}
	end
rescue Async::WebSocket::ConnectionError => error
	{upgraded: false, response: error.response}
end

describe Async::WebSocket::HandshakePolicy do
	with "HTTP adapter integration" do
		let(:policy) {Async::WebSocket::HandshakePolicy.new(["server"], entry: Async::WebSocket::Adapters::HTTP::ENTRY)}

		let(:app) do
			Protocol::HTTP::Middleware.for do |request|
				Async::WebSocket::Adapters::HTTP.open(
					request,
					policy: policy,
					trusted_headers: {"server" => TRUSTED_HEADER},
					protocols: ["ws"],
					&ECHO_SERVICE
				) or Protocol::HTTP::Response[404, {}, []]
			end
		end

		it "completes a real upgrade when the trusted source channel attests it" do
			with_memory_entry(app) do |endpoint|
				result = connect_to_entry(endpoint, headers: BUSINESS_HEADERS.merge(TRUSTED_HEADER => "edge-gateway-7"))

				expect(result[:upgraded]).to be == true
				expect(result[:reply]).to be == "ping"
			end
		end

		it "refuses the upgrade and explains the missing trusted source in a ticket" do
			with_memory_entry(app) do |endpoint|
				result = connect_to_entry(endpoint, headers: BUSINESS_HEADERS)

				expect(result[:upgraded]).to be == false
				expect(result[:response].status).to be == 403

				ticket = JSON.parse(result[:response].body.read)
				expect(ticket["approved"]).to be == false
				expect(ticket["entry"]).to be == "http"
				expect(ticket["missing_sources"]).to be == ["server"]
				expect(ticket["trusted_sources"]).to be == {}
				expect(ticket["application_fields"]).to be(:include?, "x-business-field")
				expect(ticket["application_fields"]).to be(:include?, "x-source")
				expect(ticket["reason"]).to be =~ /server/
			end
		end

		it "does not treat a same-named ordinary header as a trusted source" do
			with_memory_entry(app) do |endpoint|
				result = connect_to_entry(endpoint, headers: BUSINESS_HEADERS.merge("server" => "spoofed-by-peer"))

				expect(result[:upgraded]).to be == false

				ticket = JSON.parse(result[:response].body.read)
				expect(ticket["trusted_sources"]).to be == {}
				expect(ticket["application_fields"]).to be(:include?, "server")
			end
		end

		it "accepts sources explicitly attested by the entry server context" do
			attested_app = Protocol::HTTP::Middleware.for do |request|
				Async::WebSocket::Adapters::HTTP.open(
					request,
					policy: Async::WebSocket::HandshakePolicy.new(["server"], entry: "http"),
					trusted_sources: {"server" => "test-gateway-approved-7"},
					protocols: ["ws"],
					&ECHO_SERVICE
				) or Protocol::HTTP::Response[404, {}, []]
			end

			with_memory_entry(attested_app) do |endpoint|
				result = connect_to_entry(endpoint, headers: BUSINESS_HEADERS, protocols: ["ws"])

				expect(result[:upgraded]).to be == true
				expect(result[:protocol]).to be == "ws"
				expect(result[:reply]).to be == "ping"
			end
		end
	end

	with "Rack adapter integration" do
		let(:policy) {Async::WebSocket::HandshakePolicy.new(["server"], entry: Async::WebSocket::Adapters::Rack::ENTRY)}

		let(:rack_app) do
			proc do |env|
				Async::WebSocket::Adapters::Rack.open(
					env,
					policy: policy,
					protocols: ["ws"],
					&ECHO_SERVICE
				) or [200, {}, ["Hello World"]]
			end
		end

		let(:app) {Protocol::Rack::Adapter.new(rack_app)}

		it "does not trust source values supplied as ordinary HTTP headers" do
			with_memory_entry(app) do |endpoint|
				result = connect_to_entry(endpoint, headers: BUSINESS_HEADERS.merge(TRUSTED_HEADER => "edge-gateway-7"))

				expect(result[:upgraded]).to be == false
				expect(result[:response].status).to be == 403

				ticket = JSON.parse(result[:response].body.read)
				expect(ticket["entry"]).to be == "rack"
				expect(ticket["missing_sources"]).to be == ["server"]
				expect(ticket["trusted_sources"]).to be == {}
				expect(ticket["application_fields"]).to be(:include?, TRUSTED_HEADER)
			end
		end

		it "completes a real upgrade when a trusted proxy attests the Rack environment" do
			attested_rack_app = proc do |env|
				env[Async::WebSocket::Adapters::Rack::TRUSTED_SERVER_SOURCE] = "edge-gateway-7"

				Async::WebSocket::Adapters::Rack.open(
					env,
					policy: policy,
					protocols: ["ws"],
					&ECHO_SERVICE
				) or [200, {}, ["Hello World"]]
			end

			with_memory_entry(Protocol::Rack::Adapter.new(attested_rack_app)) do |endpoint|
				result = connect_to_entry(endpoint, headers: BUSINESS_HEADERS)

				expect(result[:upgraded]).to be == true
				expect(result[:reply]).to be == "ping"
			end
		end
	end

	with "default behavior without a policy" do
		let(:app) do
			Protocol::HTTP::Middleware.for do |request|
				Async::WebSocket::Adapters::HTTP.open(request, protocols: ["ws"], &ECHO_SERVICE) or
					Protocol::HTTP::Response[404, {}, []]
			end
		end

		it "keeps the default HTTP entry and protocol negotiation working" do
			with_memory_entry(app) do |endpoint|
				result = connect_to_entry(endpoint, headers: BUSINESS_HEADERS, protocols: ["ws"])

				expect(result[:upgraded]).to be == true
				expect(result[:protocol]).to be == "ws"
				expect(result[:reply]).to be == "ping"
			end
		end

		it "keeps the default Rack entry working" do
			rack_app = proc do |env|
				Async::WebSocket::Adapters::Rack.open(env, protocols: ["ws"], &ECHO_SERVICE) or
					[200, {}, ["Hello World"]]
			end

			with_memory_entry(Protocol::Rack::Adapter.new(rack_app)) do |endpoint|
				result = connect_to_entry(endpoint, headers: BUSINESS_HEADERS)

				expect(result[:upgraded]).to be == true
				expect(result[:reply]).to be == "ping"
			end
		end
	end
end
