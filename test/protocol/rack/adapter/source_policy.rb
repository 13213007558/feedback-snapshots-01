# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/peer"
require "protocol/rack/adapter"
require "protocol/rack/source_policy"

describe Protocol::Rack::SourcePolicy do
	def peer_for(ip_address)
		Protocol::HTTP::Peer.new(Addrinfo.ip(ip_address))
	end

	def in_memory_request(peer_ip: nil, source_header: nil, path: "/internal/operations")
		headers = Protocol::HTTP::Headers.new
		headers["x-internal-source"] = source_header if source_header

		request = Protocol::HTTP::Request.new(
			"http", "internal.example", "POST", path, "HTTP/1.1", headers, nil
		)

		if peer_ip
			peer = peer_for(peer_ip)
			request.define_singleton_method(:peer) {peer}
		end

		return request
	end

	with "source registration matching" do
		it "matches an exact IPv4 literal" do
			policy = subject.new(sources: ["127.0.0.1"])

			expect(policy.observe(in_memory_request(peer_ip: "127.0.0.1")).registered?).to be == true
			expect(policy.observe(in_memory_request(peer_ip: "127.0.0.2")).registered?).to be == false
		end

		it "matches CIDR ranges" do
			policy = subject.new(sources: ["10.0.0.0/8"])

			expect(policy.observe(in_memory_request(peer_ip: "10.20.30.40")).registered?).to be == true
			expect(policy.observe(in_memory_request(peer_ip: "11.0.0.1")).registered?).to be == false
		end

		it "matches IPv6 loopback and provides local loopback registration" do
			policy = subject.local

			expect(policy.observe(in_memory_request(peer_ip: "::1")).registered?).to be == true
			expect(policy.observe(in_memory_request(peer_ip: "127.0.0.1")).registered?).to be == true
			expect(policy.observe(in_memory_request(peer_ip: "203.0.113.9")).registered?).to be == false
		end

		it "accepts Addrinfo, Peer and callable declarations" do
			addrinfo_policy = subject.new(sources: [Addrinfo.ip("192.168.1.10")])
			expect(addrinfo_policy.observe(in_memory_request(peer_ip: "192.168.1.10")).registered?).to be == true

			peer_policy = subject.new(sources: [peer_for("172.16.0.8")])
			expect(peer_policy.observe(in_memory_request(peer_ip: "172.16.0.8")).registered?).to be == true

			callable_policy = subject.new(sources: [->(peer) {peer&.ip_address == "127.0.0.1"}])
			expect(callable_policy.observe(in_memory_request(peer_ip: "127.0.0.1")).registered?).to be == true
		end

		it "does not register a request without a server peer" do
			policy = subject.new(sources: ["127.0.0.1"])
			observation = policy.observe(in_memory_request(source_header: "127.0.0.1"))

			expect(observation.origin).to be == Protocol::Rack::Source::ORIGIN_NONE
			expect(observation.registered?).to be == false
		end
	end

	with "#apply" do
		it "records the source provenance and authorization grant in env" do
			policy = subject.new(sources: ["127.0.0.1"])
			env = {}

			source = policy.apply(in_memory_request(peer_ip: "127.0.0.1"), env)

			expect(source).to be_a(Protocol::Rack::Source)
			expect(env[Protocol::Rack::RACK_SOURCE]).to be == source
			expect(env[Protocol::Rack::RACK_AUTHORIZATION]).to be_a(Protocol::Rack::Authorization)
			expect(env[Protocol::Rack::RACK_AUTHORIZATION].granted?).to be == true
			expect(env[Protocol::Rack::RACK_AUTHORIZATION].value).to be == "127.0.0.1"
			expect(env[Protocol::Rack::RACK_AUTHORIZATION_SOURCE]).to be == "registered_connection"
		end

		it "marks an unregistered peer without granting authorization" do
			policy = subject.new(sources: ["127.0.0.1"])
			env = {}

			policy.apply(in_memory_request(peer_ip: "203.0.113.9"), env)

			expect(env.key?(Protocol::Rack::RACK_AUTHORIZATION)).to be == false
			expect(env[Protocol::Rack::RACK_AUTHORIZATION_SOURCE]).to be == "connection"
			expect(env[Protocol::Rack::RACK_SOURCE].registered?).to be == false
		end
	end

	with "the two in-memory requests with the same display value" do
		let(:operations) {Array.new}
		let(:seen_envs) {Array.new}
		let(:policy) {Protocol::Rack::SourcePolicy.new(sources: ["127.0.0.1"])}
		let(:app) do
			lambda do |env|
				seen_envs << env
				display_value = env["HTTP_X_INTERNAL_SOURCE"]
				grant = env[Protocol::Rack::RACK_AUTHORIZATION]

				if grant&.granted?
					operations << env["PATH_INFO"]
					[
						200,
						{"content-type" => "text/plain"},
						["internal operation performed for display=#{display_value}; " \
							"source=#{env[Protocol::Rack::RACK_AUTHORIZATION_SOURCE]}; " \
							"remote=#{env[Protocol::Rack::CGI::REMOTE_ADDR]}"]
					]
				else
					[
						403,
						{"content-type" => "text/plain"},
						["restricted operation denied for display=#{display_value}; " \
							"source=#{env[Protocol::Rack::RACK_AUTHORIZATION_SOURCE]}; " \
							"remote=#{env[Protocol::Rack::CGI::REMOTE_ADDR].inspect}"]
					]
				end
			end
		end
		let(:adapter) {Protocol::Rack::Adapter.new(app, source_policy: policy)}

		it "runs the restricted operation only for the request with a registered connection source" do
			# Both requests carry the same ordinary business field with the same display value.
			registered_request = in_memory_request(peer_ip: "127.0.0.1", source_header: "127.0.0.1")
			spoofed_request = in_memory_request(peer_ip: nil, source_header: "127.0.0.1")
			foreign_peer_request = in_memory_request(peer_ip: "203.0.113.9", source_header: "127.0.0.1")

			registered_response = adapter.call(registered_request)
			spoofed_response = adapter.call(spoofed_request)
			foreign_response = adapter.call(foreign_peer_request)

			# The real restricted side effect happens exactly once.
			expect(operations).to be == ["/internal/operations"]

			expect(registered_response.status).to be == 200
			expect(registered_response.read).to be(:include?, "internal operation performed")
			expect(spoofed_response.status).to be == 403
			expect(spoofed_response.read).to be(:include?, "restricted operation denied")
			expect(foreign_response.status).to be == 403

			registered_env, spoofed_env, foreign_env = seen_envs

			# The application really sees the standard env values...
			expect(registered_env[Protocol::Rack::CGI::REMOTE_ADDR]).to be == "127.0.0.1"
			expect(spoofed_env[Protocol::Rack::CGI::REMOTE_ADDR]).to be_nil
			expect(foreign_env[Protocol::Rack::CGI::REMOTE_ADDR]).to be == "203.0.113.9"

			# ...and the same client-supplied business display field on every request.
			[registered_env, spoofed_env, foreign_env].each do |env|
				expect(env["HTTP_X_INTERNAL_SOURCE"]).to be == "127.0.0.1"
			end

			# Only the registered connection carries the verifiable grant provenance.
			expect(registered_env[Protocol::Rack::RACK_AUTHORIZATION].granted?).to be == true
			expect(registered_env[Protocol::Rack::RACK_AUTHORIZATION_SOURCE]).to be == "registered_connection"
			expect(registered_env[Protocol::Rack::RACK_SOURCE].registration.description).to be == "127.0.0.1"

			expect(spoofed_env.key?(Protocol::Rack::RACK_AUTHORIZATION)).to be == false
			expect(spoofed_env[Protocol::Rack::RACK_AUTHORIZATION_SOURCE]).to be == "none"
			expect(spoofed_env[Protocol::Rack::RACK_SOURCE].registered?).to be == false

			expect(foreign_env.key?(Protocol::Rack::RACK_AUTHORIZATION)).to be == false
			expect(foreign_env[Protocol::Rack::RACK_AUTHORIZATION_SOURCE]).to be == "connection"
			expect(foreign_env[Protocol::Rack::RACK_SOURCE].registered?).to be == false
		end
	end

	with "the default entry without a source policy" do
		it "continues to provide the standard environment without provenance keys" do
			seen_envs = Array.new
			app = lambda do |env|
				seen_envs << env
				[200, {"content-type" => "text/plain"}, ["Hello World!"]]
			end

			adapter = Protocol::Rack::Adapter.new(app)
			request = in_memory_request(peer_ip: "127.0.0.1", source_header: "127.0.0.1")

			response = adapter.call(request)

			expect(response.status).to be == 200
			expect(response.read).to be == "Hello World!"

			env = seen_envs.first
			expect(env[Protocol::Rack::CGI::REMOTE_ADDR]).to be == "127.0.0.1"
			expect(env.key?(Protocol::Rack::RACK_SOURCE)).to be == false
			expect(env.key?(Protocol::Rack::RACK_AUTHORIZATION)).to be == false
			expect(env.key?(Protocol::Rack::RACK_AUTHORIZATION_SOURCE)).to be == false
			expect(env["HTTP_X_INTERNAL_SOURCE"]).to be == "127.0.0.1"
		end

		it "accepts the policy option on a version-specific adapter directly" do
			policy = Protocol::Rack::SourcePolicy.new(sources: ["127.0.0.1"])
			app = ->(env) {[200, {}, [env[Protocol::Rack::RACK_AUTHORIZATION]&.granted? ? "granted" : "denied"]]}
			adapter = Protocol::Rack::Adapter::IMPLEMENTATION.new(app, source_policy: policy)

			response = adapter.call(in_memory_request(peer_ip: "127.0.0.1"))

			expect(response.status).to be == 200
			expect(response.read).to be == "granted"
		end
	end
end
