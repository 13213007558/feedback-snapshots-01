# frozen_string_literal: true

# Independent acceptance check for the opt-in Rack source policy.
#
# It reproduces the task's two in-memory requests with the same displayed
# source value. Only one of them carries a server-observed connection peer
# that is present in the locally registered source registry. The check then
# verifies the env actually seen by the Rack application and the restricted
# operation that actually runs, plus the unchanged default entry point.
#
# Run from the repository root with the locked development environment:
#
#   sh .feedback/ruby-env.sh ruby examples/source_policy/verify.rb
#
# It exits non-zero if any acceptance condition fails.

require_relative "../../lib/protocol/rack"
require "protocol/http/peer"
require "socket"

include Protocol::Rack

DISPLAY_VALUE = "127.0.0.1"

# The restricted internal operation. In a real application this would perform
# the privileged action; here we record every actual invocation.
restricted_operations = []

# The env hashes the application actually receives.
observed_envs = []

# A small Rack application with a few internal-only routes. It keeps reading
# the standard Rack env; the source-policy grant only adds verifiable provenance.
internal_app = lambda do |env|
	observed_envs << env

	display_source = env["HTTP_X_INTERNAL_SOURCE"]
	authorization = env[RACK_AUTHORIZATION]

	if authorization&.granted?
		restricted_operations << env["PATH_INFO"]
		[
			200,
			{"content-type" => "text/plain"},
			[
				"INTERNAL OPERATION PERFORMED\n",
				"display_source=#{display_source}\n",
				"remote_addr=#{env[CGI::REMOTE_ADDR]}\n",
				"authorization_source=#{env[RACK_AUTHORIZATION_SOURCE]}\n",
				"registered=#{env[RACK_SOURCE].registered?}\n",
				"grant_value=#{authorization.value}\n"
			]
		]
	else
		[
			403,
			{"content-type" => "text/plain"},
			[
				"INTERNAL OPERATION DENIED\n",
				"display_source=#{display_source}\n",
				"remote_addr=#{env[CGI::REMOTE_ADDR].inspect}\n",
				"authorization_source=#{env[RACK_AUTHORIZATION_SOURCE].inspect}\n",
				"grant_present=#{!authorization.nil?}\n"
			]
		]
	end
end

# The adapter option: an optional source declaration with a locally registered
# connection source. Without this option the adapter behaves exactly as before.
policy = SourcePolicy.new(sources: [DISPLAY_VALUE])
adapter = Adapter.new(internal_app, source_policy: policy)

def build_memory_request(peer_ip)
	# The ordinary business field that carries the same display value on every
	# request. It is client-supplied request data and must never authorize by itself.
	headers = Protocol::HTTP::Headers[
		"x-internal-source" => "127.0.0.1"
	]

	request = Protocol::HTTP::Request.new(
		"http", "internal.example", "POST",
		"/internal/operations?source=127.0.0.1",
		"HTTP/1.1", headers, nil
	)

	if peer_ip
		# Simulate the server-provided connection property without opening a socket:
		# a real server (e.g. Async HTTP) attaches a Protocol::HTTP::Peer here.
		peer = Protocol::HTTP::Peer.new(Addrinfo.ip(peer_ip))
		request.define_singleton_method(:peer) {peer}
	end

	request
end

def report(name, response, env)
	puts "=" * 72
	puts "REQUEST: #{name}"
	puts "- request business display field HTTP_X_INTERNAL_SOURCE = #{env["HTTP_X_INTERNAL_SOURCE"].inspect}"
	puts "- query string                                          = #{env[CGI::QUERY_STRING].inspect}"
	puts "- standard server value REMOTE_ADDR                    = #{env[CGI::REMOTE_ADDR].inspect}"
	puts "- provenance env[protocol.rack.source]                  = #{env[RACK_SOURCE]&.to_h.inspect}"
	puts "- marker env[protocol.rack.authorization.source]        = #{env[RACK_AUTHORIZATION_SOURCE].inspect}"
	puts "- grant env[protocol.rack.authorization]               = #{env[RACK_AUTHORIZATION]&.to_h.inspect}"
	puts "- response status                                       = #{response.status}"
	puts "- response body:\n#{response.read}"
end

# Request one: same display value, and a genuine locally registered connection source.
registered_request = build_memory_request("127.0.0.1")
registered_response = adapter.call(registered_request)
registered_env = observed_envs.last
report("registered local peer (127.0.0.1)", registered_response, registered_env)

# Request two: identical display value from the ordinary business field, but the
# in-memory request has no server connection peer at all.
spoofed_request = build_memory_request(nil)
spoofed_response = adapter.call(spoofed_request)
spoofed_env = observed_envs.last
report("same business value, no server peer", spoofed_response, spoofed_env)

# Control: same display value, but the real peer is not in the local registry.
foreign_request = build_memory_request("203.0.113.9")
foreign_response = adapter.call(foreign_request)
foreign_env = observed_envs.last
report("same business value, unregistered peer (203.0.113.9)", foreign_response, foreign_env)

# The policy is opt-in: the normal entry point without a source declaration must
# keep working and must not introduce the new env keys.
default_seen = []
default_app = lambda do |env|
	default_seen << env
	[200, {"content-type" => "text/plain"}, ["normal entry ok: #{env[CGI::PATH_INFO]}"]]
end
default_adapter = Adapter.new(default_app)
default_response = default_adapter.call(build_memory_request("127.0.0.1"))
default_body = default_response.read
default_env = default_seen.last
puts "=" * 72
puts "DEFAULT ENTRY (policy disabled)"
puts "- response status = #{default_response.status}"
puts "- response body   = #{default_body.inspect}"
puts "- new source keys present = " \
	"#{[RACK_SOURCE, RACK_AUTHORIZATION, RACK_AUTHORIZATION_SOURCE].any? {|key| default_env.key?(key)}}"

# --- Acceptance assertions ---------------------------------------------------
failures = []

def check(failures, description, condition)
	if condition
		puts "PASS: #{description}"
	else
		puts "FAIL: #{description}"
		failures << description
	end
end

check(failures, "the two memory requests expose the same business display value",
	registered_env["HTTP_X_INTERNAL_SOURCE"] == DISPLAY_VALUE &&
		spoofed_env["HTTP_X_INTERNAL_SOURCE"] == DISPLAY_VALUE &&
		foreign_env["HTTP_X_INTERNAL_SOURCE"] == DISPLAY_VALUE)

check(failures, "only the registered-source request is authorized",
	registered_response.status == 200 &&
		spoofed_response.status == 403 &&
		foreign_response.status == 403)

check(failures, "the restricted operation actually runs exactly once",
	restricted_operations == ["/internal/operations"])

check(failures, "the application-visible env attests the registered connection provenance",
	registered_env[CGI::REMOTE_ADDR] == DISPLAY_VALUE &&
		registered_env[RACK_AUTHORIZATION_SOURCE] == SourcePolicy::SOURCE_REGISTERED_CONNECTION &&
		registered_env[RACK_AUTHORIZATION]&.granted? == true &&
		registered_env[RACK_SOURCE]&.registered? == true &&
		registered_env[RACK_SOURCE]&.address == DISPLAY_VALUE)

check(failures, "the spoofed same-name business field yields no grant or provenance registration",
	spoofed_env[CGI::REMOTE_ADDR].nil? &&
		spoofed_env.key?(RACK_AUTHORIZATION) == false &&
		spoofed_env[RACK_AUTHORIZATION_SOURCE] == SourcePolicy::SOURCE_UNAVAILABLE &&
		spoofed_env[RACK_SOURCE]&.registered? == false)

check(failures, "an unregistered real peer is observed but not authorized",
	foreign_env[CGI::REMOTE_ADDR] == "203.0.113.9" &&
		foreign_env.key?(RACK_AUTHORIZATION) == false &&
		foreign_env[RACK_AUTHORIZATION_SOURCE] == SourcePolicy::SOURCE_CONNECTION &&
		foreign_env[RACK_SOURCE]&.registered? == false)

check(failures, "the default entry without the policy remains usable and env-compatible",
	default_response.status == 200 &&
		default_body == "normal entry ok: /internal/operations" &&
		default_env[CGI::REMOTE_ADDR] == DISPLAY_VALUE &&
		[RACK_SOURCE, RACK_AUTHORIZATION, RACK_AUTHORIZATION_SOURCE].none? {|key| default_env.key?(key)})

puts "=" * 72
if failures.empty?
	puts "ACCEPTANCE PASSED (#{restricted_operations.size} restricted operation recorded)"
	exit 0
else
	puts "ACCEPTANCE FAILED: #{failures.size} check(s):"
	failures.each {|description| puts " - #{description}"}
	exit 1
end
