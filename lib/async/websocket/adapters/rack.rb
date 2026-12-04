# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2019-2024, by Samuel Williams.

require_relative "http"
require "protocol/rack/request"
require "protocol/rack/adapter"

module Async
	module WebSocket
		module Adapters
			module Rack
				include ::Protocol::WebSocket::Headers

				# The entry label recorded on policy tickets for this adapter.
				ENTRY = "rack"

				# The Rack environment key a trusted front proxy or middleware uses to
				# attest the approved server source for the connection.
				#
				# Unlike `HTTP_*` keys (which are derived from peer-supplied headers),
				# this key is only present when server-side infrastructure sets it.
				TRUSTED_SERVER_SOURCE = "rack.server_source"

				# Default mapping of Rack environment keys to the source names the
				# policy requires.
				DEFAULT_TRUSTED_ENV = {TRUSTED_SERVER_SOURCE => "server"}.freeze

				def self.websocket?(env)
					HTTP.websocket?(
						::Protocol::Rack::Request[env]
					)
				end

				# Resolve the trusted sources the Rack entry attests for an environment.
				#
				# Only the Rack environment itself is a trusted channel here: a value
				# set by a front proxy or trusted middleware is attested, while ordinary
				# `HTTP_*` request headers supplied by the peer are never consulted.
				#
				# @parameter env [Hash] The Rack environment hash.
				# @parameter trusted_env [Hash(String, String)] Environment key to source name.
				# @returns [Hash(String, String)] The attested trusted sources, keyed by source name.
				def self.trusted_sources(env, trusted_env = DEFAULT_TRUSTED_ENV)
					trusted_env.each_with_object({}) do |(key, source), sources|
						if value = env[key]
							sources[source.to_s] = value.to_s
						end
					end
				end

				def self.open(env, trusted_env: DEFAULT_TRUSTED_ENV, policy: nil, trusted_sources: nil, **options, &block)
					request = ::Protocol::Rack::Request[env]

					if policy
						# The Rack entry is the receiving boundary, so its label wins when
						# the policy did not declare an explicit entry. The resolved
						# sources are passed through to the shared HTTP gate so the
						# upgrade and refusal logic stays in one place.
						policy = HandshakePolicy.coerce(policy)
						policy.entry ||= ENTRY

						options[:policy] = policy
						options[:trusted_sources] = trusted_sources || self.trusted_sources(env, trusted_env)
					end

					if response = HTTP.open(request, **options, &block)
						return Protocol::Rack::Adapter.make_response(env, response)
					end
				end
			end
		end
	end
end
