# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2021-2026, by Samuel Williams.
# Copyright, 2021, by Aurora Nockert.

require_relative "../connection"
require_relative "../response"
require_relative "../handshake_policy"

require "protocol/websocket/extensions"

module Async
	module WebSocket
		module Adapters
			module HTTP
				include ::Protocol::WebSocket::Headers

				# The entry label recorded on policy tickets for this adapter.
				ENTRY = "http"

				# Header fields that implement the HTTP/WebSocket handshake itself or
				# identify the authority; they are protocol machinery, not application data.
				UPGRADE_HEADERS = [
					"host",
					"connection",
					"upgrade",
					SEC_WEBSOCKET_KEY.downcase,
					SEC_WEBSOCKET_VERSION.downcase,
					SEC_WEBSOCKET_PROTOCOL.downcase,
					SEC_WEBSOCKET_ACCEPT.downcase,
					SEC_WEBSOCKET_EXTENSIONS.downcase,
				].freeze

				def self.websocket?(request)
					Array(request.protocol).any?{|e| e.casecmp?(PROTOCOL)}
				end

				# Resolve the trusted sources this entry attests for a request.
				#
				# Only the channels explicitly named by `trusted_headers` are consulted,
				# so ordinary request headers remain application data and can never
				# attest a source. In a deployment the named header is set by a trusted
				# edge/gateway after authenticating the peer; the adapter never treats
				# an arbitrary peer-supplied header as trusted.
				#
				# @parameter request [Protocol::HTTP::Request] The incoming handshake request.
				# @parameter trusted_headers [Hash(String, String)] Source name to attesting header name.
				# @returns [Hash(String, String)] The attested trusted sources, keyed by source name.
				def self.trusted_sources(request, trusted_headers = {})
					trusted_headers.each_with_object({}) do |(source, header_name), sources|
						next if header_name.nil?

						if value = request.headers[header_name.to_s]&.first
							sources[source.to_s] = value
						end
					end
				end

				# Collect request field names that are carried as application data.
				#
				# The WebSocket upgrade headers and the configured trusted attestation
				# channels are excluded; every other custom field is reported so the
				# ticket can show that business labels were present but untrusted.
				#
				# @parameter request [Protocol::HTTP::Request] The incoming handshake request.
				# @parameter trusted_headers [Hash(String, String)] The configured attestation channels.
				# @returns [Array(String)] Lower-cased, unique application field names.
				def self.application_fields(request, trusted_headers = {})
					trusted_header_names = trusted_headers.values.map {|name| name.to_s.downcase}

					request.headers.fields.map {|field| field.first.to_s.downcase}
						.reject {|name| UPGRADE_HEADERS.include?(name) || trusted_header_names.include?(name)}
						.uniq
				end

				def self.open(
					request,
					headers: [],
					protocols: [],
					handler: Connection,
					extensions: ::Protocol::WebSocket::Extensions::Server.default,
					policy: nil,
					trusted_headers: {},
					trusted_sources: nil,
					**options,
					&block
				)
					if websocket?(request)
						headers = Protocol::HTTP::Headers[headers]

						if policy
							policy = HandshakePolicy.coerce(policy)
							policy.entry ||= ENTRY

							# Explicitly attested sources (e.g. from the entry's server
							# context or the Rack environment) take precedence over the
							# header channels configured for this HTTP entry.
							attested_sources = trusted_sources || self.trusted_sources(request, trusted_headers)
							application_fields = self.application_fields(request, trusted_headers)

							ticket = policy.authorize(attested_sources, application_fields)

							if ticket.rejected?
								# The handshake never reaches the 101 upgrade; the ticket is
								# the machine-readable explanation of the refusal.
								return ::Protocol::HTTP::Response[
									403,
									{"content-type" => "application/json; charset=utf-8"},
									[ticket.to_json]
								]
							end
						end

						# Select websocket sub-protocol:
						if requested_protocol = request.headers[SEC_WEBSOCKET_PROTOCOL]
							protocol = (requested_protocol & protocols).first
						end

						if extensions and extension_headers = request.headers[SEC_WEBSOCKET_EXTENSIONS]
							extensions.accept(extension_headers) do |header|
								headers.add(SEC_WEBSOCKET_EXTENSIONS, header.join(";"))
							end
						end

						response = Response.for(request, headers, protocol: protocol, **options) do |stream|
							framer = Protocol::WebSocket::Framer.new(stream)
							connection = handler.call(framer, protocol, extensions)

							yield connection
						ensure
							connection&.close
							stream.close
						end

						# Once we get to this point, we no longer need to hold on to the request:
						request = nil

						return response
					end
				end
			end
		end
	end
end
