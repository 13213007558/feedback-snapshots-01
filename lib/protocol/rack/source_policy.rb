# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "ipaddr"

require_relative "constants"

module Protocol
	module Rack
		# A provenance record describing the server-provided connection source
		# that produced an authorization attribute for the current request.
		#
		# Instances are stored in the Rack environment under {RACK_SOURCE} by an
		# opt-in {SourcePolicy}. They are derived exclusively from the request's
		# server-observed peer and never from request headers, parameters or body,
		# so a same-named business field supplied by the client cannot forge them.
		class Source
			# The source was observed on a server connection peer.
			ORIGIN_CONNECTION = "connection"

			# No server connection peer is available (e.g. a synthetic in-memory request).
			ORIGIN_NONE = "none"

			# @parameter origin [String] One of {ORIGIN_CONNECTION} or {ORIGIN_NONE}.
			# @parameter address [String | Nil] The canonical peer IP address, if available.
			# @parameter registered [Boolean] Whether the observed source matches a registered declaration.
			# @parameter registration [SourcePolicy::Declaration | Nil] The matched declaration, if any.
			def initialize(origin:, address: nil, registered: false, registration: nil)
				@origin = origin
				@address = address
				@registered = registered
				@registration = registration
			end

			attr_reader :origin, :address, :registration

			def registered?
				@registered
			end

			def connection?
				@origin == ORIGIN_CONNECTION
			end

			# The display value of the source, e.g. the observed peer IP address.
			def display_value
				@address
			end

			def to_h
				{
					origin: @origin,
					address: @address,
					registered: @registered,
					registration: @registration&.description
				}
			end
		end

		# The authorization grant written to the Rack environment under
		# {RACK_AUTHORIZATION} when a {SourcePolicy} recognizes the request peer as
		# a registered local connection source.
		class Authorization
			# @parameter source [Source] The provenance record backing this grant.
			# @parameter value [String | Nil] The authorization attribute value (defaults to the source address).
			def initialize(source:, value: nil)
				@source = source
				@value = value || source.display_value
			end

			attr_reader :source, :value

			# Whether this grant is backed by a registered connection source.
			def granted?
				@source.registered?
			end

			alias trusted? granted?

			def to_h
				{
					granted: granted?,
					value: @value,
					source: @source.to_h
				}
			end
		end

		# An opt-in source declaration for the Rack adapter.
		#
		# The policy holds a registry of locally registered connection sources
		# (IP literals, CIDR ranges, `Addrinfo`/`Protocol::HTTP::Peer` objects or
		# matcher callables). For each request it inspects only the server-provided
		# `request.peer`, records a {Source} provenance value in `env[RACK_SOURCE]`
		# and, when the peer matches a registered source, writes an
		# {Authorization} grant to `env[RACK_AUTHORIZATION]` together with a plain
		# origin marker in `env[RACK_AUTHORIZATION_SOURCE]`.
		#
		# The policy never reads request headers or parameters. The standard Rack
		# environment (including `REMOTE_ADDR`) keeps its existing meaning; the
		# added keys let the application confirm where the authorization attribute
		# came from before performing a restricted operation.
		class SourcePolicy
			# Loopback addresses registered by {.local}.
			LOCAL_SOURCES = ["127.0.0.1", "::1"].freeze

			# Marker written to {RACK_AUTHORIZATION_SOURCE} for a registered connection.
			SOURCE_REGISTERED_CONNECTION = "registered_connection"

			# Marker for an observed connection that is not in the registry.
			SOURCE_CONNECTION = Source::ORIGIN_CONNECTION

			# Marker when no server connection peer is available.
			SOURCE_UNAVAILABLE = Source::ORIGIN_NONE

			# Build a policy that registers the local loopback sources.
			#
			# @parameter options [Hash] Options passed to {#initialize}.
			# @returns [SourcePolicy] A new policy with loopback sources registered.
			def self.local(**options)
				new(**{sources: LOCAL_SOURCES}.merge(options))
			end

			# Initialize a new source policy.
			#
			# @parameter sources [Array] Registered source declarations. Each entry may be:
			#   - an IP literal or CIDR string (`"127.0.0.1"`, `"10.0.0.0/8"`, `"::1"`),
			#   - an `IPAddr`, `Addrinfo` or `Protocol::HTTP::Peer`,
			#   - a callable receiving the request peer and returning truthy for a match.
			def initialize(sources: [])
				@declarations = Array(sources).map {|source| Declaration.new(source)}
			end

			attr_reader :declarations

			# Evaluate the request's server-provided peer against the registry.
			#
			# @parameter request [Protocol::HTTP::Request] The incoming request.
			# @returns [Source] The provenance observation.
			def observe(request)
				peer = request.peer

				if peer.nil?
					return Source.new(origin: Source::ORIGIN_NONE)
				end

				address = peer_ip_address(peer)
				registration = @declarations.find do |declaration|
					declaration.matches?(peer, address)
				end

				Source.new(
					origin: Source::ORIGIN_CONNECTION,
					address: address,
					registered: !registration.nil?,
					registration: registration
				)
			end

			# Apply the policy to a freshly built Rack environment.
			#
			# @parameter request [Protocol::HTTP::Request] The incoming request.
			# @parameter env [Hash] The Rack environment being assembled.
			# @returns [Source] The recorded provenance observation.
			def apply(request, env)
				source = observe(request)

				env[RACK_SOURCE] = source

				if source.registered?
					env[RACK_AUTHORIZATION] = Authorization.new(source: source)
					env[RACK_AUTHORIZATION_SOURCE] = SOURCE_REGISTERED_CONNECTION
				else
					env.delete(RACK_AUTHORIZATION)
					env[RACK_AUTHORIZATION_SOURCE] =
						source.connection? ? SOURCE_CONNECTION : SOURCE_UNAVAILABLE
				end

				return source
			end

			private

			# Extract the canonical IP string from a server peer-like object.
			def peer_ip_address(peer)
				if peer.respond_to?(:ip_address)
					address = peer.ip_address
					return address if address.is_a?(String) && !address.empty?
				end

				if peer.respond_to?(:remote_address) && (address = peer.remote_address)
					return address.ip_address if address.respond_to?(:ip_address)
				end

				return nil
			end

			# A single registered source declaration compiled into a peer matcher.
			class Declaration
				# @parameter declaration [Object] The raw registered source declaration.
				def initialize(declaration)
					@declaration = declaration
					@matcher = compile(declaration)
				end

				# @parameter peer [Object] The server-observed request peer.
				# @parameter address [String | Nil] The peer's extracted IP address.
				# @returns [Boolean] Whether the peer matches this declaration.
				def matches?(peer, address)
					@matcher.call(peer, address)
				rescue StandardError
					false
				end

				# A human-readable description of the registered source.
				def description
					@declaration.respond_to?(:to_s) ? @declaration.to_s : @declaration.inspect
				end

				alias to_s description

				private

				def compile(declaration)
					if declaration.respond_to?(:call)
						return ->(peer, _address) {!!declaration.call(peer)}
					end

					if declaration.is_a?(Addrinfo)
						expected = ip_string(declaration)
						return ->(_peer, address) {expected && canonical(address) == canonical(expected)}
					end

					if declaration.respond_to?(:ip_address) && !declaration.is_a?(String)
						expected = ip_string(declaration)
						return ->(_peer, address) {expected && canonical(address) == canonical(expected)}
					end

					expected = declaration.to_s
					network = expected.include?("/")

					begin
						parsed = IPAddr.new(expected)
					rescue IPAddr::Error
						return ->(_peer, address) {address == expected}
					end

					if network
						return ->(_peer, address) do
							observed = canonical(address)
							observed && parsed.include?(observed)
						end
					end

					return ->(_peer, address) do
						observed = canonical(address)
						observed && parsed == observed
					end
				end

				def ip_string(value)
					return value.ip_address if value.respond_to?(:ip_address)
					value.to_s
				rescue StandardError
					nil
				end

				# Parse an address into a canonical {IPAddr}, normalizing IPv4-mapped IPv6.
				def canonical(address)
					return nil if address.nil?

					ip = IPAddr.new(address.to_s)

					if ip.respond_to?(:ipv4_mapped?) && ip.ipv4_mapped?
						return IPAddr.new(ip.to_s.split(":").last)
					end

					return ip
				rescue IPAddr::Error
					return nil
				end
			end
		end
	end
end
