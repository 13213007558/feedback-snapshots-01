# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "json"

module Async
	module WebSocket
		# An optional approval policy for a WebSocket handshake.
		#
		# A policy keeps two kinds of handshake input strictly separate:
		#
		# - *Trusted sources* are server-side provenance that a concrete entry
		#   explicitly attests for the connection. For the direct HTTP adapter this
		#   is an entry-configured attestation channel (or sources supplied by the
		#   entry's own server context); for the Rack adapter it is a Rack
		#   environment key set by a trusted front proxy or middleware.
		# - *Application fields* are values merely carried by the handshake, such
		#   as custom headers, query parameters or business labels. They are
		#   application data and can never satisfy a source requirement, even when
		#   they share a name or value with an approved source.
		#
		# When every required source is attested the handshake is approved and the
		# adapter proceeds with the normal upgrade and protocol negotiation. When a
		# required source is missing, {#authorize} returns a rejected {Ticket}
		# whose structured explanation the adapters render as an HTTP 403 JSON
		# response (the handshake "ticket").
		class HandshakePolicy
			# The recorded decision for one handshake evaluation.
			#
			# The ticket is both the in-process result of {HandshakePolicy#authorize}
			# and the machine-readable explanation returned to a rejected peer.
			class Ticket
				# @parameter entry [String, Nil] The entry that evaluated the handshake, e.g. `"http"` or `"rack"`.
				# @parameter required_sources [Array(String)] The sources the policy requires.
				# @parameter trusted_sources [Hash(String, String)] The sources actually attested by the entry.
				# @parameter application_fields [Array(String)] Request fields treated only as application data.
				# @parameter reason [String, Nil] Why approval was refused, or `nil` when approved.
				def initialize(entry:, required_sources:, trusted_sources:, application_fields:, reason: nil)
					@entry = entry
					@required_sources = required_sources
					@trusted_sources = trusted_sources
					@application_fields = application_fields
					@reason = reason
				end

				# The entry that received and evaluated the handshake.
				attr_reader :entry

				# The source names the policy requires before the upgrade may proceed.
				attr_reader :required_sources

				# The trusted sources the entry attested, keyed by source name.
				attr_reader :trusted_sources

				# Names of request-carried fields that were classified as application data.
				attr_reader :application_fields

				# A human-readable explanation of the refusal, or `nil` when approved.
				attr_reader :reason

				# Whether the handshake may be upgraded.
				def approved?
					@reason.nil?
				end

				# Whether the handshake was refused.
				def rejected?
					!approved?
				end

				# The required sources that were not attested by the entry.
				def missing_sources
					@required_sources.reject {|name| @trusted_sources.key?(name)}
				end

				# A stable, machine-readable representation of the decision.
				#
				# Stringifying the result (e.g. via {#to_json}) yields string keys.
				def to_h
					{
						entry: @entry,
						approved: approved?,
						required_sources: @required_sources,
						missing_sources: missing_sources,
						trusted_sources: @trusted_sources,
						application_fields: @application_fields,
						reason: @reason,
					}
				end

				# The ticket as a JSON document suitable for a refusal response body.
				def to_json(*arguments)
					to_h.to_json(*arguments)
				end

				def to_s
					if approved?
						"Handshake approved by #{@entry.inspect} entry with trusted sources #{@trusted_sources.inspect}."
					else
						"Handshake rejected by #{@entry.inspect} entry: #{@reason}"
					end
				end
			end

			# Coerce a policy argument into a {HandshakePolicy}.
			#
			# @parameter policy [HandshakePolicy, Array(String), String, Nil] An existing policy, or the required source names.
			# @parameter entry [String, Nil] The entry label to apply when building a policy from source names.
			# @returns [HandshakePolicy, Nil] The policy, or `nil` when no policy was supplied.
			def self.coerce(policy, entry: nil)
				return nil if policy.nil?
				return policy if policy.is_a?(self)

				new(Array(policy), entry: entry)
			end

			# @parameter required_sources [Array(String), String] Source names that must be attested by the entry.
			# @parameter entry [String, Nil] The entry applying the policy, e.g. `"http"` or `"rack"`.
			def initialize(required_sources = [], entry: nil)
				@required_sources = Array(required_sources).map(&:to_s).freeze
				@entry = entry&.to_s
			end

			# The source names that must be attested before approval.
			attr_reader :required_sources

			# The concrete entry this policy is applied through.
			attr_accessor :entry

			# Evaluate a handshake against this policy.
			#
			# @parameter trusted_sources [Hash(String, String)] Sources attested by the entry itself. Only these can satisfy a requirement.
			# @parameter application_fields [Array(String)] Names of request fields that are merely application data.
			# @returns [Ticket] The approval decision together with its explanation.
			def authorize(trusted_sources = {}, application_fields = [])
				attested = normalize_sources(trusted_sources)
				fields = Array(application_fields).map(&:to_s).reject(&:empty?).uniq

				missing = @required_sources.reject {|name| attested.key?(name)}

				reason = missing.empty? ? nil : build_reason(missing, attested, fields)

				Ticket.new(
					entry: @entry,
					required_sources: @required_sources,
					trusted_sources: attested,
					application_fields: fields,
					reason: reason,
				)
			end

			private

			def normalize_sources(trusted_sources)
				Hash(trusted_sources).each_with_object({}) do |(name, value), result|
					next if value.nil? || value.to_s.empty?

					result[name.to_s] = value
				end
			end

			def build_reason(missing, attested, fields)
				label = @entry ? "#{@entry} entry" : "entry"

				reason = "missing required trusted source(s) #{missing.inspect} for the #{label}"

				if attested.empty?
					reason << "; the #{label} attested no trusted sources"
				else
					reason << "; the #{label} attested #{attested.keys.inspect}"
				end

				if fields.any?
					reason << "; request field(s) #{fields.inspect} are application data and cannot attest a source"
				end

				reason << "; upgrade refused with HTTP 403"

				reason
			end
		end
	end
end
