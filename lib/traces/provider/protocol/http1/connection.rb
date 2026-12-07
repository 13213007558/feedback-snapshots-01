# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Samuel Williams.

require_relative "../../../../protocol/http1/connection"

Traces::Provider(Protocol::HTTP1::Connection) do
	def write_request(authority, method, target, version, headers)
		attributes = {
			authority: authority,
			method: method,
			target: target,
			version: version,
			# Project through the connection's shared diagnostic rule so protected
			# header values never reach trace attributes:
			headers: self.diagnostic.project_hash(headers),
		}

		Traces.trace("protocol.http1.connection.write_request", attributes: attributes) do
			super
		end
	end

	def write_response(version, status, headers, reason = nil)
		attributes = {
			version: version,
			status: status,
			headers: self.diagnostic.project_hash(headers),
		}

		Traces.trace("protocol.http1.connection.write_response", attributes: attributes) do
			super
		end
	end

	def write_interim_response(version, status, headers, reason = nil)
		attributes = {
			version: version,
			status: status,
			headers: self.diagnostic.project_hash(headers),
			reason: reason,
		}

		Traces.trace("protocol.http1.connection.write_interim_response", attributes: attributes) do
			super
		end
	end

	def write_body(version, body, head = false, trailer = nil, request = false)
		attributes = {
			version: version,
			head: head,
			# Trailers can carry the same protected fields as the head section,
			# so they pass through the shared rule as well:
			trailer: self.diagnostic.project_hash(trailer),
			request: request,
			body: body&.as_json,
		}

		Traces.trace("protocol.http1.connection.write_body", attributes: attributes) do |span|
			super
		rescue => error
			# Capture the body state at the time of the error for EPIPE debugging.
			span["error.body"] = body&.as_json
			span["error.message"] = self.diagnostic.sanitize(error.message)
			span["error.connection"] = {
				state: @state,
				persistent: @persistent,
				count: @count,
				stream_closed: @stream.nil?
			}

			raise error
		end
	end

	# Trace a response read at the diagnostic/tracing egress.
	#
	# The returned tuple still contains the original business headers and
	# trailers; only the span attributes are projected through the shared
	# diagnostic rule. The `read.name` attribute carries the unified name
	# for this logical read, so a complete read and an application
	# terminated read can be correlated in shared records.
	def read_response(method)
		rule = self.diagnostic

		Traces.trace("protocol.http1.connection.read_response", attributes: {
			method: method,
			"read.name" => rule.name,
		}) do |span|
			begin
				result = super
			rescue => error
				span["error.type"] = error.class.name
				span["error.message"] = rule.sanitize(error.message)
				raise
			end

			if result.is_a?(Array) && result.size == 5
				_version, status, _reason, headers, body = result

				span["http.response.status_code"] = status
				span["headers"] = rule.project_hash(headers)
				span["body"] = body&.as_json
			end

			result
		end
	end
end
