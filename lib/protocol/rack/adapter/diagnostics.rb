# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

module Protocol
	module Rack
		module Adapter
			# Optional, passive diagnostics for a single Rack response.
			#
			# A {Diagnostics} instance never holds a reference to the live response object or its
			# body/stream. It records only primitive, safe-to-share facts:
			#
			# - the response status,
			# - a caller-approved subset of response headers,
			# - the number of body chunks read and bytes observed, and
			# - the stage at which the body ended.
			#
			# Because the recorded information is copied eagerly, handing a snapshot to an
			# external recorder can neither consume nor mutate the response being sent to the
			# client.
			class Diagnostics
				# The body produced at least one chunk and then reached a clean end-of-stream.
				COMPLETED = :completed
				
				# The response had no body, so nothing could be read or streamed.
				EMPTY = :empty
				
				# The body was closed before reaching end-of-stream, after one or more chunks had
				# already been produced. This records the stage only, never the underlying stream.
				ABORTED = :aborted
				
				# Reading the body raised an error; the body was closed as a result.
				ERROR = :error
				
				# An immutable, primitive-only view of a {Diagnostics} instance.
				#
				# Every value is a frozen string, integer, symbol, array or hash, so a snapshot can
				# be passed to an external recorder without exposing any live response or stream
				# object.
				class Snapshot
					# @returns [Integer] The response status code.
					attr :status
					
					# @returns [Hash] The approved response headers, preserving duplicate fields as arrays.
					attr :headers
					
					# @returns [Integer] The number of body chunks observed.
					attr :chunks_read
					
					# @returns [Integer] The number of body bytes observed across all chunks.
					attr :bytes_read
					
					# @returns [Integer] The number of times the body was closed.
					attr :close_count
					
					# @returns [Symbol] The stage at which the body ended.
					attr :stage
					
					# Initialize a snapshot from the given primitive values.
					def initialize(status:, headers:, chunks_read:, bytes_read:, close_count:, stage:)
						@status = status
						@headers = headers
						@chunks_read = chunks_read
						@bytes_read = bytes_read
						@close_count = close_count
						@stage = stage
						
						freeze
					end
					
					# @returns [Hash] The snapshot as a primitive hash.
					def to_h
						{
							status: @status,
							headers: @headers,
							chunks_read: @chunks_read,
							bytes_read: @bytes_read,
							close_count: @close_count,
							stage: @stage,
						}
					end
					
					# @returns [String] A stable string representation of the snapshot.
					def inspect
						"\#<#{self.class} #{to_h.inspect}>"
					end
				end
				
				# Build the approved header snapshot for a response.
				#
				# The response headers are iterated without being modified, and only fields whose
				# downcased name appears in `allowed_headers` are retained. Duplicate approved
				# headers are preserved as an array of values, matching the adapter's existing
				# convention for repeated fields such as `set-cookie`.
				#
				# @parameter headers [Protocol::HTTP::Headers] The live response headers.
				# @parameter allowed_headers [Array<String>] Header names approved for recording.
				# @returns [Hash] A frozen hash of copied, primitive header values.
				def self.capture_headers(headers, allowed_headers)
					approved = allowed_headers.map(&:downcase).to_h {|name| [name, true]}
					
					captured = Hash.new {|hash, key| hash[key] = []}
					
					headers.each do |key, value|
						next unless approved[key.downcase]

						# `Headers#add` yields repeated fields separately, while a hash-literal header
						# value may arrive as a single array. Handle both without mutating the source:
						values = value.is_a?(Array) ? value : [value]
						values.each { |item| captured[key.downcase] << item.to_s.dup.freeze }
					end
					
					captured.transform_values! do |values|
						values.length == 1 ? values.first : values.freeze
					end
					
					return captured.freeze
				end
				
				# @returns [Integer] The response status code.
				attr :status
				
				# @returns [Hash] The frozen, approved header snapshot.
				attr :headers
				
				# @returns [Integer] The number of body chunks observed.
				attr :chunks_read
				
				# @returns [Integer] The number of body bytes observed.
				attr :bytes_read
				
				# @returns [Integer] The number of times the body was closed.
				attr :close_count
				
				# @returns [Symbol | Nil] The stage at which the body ended, or `nil` while in progress.
				attr :stage
				
				# Initialize diagnostics for a single response.
				#
				# @parameter status [Integer] The response status code.
				# @parameter headers [Protocol::HTTP::Headers] The live response headers, sampled immediately.
				# @parameter allowed_headers [Array<String>] Header names approved for recording.
				# @parameter callback [Proc | Nil] An optional callback invoked once with a {Snapshot}.
				def initialize(status:, headers:, allowed_headers:, callback: nil)
					@status = status
					@headers = self.class.capture_headers(headers, allowed_headers)
					@callback = callback
					
					@chunks_read = 0
					@bytes_read = 0
					@close_count = nil
					@stage = nil

					@finalized = false
				end

				# Record that a single body chunk was produced.
				#
				# Only the chunk's byte size is retained; the chunk itself is never stored, so the
				# diagnostics cannot leak or buffer response content.
				#
				# @parameter chunk [String] The body chunk that was read.
				def record_read(chunk)
					@chunks_read += 1
					@bytes_read += chunk.bytesize
				end

				# Settle the final stage and produce the snapshot exactly once.
				#
				# The stage reflects only where the body ended:
				# - an explicit error wins,
				# - otherwise reaching end-of-stream is a completion,
				# - otherwise closing before end-of-stream without any data is an empty body,
				# - and closing after at least one chunk is an abort.
				#
				# @parameter close_count [Integer] How many times the body was closed.
				# @parameter error [Exception | Nil] The error that triggered the close, if any.
				# @parameter eof [Boolean] Whether the body had reached end-of-stream.
				# @returns [Snapshot] The finalized, primitive snapshot.
				def finalize!(close_count:, error: nil, eof: false)
					return snapshot if @finalized

					@close_count = close_count
					@stage = if error
						ERROR
					elsif eof
						COMPLETED
					elsif @chunks_read.zero?
						EMPTY
					else
						ABORTED
					end

					@finalized = true
					snapshot = self.snapshot

					@callback&.call(snapshot)

					return snapshot
				end

				# @returns [Boolean] Whether the diagnostics have already produced a snapshot.
				def finalized?
					@finalized
				end

				# Build an immutable, primitive-only snapshot.
				#
				# Before finalization the close count and stage are reported as `nil`.
				#
				# @returns [Snapshot]
				def snapshot
					Snapshot.new(
						status: @status,
						headers: @headers,
						chunks_read: @chunks_read,
						bytes_read: @bytes_read,
						close_count: @close_count,
						stage: @stage,
					)
				end
			end
		end
	end
end
