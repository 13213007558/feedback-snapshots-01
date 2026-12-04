# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Samuel Williams.

require_relative "clock"

module Async
	module HTTP
		module Cache
			# A retention convention bounds how long a cached variant may be
			# served for a particular cache usage, such as an internal audit
			# that is allowed to keep a result longer than an external review.
			#
			# Retention is independent of HTTP freshness. The origin's
			# `Cache-Control` rules may keep a representation fresh for longer
			# than the usage permits, and a successful `304 Not Modified`
			# revalidation renews HTTP freshness without extending the retention
			# window. The window is anchored when the variant is first stored
			# and stays attached to the actual variant.
			class Retention
				# The request header used to select the usage purpose when a
				# convention maps several purposes to different windows.
				PURPOSE_HEADER = "x-cache-purpose"

				# Create a retention window.
				#
				# @parameter window [Numeric, nil] Maximum age in seconds for which a variant may be served; `nil` disables the business cap.
				# @parameter clock [Object, Proc, nil] Time source used for standalone deadline checks.
				def initialize(window = nil, clock: nil)
					@window = window
					@clock = clock
				end

				# @returns [Numeric, nil] The retention window in seconds.
				attr_reader :window

				# @returns [Numeric] The current time on the clock timeline.
				def now
					Clock.time(@clock)
				end

				# The time at which a variant first stored at `stored_at` reaches
				# the end of its retention window.
				#
				# @parameter stored_at [Numeric] The retention anchor (first storage time).
				# @returns [Numeric, nil] The deadline, or `nil` when no window applies.
				def deadline(stored_at)
					return nil if @window.nil?

					stored_at + @window
				end

				# Whether the variant is past its retention window.
				#
				# @parameter stored_at [Numeric] The retention anchor (first storage time).
				# @parameter at [Numeric] The time to evaluate; defaults to the clock's current time.
				# @returns [Boolean] `true` when the window has ended.
				def expired?(stored_at, at = now)
					deadline = self.deadline(stored_at)

					!deadline.nil? && at > deadline
				end

				# Whether this convention imposes a retention cap.
				# @returns [Boolean]
				def enabled?
					!@window.nil?
				end

				# Resolve the retention window (seconds) for a request. A single
				# {Retention} applies the same window to every variant.
				#
				# @parameter _request [Protocol::HTTP::Request] The request being cached.
				# @returns [Numeric, nil] The window in seconds, or `nil` when no cap applies.
				def window_for(_request)
					@window
				end

				# The variant-key discriminator for a request. A single window
				# does not separate variants, so this returns `nil`.
				#
				# @parameter _request [Protocol::HTTP::Request] The request being cached.
				# @returns [String, nil] Always `nil` for a single-window convention.
				def key_component(_request)
					nil
				end

				# Coerce a `General#retention` option into a convention object.
				#
				# Accepted forms:
				# - `nil`: no retention cap (the default behaviour).
				# - a {Retention} instance: one window for every variant.
				# - a `Numeric`: a single retention window in seconds.
				# - a `Hash`: purpose names mapped to windows (`Numeric` or
				#   {Retention}); the `:default` key supplies the window for
				#   requests without a recognised purpose.
				#
				# @parameter value [Retention, Numeric, Hash, nil] The convention to coerce.
				# @parameter clock [Object, Proc, nil] The time source.
				# @parameter purpose_header [String] The request header carrying the purpose for a hash convention.
				# @returns [Retention, Convention, nil] A resolvable convention.
				def self.coerce(value, clock: nil, purpose_header: PURPOSE_HEADER)
					return nil if value.nil?

					case value
					when Retention
						value
					when Numeric
						new(value, clock: clock)
					when Hash
						Convention.new(value, clock: clock, purpose_header: purpose_header)
					else
						raise ArgumentError, "Unsupported retention convention: #{value.inspect}"
					end
				end

				# A convention mapping usage purposes to distinct retention
				# windows. The resolved purpose participates in the cache key so
				# that two usages sharing one URL are stored and hit as separate
				# actual variants.
				class Convention
					# @parameter windows [Hash] Purpose names (`String` or `Symbol`) to windows.
					# @parameter clock [Object, Proc, nil] The time source.
					# @parameter purpose_header [String] Request header carrying the purpose.
					def initialize(windows, clock: nil, purpose_header: PURPOSE_HEADER)
						@windows = normalize(windows)
						@clock = clock
						@purpose_header = purpose_header.downcase
					end

					# @returns [String] The header name carrying the purpose.
					attr_reader :purpose_header

					# Resolve the purpose label carried by a request.
					#
					# @parameter request [Protocol::HTTP::Request] The request.
					# @returns [String, nil] The trimmed purpose, or `nil` when absent.
					def purpose_for(request)
						value = Array(request.headers[@purpose_header]).first
						value = value.to_s.strip

						return nil if value.empty?

						value
					end

					# Resolve the retention window for a request's purpose.
					#
					# @parameter request [Protocol::HTTP::Request] The request.
					# @returns [Numeric, nil] The window in seconds, or `nil` when no purpose is configured.
					def window_for(request)
						window_of(policy_for(request))
					end

					# Return the variant-key component for a request. A purpose
					# only separates variants when the convention defines a
					# window for it (or a default window exists).
					#
					# @parameter request [Protocol::HTTP::Request] The request.
					# @returns [String, nil] The purpose label, or `nil` for the ordinary variant.
					def key_component(request)
						purpose = purpose_for(request)

						return nil if purpose.nil?

						if @windows.key?(purpose) || @windows.key?("default") || @windows.key?(:default)
							purpose
						end
					end

					private

					def policy_for(request)
						purpose = purpose_for(request)

						@windows[purpose] || @windows[:default] || @windows["default"]
					end

					def normalize(windows)
						normalized = {}

						windows.each do |key, policy|
							normalized[key.to_s.downcase] = policy
							normalized[key] = policy if key.is_a?(Symbol)
						end

						normalized
					end

					def window_of(policy)
						case policy
						when nil
							nil
						when Retention
							policy.window
						when Numeric
							policy
						else
							raise ArgumentError, "Invalid retention window: #{policy.inspect}"
						end
					end
				end
			end
		end
	end
end
