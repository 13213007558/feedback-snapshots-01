# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Samuel Williams.

module Async
	module HTTP
		module Cache
			# Normalizes the pluggable time source used by cache freshness and
			# retention calculations.
			#
			# The default source is {::Async::Clock}, a monotonic clock measured
			# in seconds. Tests pass a deterministic clock: either an object
			# responding to `#now` (for example a clock with an
			# `attr_accessor :now`) or a callable such as `-> { current_time }`.
			module Clock
				# Read the current time from the given source.
				#
				# @parameter source [Object, Proc, nil] A clock object, callable, or `nil` for the default monotonic clock.
				# @returns [Numeric] The current time in seconds on the source's timeline.
				def self.time(source = nil)
					case source
					when nil
						::Async::Clock.now
					when Proc
						source.call
					else
						source.now
					end
				end
			end
		end
	end
end
