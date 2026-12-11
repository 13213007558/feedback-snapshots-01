# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/task"

require "console"
require "protocol/http/body/wrapper"

module Falcon
	# @namespace
	module Body
		# Wraps a response body and decrements a metric after the body is closed.
		#
		# Closing the wrapped body can run application cleanup, including
		# `rack.response_finished` callbacks, which may take a noticeable amount of
		# time. Doing that inline would keep the protocol connection, its file
		# descriptor, and any connection budget it holds occupied long after the
		# response itself has been sent. Instead, the finalization is scheduled in a
		# transient task so the connection is released immediately, while the metric
		# is decremented only once the body has actually finished closing.
		class RequestFinished < Protocol::HTTP::Body::Wrapper
			# Wrap a response body with a metric.
			#
			# Expects the caller to have incremented `requests_active` beforehand. If the body is not wrapped (nil or empty message/body, or an error while assigning the wrapper), the `ensure` block decrements once. When wrapped, the metric is decremented in {#close}.
			#
			# @parameter message [Protocol::HTTP::Response] The response whose body to wrap.
			# @parameter metric [Async::Utilization::Metric] The metric to decrement when the body is closed.
			# @returns [Protocol::HTTP::Response] The message (modified in place).
			def self.wrap(message, metric)
				if body = message&.body and !body.empty?
					message.body = new(body, metric)
				else
					metric.decrement
				end
				
				message
			end
			
			# Initialize the wrapper.
			#
			# @parameter body [Protocol::HTTP::Body::Readable] The body to wrap.
			# @parameter metric [Async::Utilization::Metric] The metric to decrement on close.
			def initialize(body, metric)
				super(body)
				
				@metric = metric
				@closed = false
			end
			
			# @returns [Boolean] False, the wrapper does not support rewinding.
			def rewindable?
				false
			end
			
			# @returns [Boolean] False, rewinding is not supported.
			def rewind
				false
			end
			
			# Close the underlying body once and decrement the metric once it has finished.
			#
			# If a task is available, the underlying body is closed from a transient
			# child task so that the caller (typically the protocol connection) does not
			# wait for slow application cleanup. The child task is executed immediately,
			# so a body which closes without blocking (the common case) is still closed
			# synchronously and any error is re-raised to the caller. Once the body takes
			# longer than the initial execution, the connection is released and the
			# metric remains elevated until finalization completes.
			#
			# @parameter error [Exception, nil] Optional error that caused the close.
			def close(error = nil)
				return if @closed
				@closed = true
				
				body = @body
				task = Async::Task.current?
				
				if task and !task.finished?
					# The child task executes until its first blocking operation, so most
					# bodies are still closed synchronously:
					synchronous = true
					
					finalizer = task.async(transient: true, finished: false, annotation: self.class) do
						begin
							body&.close(error)
						rescue => close_error
							raise if synchronous
							
							Console.error(self, "Error while closing response body!", exception: close_error)
						ensure
							self.finish!
						end
					end
					
					# If the body closed without blocking, surface the result (including any
					# exception) to the caller as before:
					finalizer.wait if finalizer.finished?
					
					return
				end
				
				begin
					body&.close(error)
				ensure
					self.finish!
				end
			end
			
			protected
			
			# Decrement the metric, at most once, as the body has been fully closed.
			def finish!
				if metric = @metric
					@metric = nil
					metric.decrement
				end
			end
		end
	end
end
