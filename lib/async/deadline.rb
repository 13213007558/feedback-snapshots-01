# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Shopify Inc.
# Copyright, 2025-2026, by Samuel Williams.

require_relative "clock"
require_relative "error"

# @namespace
module Async
	# Represents a deadline timeout with decrementing remaining time.
	# Includes an efficient representation for zero (non-blocking) timeouts.
	# @public Since *Async v2.31*.
	class Deadline
		# Singleton module for immediate timeouts (zero or negative).
		# Avoids object allocation for fast path (non-blocking) timeouts.
		module Zero
			# Check if the deadline has expired.
			# @returns [Boolean] Always returns true since zero timeouts are immediately expired.
			def self.expired?
				true
			end
			
			# Get the remaining time.
			# @returns [Integer] Always returns 0 since zero timeouts have no remaining time.
			def self.remaining
				0
			end
		end
		
		# The source of an effective deadline.
		#
		# A source records which layer installed a deadline (`:local` or
		# `:inherited`), a stable label for that layer, and the identity of the
		# task which originally installed it. It intentionally contains no
		# timing information, so it is safe to emit in operational records.
		#
		# @public Since *Async v2.47*.
		Source = Struct.new(:kind, :label, :task, keyword_init: true) do
			# Create an inherited copy of this source.
			# @returns [Source] A source with `kind: :inherited`.
			def inherited
				self.class.new(kind: :inherited, label: label, task: task)
			end
			
			# @returns [Hash] A JSON-compatible representation.
			def as_json
				{kind: kind, label: label, task: task}
			end
			
			# @returns [String] A human readable description.
			def to_s
				"#{kind}:#{label}"
			end
		end
		
		# A coarse duration bucket. Exact durations are deliberately discarded, so
		# emitted evidence never carries precise timing information.
		#
		# @parameter duration [Numeric | Nil] The duration in seconds.
		# @returns [Symbol] One of `:instant`, `:short`, `:second`, `:ten_seconds`, `:long`, or `:unknown`.
		def self.bucket(duration)
			case duration
			when nil
				:unknown
			when ...0.01
				:instant
			when ...0.1
				:short
			when ...1.0
				:second
			when ...10.0
				:ten_seconds
			else
				:long
			end
		end
		
		# @returns [#now] The clock used for deadline arithmetic.
		# When set, this may be a controlled clock for deterministic replay.
		def self.clock
			Fiber[:async_deadline_clock] || Clock
		end
		
		# Execute the block with a controlled clock for deadline arithmetic.
		#
		# This is primarily useful for deterministic replay of deadline
		# attribution. When a controlled clock is active, deadlines are not
		# armed against the scheduler's real-time timer, so the block can
		# inspect effective deadlines without waiting for wall-clock time.
		#
		# @parameter clock [#now] An object which responds to `now`.
		# @yields {...} The block to execute.
		def self.with_clock(clock)
			previous = Fiber[:async_deadline_clock]
			Fiber[:async_deadline_clock] = clock
			yield
		ensure
			Fiber[:async_deadline_clock] = previous
		end
		
		# Create a deadline for the given timeout.
		# @parameter timeout [Numeric | Nil] The timeout duration, or nil for no timeout.
		# @returns [Deadline | Nil] A deadline instance, Zero singleton, or nil.
		def self.start(timeout)
			if timeout.nil?
				nil
			elsif timeout <= 0
				Zero
			else
				self.new(timeout)
			end
		end
		
		# Create a new deadline with the specified remaining time.
		# @parameter remaining [Numeric] The initial remaining time.
		def initialize(remaining)
			@remaining = remaining
			@start = Clock.now
		end
		
		# Get the remaining time, updating internal state.
		# Each call to this method advances the internal clock and reduces
		# the remaining time by the elapsed duration since the last call.
		# @returns [Numeric] The remaining time (may be negative if expired).
		def remaining
			now = Clock.now
			delta = now - @start
			@start = now
			
			@remaining -= delta
			
			return @remaining
		end
		
		# Check if the deadline has expired.
		# @returns [Boolean] True if no time remains.
		def expired?
			self.remaining <= 0
		end
		
		# An absolute deadline with provenance.
		#
		# Unlike {Deadline}, which tracks a decrementing duration, a limit
		# records the absolute point in time at which work must stop and the
		# layer which installed it. An effective limit is always the earliest
		# of the limits inherited from the parent task and any locally
		# installed limit.
		#
		# @public Since *Async v2.47*.
		class Limit
			# Create a limit that expires after the given duration.
			#
			# @parameter duration [Numeric] The duration in seconds.
			# @parameter source [Source] The source of the deadline.
			# @parameter exception [Class] The exception class to raise on expiry.
			# @parameter message [String] The message to use for the exception.
			# @parameter clock [#now] The clock used for arithmetic.
			# @returns [Limit] The new limit.
			def self.after(duration, source:, exception: Expired, message: "execution expired", clock: Deadline.clock)
				duration = duration.to_f
				
				self.new(
					clock.now + duration,
					source: source,
					exception: exception,
					message: message,
					window: duration,
					clock: clock
				)
			end
			
			# Select the earliest of the given limits.
			# @parameter limits [Array(Limit | Nil)] The candidate limits.
			# @returns [Limit | Nil] The earliest limit, or nil if none were given.
			def self.earliest(*limits)
				limits.compact.min_by(&:expires_at)
			end
			
			# @parameter expires_at [Numeric] The absolute time at which the deadline expires.
			# @parameter source [Source] The source of the deadline.
			# @parameter exception [Class] The exception class to raise on expiry.
			# @parameter message [String] The message to use for the exception.
			# @parameter window [Numeric | Nil] The originally configured duration.
			# @parameter clock [#now] The clock used for arithmetic.
			def initialize(expires_at, source:, exception: Expired, message: "execution expired", window: nil, clock: Deadline.clock)
				@expires_at = expires_at
				@source = source
				@exception = exception
				@message = message
				@window = window
				@clock = clock
			end
			
			# @attribute [Numeric] The absolute time at which the deadline expires.
			# @note This is precise timing information and should not be emitted in records.
			attr :expires_at
			
			# @attribute [Source] The source of the deadline.
			attr :source
			
			# @attribute [Class] The exception class to raise on expiry.
			attr :exception
			
			# @attribute [String] The message to use for the exception.
			attr :message
			
			# @attribute [Numeric | Nil] The originally configured duration.
			attr :window
			
			# @attribute [#now] The clock used for arithmetic.
			attr :clock
			
			# @returns [Numeric] The time remaining until the deadline expires, in seconds.
			def remaining
				@expires_at - @clock.now
			end
			
			# @returns [Boolean] Whether the deadline has expired.
			def expired?
				self.remaining <= 0
			end
			
			# Whether this deadline can be armed against the scheduler's real-time
			# timer. Controlled clocks are used for attribution only.
			#
			# @returns [Boolean]
			def realtime?
				@clock.equal?(Clock)
			end
			
			# Create an inherited copy of this limit.
			# @returns [Limit] A limit with an inherited source.
			def inherited
				self.class.new(
					@expires_at,
					source: @source.inherited,
					exception: @exception,
					message: @message,
					window: @window,
					clock: @clock
				)
			end
			
			# Build the exception used to terminate work at this deadline.
			#
			# @parameter duration [Symbol] The coarse duration bucket for the work which was interrupted.
			# @returns [Exception] The exception to raise.
			def build_exception(duration: :unknown)
				if @exception <= Expired
					@exception.new(@message, source: @source, duration: duration, window: Deadline.bucket(@window))
				elsif @exception <= TimeoutError
					Expired.new(@message, source: @source, duration: duration, window: Deadline.bucket(@window))
				else
					@exception.new(@message)
				end
			end
		end
		
		# Raised when work is terminated by an {Limit}.
		#
		# This is a subclass of {TimeoutError} for backwards compatibility, but
		# additionally exposes the effective source of the deadline which ended
		# the work and a coarse duration bucket.
		#
		# @public Since *Async v2.47*.
		class Expired < TimeoutError
			# Create a new expired error.
			#
			# @parameter message [String] The error message.
			# @parameter source [Source | Nil] The source of the effective deadline.
			# @parameter duration [Symbol] The coarse bucket for the interrupted work.
			# @parameter window [Symbol] The coarse bucket for the configured deadline window.
			def initialize(message = "execution expired", source: nil, duration: :unknown, window: :unknown)
				super(message)
				
				@source = source
				@duration = duration
				@window = window
			end
			
			# @attribute [Source | Nil] The source of the effective deadline which terminated the work.
			attr :source
			
			# @attribute [Symbol] A coarse bucket for the interrupted work.
			attr :duration
			
			# @attribute [Symbol] A coarse bucket for the configured deadline window.
			attr :window
			
			# @returns [Symbol] The terminal status associated with this error.
			def status
				:expired
			end
			
			# @returns [Hash] A JSON-compatible representation.
			def as_json
				{
					status: self.status,
					source: @source&.as_json,
					duration: @duration,
					window: @window,
				}
			end
		end
		
		# An optional, coarse-grained record describing how a task finished.
		#
		# Records deliberately contain only coarse duration buckets, never
		# exact timestamps or durations.
		#
		# @public Since *Async v2.47*.
		class Record
			# @parameter task [String] The identity of the task.
			# @parameter parent [String | Nil] The identity of the parent task.
			# @parameter status [Symbol] The terminal status (`:completed`, `:failed`, `:cancelled`, or `:expired`).
			# @parameter source [Source | Nil] The effective deadline source.
			# @parameter duration [Symbol] The coarse bucket for the task's lifetime.
			# @parameter window [Symbol] The coarse bucket for the effective deadline window.
			def initialize(task:, status:, parent: nil, source: nil, duration: :unknown, window: :unknown)
				@task = task
				@parent = parent
				@status = status
				@source = source
				@duration = duration
				@window = window
			end
			
			# @attribute [String] The identity of the task.
			attr :task
			
			# @attribute [String | Nil] The identity of the parent task.
			attr :parent
			
			# @attribute [Symbol] The terminal status.
			attr :status
			
			# @attribute [Source | Nil] The effective deadline source.
			attr :source
			
			# @attribute [Symbol] The coarse bucket for the task's lifetime.
			attr :duration
			
			# @attribute [Symbol] The coarse bucket for the effective deadline window.
			attr :window
			
			# @returns [Hash] A JSON-compatible representation.
			def as_json
				{
					task: @task,
					parent: @parent,
					status: @status,
					source: @source&.as_json,
					duration: @duration,
					window: @window,
				}
			end
			
			# @returns [Hash] A JSON-compatible representation.
			alias to_h as_json
		end
		
		# Collects {Record} instances emitted by tasks.
		#
		# @public Since *Async v2.47*.
		class Recorder
			def initialize
				@records = []
			end
			
			# @attribute [Array(Record)] The collected records.
			attr :records
			
			# Append a record.
			# @parameter record [Record] The record to append.
			# @returns [Recorder] Itself.
			def <<(record)
				@records << record
				self
			end
			
			# Append a record, for compatibility with callable sinks.
			# @parameter record [Record] The record to append.
			# @returns [Array(Record)] The collected records.
			def call(record)
				@records << record
			end
			
			# @returns [Array(Record)] A copy of the collected records.
			def to_a
				@records.dup
			end
			
			# @returns [Integer] The number of collected records.
			def size
				@records.size
			end
			
			# Remove all collected records.
			def clear
				@records.clear
			end
		end
	end
end
