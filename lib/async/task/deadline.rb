# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "../deadline"
require_relative "../timeout"
require_relative "../node"

module Async
	# Reopen (or pre-open) the task class so the deadline module can be mixed in.
	# When loaded before the full task definition, the superclass must match.
	class Task < Node
		# Deadline support for tasks.
		#
		# A task inherits the effective deadline of its parent when it is
		# created. A locally installed deadline only affects the current task
		# (and tasks spawned while it is active); it never modifies the parent
		# or sibling tasks. When the local deadline block exits, the task
		# returns to its inherited deadline.
		#
		# The effective deadline is always the earliest of the inherited
		# deadline and every locally installed deadline, so a shorter local
		# window narrows the task without disturbing anything else.
		#
		# This module also provides an optional, coarse-grained record of how
		# each task finished, including which deadline was effective.
		module Deadline
			# Fibre-local key holding the effective deadline visible to children.
			EFFECTIVE = :async_task_deadline_effective

			# Fibre-local key holding the stack of locally installed deadlines.
			STACK = :async_task_deadline_stack

			# Fibre-local key holding the optional record sink.
			RECORDER = :async_task_deadline_recorder

			# Install a deadline for the duration of the block.
			#
			# The effective deadline is the earliest of the task's inherited
			# deadline and every locally installed deadline. On exit, the
			# previous effective deadline is restored.
			#
			# @parameter duration [Numeric] The duration in seconds.
			# @parameter exception [Class] The exception class to raise on expiry.
			# @parameter message [String] The message to use for the exception.
			# @parameter label [String | Nil] A stable label for this deadline layer.
			# @parameter clock [#now] The clock to use for arithmetic, or nil to use the default.
			# @yields {|timeout| ...} The block to execute.
			# @returns [Object] The result of the block.
			def with_deadline(duration, exception: Async::Deadline::Expired, message: "execution expired", label: nil, clock: nil)
				clock ||= Async::Deadline.clock

				limit = Async::Deadline::Limit.after(
					duration,
					source: Async::Deadline::Source.new(
						kind: :local,
						label: label || caller_locations(1, 1)&.first&.to_s,
						task: self.identity
					),
					exception: exception,
					message: message,
					clock: clock
				)

				stack = Fiber[STACK] ||= []
				stack.push(limit)

				begin
					self.refresh_deadline!

					yield(self.deadline_timeout)
				ensure
					stack.pop
					self.refresh_deadline!
				end
			end

			# @returns [Array(Async::Deadline::Limit)] The currently installed local deadlines for the calling fiber.
			def local_deadlines
				Fiber[STACK] || []
			end

			# @returns [Async::Timeout | Nil] A timeout view of the effective deadline, if it is real-time.
			def deadline_timeout
				if @effective_deadline&.realtime? and @fiber
					if timer = @deadline_timer and (scheduler = Fiber.scheduler)
						return scheduler.deadline_timeout(timer)
					end
				end
			end

			# The task's inherited deadline, captured when it was spawned.
			# @returns [Async::Deadline::Limit | Nil] The inherited deadline, if any.
			def inherited_deadline
				@parent_deadline
			end

			# The effective deadline for the calling fiber: the earliest of the
			# inherited deadline and all locally installed deadlines.
			#
			# @returns [Async::Deadline::Limit | Nil]
			# @note This reads fiber-local state and is only valid from within the task's own fiber.
			def effective_deadline
				Async::Deadline::Limit.earliest(self.inherited_deadline, *self.local_deadlines)
			end

			# The most recently computed effective deadline for this task.
			# This snapshot is safe to inspect from any fiber.
			#
			# @returns [Async::Deadline::Limit | Nil]
			def current_deadline
				@effective_deadline
			end

			# The earliest deadline which was ever effective for this task while it ran.
			#
			# This is the "true" deadline which constrained the task, and is used
			# for forensic records after the local deadline blocks have exited.
			#
			# @returns [Async::Deadline::Limit | Nil]
			def observed_deadline
				@observed_deadline
			end

			# The provenance of the deadline currently constraining this task.
			#
			# When called from within a `with_deadline` block this is the source
			# of the earliest active deadline. After the block exits, it reverts
			# to the enclosing or inherited deadline.
			#
			# @returns [Async::Deadline::Source | Nil]
			def deadline_source
				@effective_deadline&.source
			end

			# The provenance of the tightest deadline which constrained this task
			# at any point while it ran. This is used for forensic records, since
			# local deadline blocks have already exited by the time a task
			# finishes.
			#
			# @returns [Async::Deadline::Source | Nil]
			def observed_deadline_source
				@observed_deadline&.source
			end

			# Recompute the effective deadline, publish it to children, record the
			# earliest observed deadline, and reschedule the terminating timer.
			#
			# @private
			def refresh_deadline!
				@effective_deadline = self.effective_deadline

				# Remember the earliest deadline which was ever effective:
				@observed_deadline = Async::Deadline::Limit.earliest(@observed_deadline, @effective_deadline)

				# Publish the effective deadline for tasks spawned from this fiber:
				Fiber[EFFECTIVE] = @effective_deadline

				self.arm_deadline!
			end

			# @private
			def arm_deadline!
				@deadline_timer&.cancel!
				@deadline_timer = nil

				# Only real-time deadlines are armed against the scheduler timer. Controlled clocks are used for attribution only.
				if limit = @effective_deadline
					if limit.realtime? and fiber = @fiber and (scheduler = Fiber.scheduler)
						# The duration bucket is computed when the deadline fires, using the task's own start time:
						@deadline_timer = scheduler.after_deadline(fiber, limit, @deadline_started_at)
					end
				end
			end

			# Capture the effective deadline from the current fiber into this
			# task. This is called at task creation time, so that the task
			# inherits the deadline that was active when it was spawned,
			# independent of any later changes to the parent.
			#
			# @private
			def capture_deadline!
				# Mark the inherited deadline as such, while preserving the original installing task and label:
				@parent_deadline = Fiber[EFFECTIVE]&.inherited
				@effective_deadline = @parent_deadline
				@observed_deadline = @parent_deadline
				@deadline_started_at = Async::Deadline.clock.now
			end

			# @attribute [Numeric | Nil] The time at which this task started, for coarse duration accounting.
			# @private
			attr :deadline_started_at

			# @returns [String] A stable identity for this task, suitable for records.
			def identity
				"#{self.class}:#{format '%#018x', object_id}"
			end

			# Install a record sink for the duration of the block.
			# @parameter recorder [#call] An object which responds to `call(record)`.
			# @yields {...} The block to execute.
			# @returns [Object] The result of the block.
			def with_deadline_recorder(recorder)
				previous = Fiber[RECORDER]
				Fiber[RECORDER] = recorder
				yield
			ensure
				Fiber[RECORDER] = previous
			end

			# @returns [#call | Nil] The current record sink, if any.
			def deadline_recorder
				Fiber[RECORDER]
			end

			# Emit a record for this task's terminal state, if a recorder is installed.
			#
			# @parameter status [Symbol] The terminal status.
			# @parameter source [Async::Deadline::Source | Nil] The effective deadline source.
			# @parameter duration [Symbol] The coarse lifetime bucket.
			# @parameter window [Symbol] The coarse deadline window bucket.
			# @private
			def emit_deadline_record(status:, source: self.observed_deadline_source, duration: :unknown, window: :unknown)
				if recorder = Fiber[RECORDER]
					record = Async::Deadline::Record.new(
						task: self.identity,
						parent: self.parent&.identity,
						status: status,
						source: source,
						duration: duration,
						window: window
					)

					recorder.call(record)
				end
			end
		end
	end
end
