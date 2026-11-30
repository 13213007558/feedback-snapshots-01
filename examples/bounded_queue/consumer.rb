#!/usr/bin/env ruby
# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async"
require "async/bounded_queue"
require "async/consumer"

Async do
	# Capacity is one: an item being validated still occupies the only slot.
	queue = Async::BoundedQueue.new(1)
	
	# A version gate: only version 2 jobs can be handled.
	validator = ->(job) do
		sleep(0.01) # model asynchronous validation
		job.fetch(:version) == 2
	end
	
	processed = []
	consumer = Async::Consumer.new(queue, validator: validator) do |job|
		processed << job
		puts "handled #{job.inspect}"
	end
	
	# An unsupported version is refused with a terminal receipt:
	queue << {name: "report", version: 1}
	result = consumer.consume
	puts "refused: #{result.inspect}" if result.is_a?(Async::BoundedQueue::Rejection)
	
	# Capacity is now free, so a supported job can be enqueued and handled:
	queue << {name: "report", version: 2}
	consumer.consume
	
	puts "processed: #{processed.inspect}"
end
