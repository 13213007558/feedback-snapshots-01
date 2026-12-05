# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Samuel Williams.

require_relative "../../../../async/pool/controller"

Traces::Provider(Async::Pool::Controller) do
	# The public fields of a capacity receipt, suitable for trace attributes. This deliberately excludes the resource
	# object itself: only the opaque identity and the public kind/outcome names are exposed.
	def capacity_receipt_attributes(receipt)
		attributes = {
			"capacity.kind" => receipt.kind_name,
			"capacity.outcome" => receipt.outcome_name,
			"capacity.sequence" => receipt.sequence,
		}
		
		if receipt.resource_id
			attributes["capacity.resource_id"] = receipt.resource_id.to_s
		end
		
		receipt.metadata.each do |key, value|
			attributes["capacity.#{key}"] = value.to_s
		end
		
		return attributes
	end
	
	# Receipts which belong to each provider span. This keeps a span from reporting a nested event (e.g. the release
	# performed by an `acquire` block) as if it were the acquisition itself.
	ACQUIRE_KINDS = %i[created creation_failed idle_reused waited].freeze
	RELEASE_KINDS = %i[returned].freeze
	CLOSE_KINDS = %i[pruned drained retired].freeze
	
	# @returns [Integer] The number of receipts recorded so far, used as a boundary marker.
	def capacity_receipt_mark
		return 0 unless recording_capacity_receipts?
		
		capacity_receipts.size
	end
	
	# @parameter kinds [Array(Symbol)] The receipt kinds which belong to the span.
	# @parameter mark [Integer] The receipt count before the event began.
	# @returns [Array(CapacityReceipt)] The receipts produced by this event.
	def capacity_receipts_for(kinds, mark)
		return [] unless recording_capacity_receipts?
		
		receipts = capacity_receipts
		return (receipts[mark..] || []).select{|receipt| kinds.include?(receipt.kind)}
	end
	
	# Record the receipts produced by this event on the given span.
	#
	# @parameter span [Object | Nil] The span yielded by the traces backend, if any.
	# @parameter kinds [Array(Symbol)] The receipt kinds which belong to this span.
	# @parameter mark [Integer] The receipt count before the event began.
	def trace_capacity_receipts(span, kinds, mark)
		return unless span
		
		capacity_receipts_for(kinds, mark).each do |receipt|
			capacity_receipt_attributes(receipt).each do |key, value|
				span[key] = value
			end
		end
	end
	
	def create_resource(...)
		attributes = {
			concurrency: @guard.limit,
		}
		
		attributes.merge!(@tags) if @tags
		
		mark = capacity_receipt_mark
		Traces.trace("async.pool.create", attributes: attributes) do |span|
			begin
				super
			ensure
				trace_capacity_receipts(span, ACQUIRE_KINDS, mark)
			end
		end
	end
	
	def drain(...)
		attributes = {
			size: @resources.size,
		}
		
		attributes.merge!(@tags) if @tags
		
		mark = capacity_receipt_mark
		Traces.trace("async.pool.drain", attributes: attributes) do |span|
			result = super
			trace_capacity_receipts(span, CLOSE_KINDS, mark)
			result
		end
	end
	
	def acquire(...)
		attributes = {
			size: @resources.size,
			limit: @limit,
		}
		
		attributes.merge!(@tags) if @tags
		
		mark = capacity_receipt_mark
		Traces.trace("async.pool.acquire", attributes: attributes) do |span|
			begin
				super
			ensure
				trace_capacity_receipts(span, ACQUIRE_KINDS, mark)
			end
		end
	end
	
	def release(...)
		attributes = {
			size: @resources.size,
		}
		
		attributes.merge!(@tags) if @tags
		
		mark = capacity_receipt_mark
		Traces.trace("async.pool.release", attributes: attributes) do |span|
			result = super
			trace_capacity_receipts(span, RELEASE_KINDS, mark)
			result
		end
	end
	
	def retire(...)
		attributes = {
			size: @resources.size,
		}
		
		attributes.merge!(@tags) if @tags
		
		mark = capacity_receipt_mark
		Traces.trace("async.pool.retire", attributes: attributes) do |span|
			result = super
			trace_capacity_receipts(span, CLOSE_KINDS, mark)
			result
		end
	end
	
	def prune(...)
		attributes = {
			size: @resources.size,
		}
		
		attributes.merge!(@tags) if @tags
		
		mark = capacity_receipt_mark
		Traces.trace("async.pool.prune", attributes: attributes) do |span|
			result = super
			trace_capacity_receipts(span, CLOSE_KINDS, mark)
			result
		end
	end
end
