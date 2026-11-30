# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/body/receipt"
require "protocol/http/body/digestable"
require "protocol/http/body/completable"

require "digest/sha2"

# A body which records how many bytes were read from it and how many times it was closed.
class ReceiptCountingBody < Protocol::HTTP::Body::Readable
	def initialize(chunks, length: nil, error_after: nil, close_error: nil)
		@chunks = chunks
		@length = length
		@error_after = error_after
		@close_error = close_error
		
		@index = 0
		@bytes = 0
		@closes = 0
	end
	
	# @attribute [Integer] The number of bytes read from this body.
	attr :bytes
	
	# @attribute [Integer] The number of times {#close} was invoked.
	attr :closes
	
	def length
		@length
	end
	
	def empty?
		@index >= @chunks.size
	end
	
	def ready?
		true
	end
	
	def read
		if chunk = @chunks[@index]
			@index += 1
			@bytes += chunk.bytesize
			
			return chunk
		elsif @error_after
			raise @error_after
		end
	end
	
	def close(error = nil)
		@closes += 1
		
		raise @close_error if @close_error
	end
end

describe Protocol::HTTP::Body::Receipt do
	it "reports a complete delivery" do
		receipt = subject.new(subject::COMPLETE, digest: "abc", bytes: 3, length: 3)
		
		expect(receipt).to be(:complete?)
		expect(receipt).to be(:success?)
		expect(receipt).not.to be(:incomplete?)
		expect(receipt.digest).to be == "abc"
	end
	
	it "reports an abandoned delivery" do
		receipt = subject.new(subject::ABANDONED, bytes: 5, length: 10)
		
		expect(receipt).to be(:abandoned?)
		expect(receipt).not.to be(:complete?)
		expect(receipt.digest).to be_nil
	end
	
	it "reports a failed delivery" do
		error = RuntimeError.new("Oh no!")
		receipt = subject.new(subject::FAILED, bytes: 5, length: 10, error: error)
		
		expect(receipt).to be(:failed?)
		expect(receipt).not.to be(:complete?)
		expect(receipt.error).to be == error
		expect(receipt.digest).to be_nil
	end
	
	it "reports a length mismatch" do
		receipt = subject.new(subject::MISMATCH, bytes: 9, length: 10)
		
		expect(receipt).to be(:mismatch?)
		expect(receipt).not.to be(:complete?)
		expect(receipt.digest).to be_nil
	end
	
	with "#==" do
		it "compares receipts by value" do
			expect(subject.new(subject::COMPLETE, digest: "abc", bytes: 3, length: 3)).to be == subject.new(subject::COMPLETE, digest: "abc", bytes: 3, length: 3)
			expect(subject.new(subject::COMPLETE, digest: "abc", bytes: 3, length: 3)).not.to be == subject.new(subject::ABANDONED, bytes: 3, length: 3)
		end
	end
	
	with "#as_json" do
		it "serializes the receipt" do
			error = RuntimeError.new("Oh no!")
			receipt = subject.new(subject::FAILED, bytes: 5, length: 10, error: error)
			
			expect(receipt.as_json).to have_keys(
				status: be == :failed,
				digest: be_nil,
				bytes: be == 5,
				length: be == 10,
				error: be == "Oh no!"
			)
		end
	end
end

describe "a stacked delivery" do
	StackedDelivery = Sus::Shared("a stacked delivery") do |order|
		let(:source) {ReceiptCountingBody.new(["Hello", "World"], length: 10)}
		let(:outer) {build(source, order)}
		
		def digestable_for(body)
			body.is_a?(Protocol::HTTP::Body::Digestable) ? body : body.body
		end
		
		def completable_for(body)
			body.is_a?(Protocol::HTTP::Body::Completable) ? body : body.body
		end
		
		def build(source, order)
			case order
			when :digestable_over_completable
				Protocol::HTTP::Body::Digestable.new(Protocol::HTTP::Body::Completable.new(source, nil))
			when :completable_over_digestable
				Protocol::HTTP::Body::Completable.new(Protocol::HTTP::Body::Digestable.new(source), nil)
			end
		end
		
		with "a complete read" do
			it "publishes a complete receipt which matches the delivered bytes" do
				delivered = []
				outer.each{|chunk| delivered << chunk}
				
				receipt = outer.receipt
				digest_receipt = digestable_for(outer).receipt
				
				expect(receipt).to be(:complete?)
				expect(digest_receipt).to be(:complete?)
				expect(digest_receipt.digest).to be == Digest::SHA256.hexdigest("HelloWorld")
				expect(receipt.digest).to be_nil unless digestable_for(outer).equal?(outer)
				expect(receipt.bytes).to be == 10
				expect(receipt.length).to be == 10
				
				expect(delivered.join).to be == "HelloWorld"
				expect(source.bytes).to be == delivered.join.bytesize
				expect(source.closes).to be == 1
			end
			
			it "notifies subscribers exactly once, even after repeated close" do
				receipts = []
				outer.subscribe{|receipt| receipts << receipt}
				
				outer.join
				
				receipt = outer.receipt
				
				outer.close
				outer.close
				
				expect(receipts.size).to be == 1
				expect(receipts.first).to be_equal(receipt)
				expect(outer.receipt).to be_equal(receipt)
				
				# The close is still forwarded to the source:
				expect(source.closes).to be == 3
			end
			
			it "notifies a late subscriber immediately" do
				outer.join
				
				receipts = []
				outer.subscribe{|receipt| receipts << receipt}
				
				expect(receipts.size).to be == 1
				expect(receipts.first).to be_equal(outer.receipt)
			end
		end
		
		with "a consumer stopping early" do
			it "publishes an abandoned receipt without a digest" do
				delivered = []
				delivered << outer.read
				
				outer.close
				
				receipt = outer.receipt
				
				expect(delivered).to be == ["Hello"]
				expect(digestable_for(outer).receipt.digest).to be_nil
				expect(receipt).to be(:abandoned?)
				expect(receipt).not.to be(:complete?)
				expect(receipt.digest).to be_nil
				expect(receipt.bytes).to be == 5
				
				expect(source.bytes).to be == 5
				expect(source.closes).to be == 1
			end
		end
		
		with "the source failing after delivering all bytes" do
			it "publishes a failed receipt without a digest" do
				error = RuntimeError.new("The stream failed at the end.")
				source = ReceiptCountingBody.new(["Hello", "World"], length: 10, error_after: error)
				outer = build(source, order)
				
				delivered = []
				
				expect do
					outer.each{|chunk| delivered << chunk}
				end.to raise_exception(RuntimeError, message: be == error.message)
				
				receipt = outer.receipt
				
				expect(delivered.join).to be == "HelloWorld"
				expect(digestable_for(outer).receipt.digest).to be_nil
				expect(receipt).to be(:failed?)
				expect(receipt).not.to be(:complete?)
				expect(receipt.digest).to be_nil
				expect(receipt.error).to be == error
				expect(receipt.bytes).to be == 10
				
				expect(source.bytes).to be == 10
				expect(source.closes).to be == 1
			end
		end
		
		with "the source ending before the declared length" do
			it "publishes a mismatch receipt without a digest" do
				source = ReceiptCountingBody.new(["Hello", "World"], length: 11)
				outer = build(source, order)
				
				outer.join
				
				receipt = outer.receipt
				
				expect(digestable_for(outer).receipt.digest).to be_nil
				expect(receipt).to be(:mismatch?)
				expect(receipt).not.to be(:complete?)
				expect(receipt.digest).to be_nil
				expect(receipt.bytes).to be == 10
				expect(receipt.length).to be == 11
				
				expect(source.closes).to be == 1
			end
		end
		
		with "the source ending after the declared length" do
			it "publishes a mismatch receipt without a digest" do
				source = ReceiptCountingBody.new(["Hello", "World!"], length: 10)
				outer = build(source, order)
				
				outer.join
				
				receipt = outer.receipt
				
				expect(digestable_for(outer).receipt.digest).to be_nil
				expect(receipt).to be(:mismatch?)
				expect(receipt.digest).to be_nil
				expect(receipt.bytes).to be == 11
				expect(receipt.length).to be == 10
			end
		end
		
		with "a receipt subscriber raising an error" do
			it "does not change the original close error or prevent the source from closing" do
				error = RuntimeError.new("The source failed to close.")
				source = ReceiptCountingBody.new(["Hello"], length: 5, close_error: error)
				outer = build(source, order)
				
				outer.read
				
				subscriber_error = RuntimeError.new("The subscriber failed.")
				outer.subscribe{|receipt| raise subscriber_error}
				
				expect do
					outer.close
				end.to raise_exception(RuntimeError, message: be == error.message)
				
				expect(source.closes).to be == 1
				expect(outer.receipt).to be(:failed?)
				expect(outer.receipt.error).to be == error
				expect(outer.callback_error).to be == subscriber_error
			end
			
			it "invokes completion callbacks which raise without changing the close error" do
				callback_error = RuntimeError.new("The callback failed.")
				error = RuntimeError.new("The consumer failed.")
				source = ReceiptCountingBody.new(["Hello", "World"], length: 10)
				
				outer = if order == :digestable_over_completable
					Protocol::HTTP::Body::Digestable.new(Protocol::HTTP::Body::Completable.new(source, proc{raise callback_error}))
				else
					Protocol::HTTP::Body::Completable.new(Protocol::HTTP::Body::Digestable.new(source), proc{raise callback_error})
				end
				
				outer.read
				
				expect do
					outer.close(error)
				end.not.to raise_exception
				
				# The callback error is recorded, but the source is still closed and the receipt describes the original error:
				expect(source.closes).to be == 1
				expect(outer.receipt).to be(:failed?)
				expect(outer.receipt.error).to be == error
				expect(completable_for(outer).callback_error).to be == callback_error
			end
			
			it "preserves an error passed to close" do
				error = RuntimeError.new("The consumer failed.")
				outer = build(source, order)
				
				outer.read
				
				outer.subscribe{|receipt| raise "The subscriber failed."}
				outer.close(error)
				
				expect(source.closes).to be == 1
				expect(outer.receipt).to be(:failed?)
				expect(outer.receipt.error).to be == error
				expect(outer.callback_error.message).to be == "The subscriber failed."
			end
		end
	end
	
	with "digestable over completable" do
		it_behaves_like StackedDelivery, :digestable_over_completable
	end
	
	with "completable over digestable" do
		it_behaves_like StackedDelivery, :completable_over_digestable
	end
end
