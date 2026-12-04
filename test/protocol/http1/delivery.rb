# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http1/delivery"

describe Protocol::HTTP1::Delivery do
	with "fixed delivery" do
		it "approves a fixed form with the approved length" do
			delivery = Protocol::HTTP1::Delivery.fixed(11)
			
			expect(delivery).to be(:approve?, Protocol::HTTP1::Delivery::FIXED, 11)
			expect(delivery).not.to be(:approve?, Protocol::HTTP1::Delivery::FIXED, 12)
		end
		
		it "approves an empty form as a zero length fixed response" do
			delivery = Protocol::HTTP1::Delivery.fixed(0)
			
			expect(delivery).to be(:approve?, Protocol::HTTP1::Delivery::EMPTY)
		end
		
		it "does not approve a streamed form" do
			delivery = Protocol::HTTP1::Delivery.fixed(11)
			
			expect(delivery).not.to be(:approve?, Protocol::HTTP1::Delivery::CHUNKED)
			expect(delivery).not.to be(:approve?, Protocol::HTTP1::Delivery::CLOSE)
		end
	end
	
	with "stream delivery" do
		it "approves streamed forms" do
			delivery = Protocol::HTTP1::Delivery.stream
			
			expect(delivery).to be(:approve?, Protocol::HTTP1::Delivery::CHUNKED)
			expect(delivery).to be(:approve?, Protocol::HTTP1::Delivery::CLOSE)
		end
		
		it "does not approve a fixed form" do
			delivery = Protocol::HTTP1::Delivery.stream
			
			expect(delivery).not.to be(:approve?, Protocol::HTTP1::Delivery::FIXED, 11)
			expect(delivery).not.to be(:approve?, Protocol::HTTP1::Delivery::EMPTY)
		end
	end
end
