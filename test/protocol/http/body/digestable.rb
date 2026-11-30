# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2026, by Samuel Williams.

require "protocol/http/body/digestable"
require "protocol/http/body/buffered"
require "protocol/http/request"

describe Protocol::HTTP::Body::Digestable do
	let(:source) {Protocol::HTTP::Body::Buffered.new}
	let(:body) {subject.new(source)}
	
	with ".wrap" do
		let(:source) {Protocol::HTTP::Body::Buffered.wrap("HelloWorld")}
		let(:message) {Protocol::HTTP::Request.new(nil, nil, "GET", "/", nil, Protocol::HTTP::Headers.new, body)}
		
		it "can wrap a message" do
			Protocol::HTTP::Body::Digestable.wrap(message) do |digestable|
				expect(digestable).to have_attributes(
					digest: be == "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4",
				)
			end
			
			expect(message.body.join).to be == "HelloWorld"
		end
	end
	
	with "#digest" do
		def before
			source.write "Hello"
			source.write "World"
			
			super
		end
		
		it "can compute digest" do
			2.times{body.read}
			
			expect(body.digest).to be == "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"
		end
		
		it "can recompute digest" do
			expect(body.read).to be == "Hello"
			expect(body.digest).to be == "185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969"
			
			expect(body.read).to be == "World"
			expect(body.digest).to be == "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"
			
			expect(body.etag).to be == '"872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"'
			expect(body.etag(weak: true)).to be == 'W/"872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"'
		end
	end
	
	with "#receipt" do
		def before
			source.write "Hello"
			source.write "World"
			
			super
		end
		
		it "is not available before the body is closed" do
			body.read
			
			expect(body.receipt).to be_nil
		end
		
		it "is complete only after the body is read to the end and closed" do
			2.times{body.read}
			
			expect(body.receipt).to be_nil
			
			body.read
			body.close
			
			expect(body.receipt).to be(:complete?)
			expect(body.receipt.digest).to be == "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"
			expect(body.receipt.bytes).to be == 10
		end
		
		it "is abandoned when closed early" do
			body.read
			body.close
			
			expect(body.receipt).to be(:abandoned?)
			expect(body.receipt.digest).to be_nil
			expect(body.receipt.bytes).to be == 5
		end
	end
	
	with "#subscribe" do
		def before
			source.write "Hello"
			source.write "World"
			
			super
		end
		
		it "invokes the subscriber when the body is closed" do
			receipts = []
			body.subscribe{|receipt| receipts << receipt}
			
			expect(receipts).to be(:empty?)
			
			body.join
			
			expect(receipts.size).to be == 1
			expect(receipts.first).to be_equal(body.receipt)
		end
		
		it "invokes a late subscriber immediately" do
			body.join
			
			receipts = []
			body.subscribe{|receipt| receipts << receipt}
			
			expect(receipts.size).to be == 1
			expect(receipts.first).to be_equal(body.receipt)
		end
	end
	
	with "#as_json" do
		it "includes digest information" do
			expect(body.as_json).to have_keys(
				class: be == "Protocol::HTTP::Body::Digestable",
				digest_class: be == "Digest::SHA256",
				callback: be == nil,
				bytes: be == 0,
				receipt: be_nil
			)
		end
		
		with "callback" do
			let(:callback) {proc{puts "digest complete"}}
			let(:body) {subject.new(source, Digest::SHA256.new, callback)}
			
			it "includes callback information" do
				expect(body.as_json).to have_keys(
					class: be == "Protocol::HTTP::Body::Digestable",
					digest_class: be == "Digest::SHA256",
					callback: be =~ /Proc/
				)
			end
		end
	end
end
