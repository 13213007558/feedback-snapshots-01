# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2025, by Samuel Williams.

require "async/container/notify/socket"

describe Async::Container::Notify::Socket do
	with ".open!" do
		it "can open a socket" do
			socket = subject.open!({subject::NOTIFY_SOCKET => "test"})
			
			expect(socket).to have_attributes(path: be == "test")
		end
	end
	
	with ".generate_identity" do
		it "generates distinct startup identities" do
			first = subject.generate_identity
			second = subject.generate_identity
			
			expect(first).to be_a(String)
			expect(second).to be_a(String)
			expect(first).not.to be == second
		end
	end
	
end
