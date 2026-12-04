# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/websocket/client"
require "async/websocket/server"
require "async/websocket/adapters/http"
require "async/websocket/handoff"

require "sus/fixtures/async/http/server_context"

module HandoffSpecSupport
	# Poll a predicate on the Async reactor until it returns truthy or the deadline.
	def self.wait_until(timeout: 5)
		deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout

		until (value = yield)
			raise "timed out waiting for condition" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

			sleep(0.02)
		end

		return value
	end
end

HandoffExamples = Sus::Shared("a websocket handoff contract") do
	let(:gate) {Async::Variable.new}

	let(:state) do
		{
			handoffs: [],
			handler_messages: [],
			close_callbacks: [],
		}
	end

	let(:app) do
		gate = self.gate
		state = self.state

		Protocol::HTTP::Middleware.for do |request|
			Async::WebSocket::Adapters::HTTP.open(request, handler: Async::WebSocket::Handoff) do |handoff|
				state[:handoffs] << handoff
				handoff.on_close = ->(code, reason) {state[:close_callbacks] << [code, reason]}

				# Simulate the upper layer loading project configuration before takeover.
				gate.value

				case request.path
				when "/accept"
					handoff.accept do |connection|
						while message = connection.read
							state[:handler_messages] << message.to_str
							connection.write(message)
						end
					end
				when "/reject"
					handoff.reject(Protocol::WebSocket::Error::POLICY_VIOLATION, "project access denied")
				when "/close-early"
					# The peer closes while the handoff is still pending; nothing to accept.
				end
			end or Protocol::HTTP::Response[404, {}, []]
		end
	end

	let(:websocket_client) {Async::WebSocket::Client.open(client_endpoint)}

	it "buffers early business data and delivers it exactly once after accept" do
		connection = websocket_client.connect(endpoint.authority, "/accept")

		begin
			connection.send_text("early-one")
			connection.send_binary("early-two")

			handoff = HandoffSpecSupport.wait_until do
				state[:handoffs].last&.buffered_count == 2
			end
			expect(handoff.pending?).to be == true
			expect(state[:handler_messages]).to be == []

			gate.resolve(nil)

			expect(connection.read.to_str).to be == "early-one"
			expect(connection.read.to_str).to be == "early-two"
			expect(state[:handler_messages]).to be == ["early-one", "early-two"]

			connection.send_text("late-three")
			expect(connection.read.to_str).to be == "late-three"
			expect(state[:handler_messages]).to be == ["early-one", "early-two", "late-three"]

			connection.close(Protocol::WebSocket::Error::NO_ERROR, "done")

			HandoffSpecSupport.wait_until do
				state[:handoffs].last&.close_code == Protocol::WebSocket::Error::NO_ERROR
			end
		ensure
			connection&.close
		end
	end

	it "answers early control frames and records the peer close while pending" do
		connection = websocket_client.connect(endpoint.authority, "/close-early")

		begin
			connection.send_ping("early-ping")
			connection.send_close(Protocol::WebSocket::Error::NO_ERROR, "peer-bye")

			HandoffSpecSupport.wait_until do
				state[:close_callbacks].any?
			end

			expect(state[:close_callbacks]).to include([Protocol::WebSocket::Error::NO_ERROR, "peer-bye"])
			handoff = state[:handoffs].last
			expect(handoff.close_code).to be == Protocol::WebSocket::Error::NO_ERROR
			expect(handoff.close_reason).to be == "peer-bye"
			expect(handoff.buffered_count).to be == 0

			gate.resolve(nil)
		ensure
			connection&.close
		end
	end

	it "discards early data and closes with policy violation when rejected" do
		connection = websocket_client.connect(endpoint.authority, "/reject")

		begin
			connection.send_text("must-not-be-delivered")

			HandoffSpecSupport.wait_until do
				state[:handoffs].last&.buffered_count == 1
			end
			expect(state[:handler_messages]).to be == []

			gate.resolve(nil)

			expect do
				connection.read
			end.to raise_exception(Protocol::WebSocket::ClosedError).and(
				have_attributes(code: be == Protocol::WebSocket::Error::POLICY_VIOLATION)
			)

			handoff = state[:handoffs].last
			expect(handoff.rejected?).to be == true
			expect(handoff.buffered_count).to be == 0
			expect(state[:handler_messages]).to be == []
		ensure
			connection&.close
		end
	end
end

describe Async::WebSocket::Handoff do
	include Sus::Fixtures::Async::HTTP::ServerContext

	with "http/1" do
		let(:protocol) {Async::HTTP::Protocol::HTTP1}
		it_behaves_like HandoffExamples
	end

	with "http/2" do
		let(:protocol) {Async::HTTP::Protocol::HTTP2}
		it_behaves_like HandoffExamples
	end
end
