# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "falcon/body/request_finished"
require "protocol/http/body/buffered"
require "protocol/http/response"
require "async/utilization"
require "sus/fixtures/async"

describe Falcon::Body::RequestFinished do
	include Sus::Fixtures::Async::ReactorContext
	
	let(:registry) {Async::Utilization::Registry.new}
	let(:metric) {registry.metric(:requests_active)}
	let(:body) {Protocol::HTTP::Body::Buffered.wrap("Hello World")}
	let(:response) {Protocol::HTTP::Response[200, {"content-type" => "text/plain"}, body]}
	
	with ".wrap" do
		with "non-empty body" do
			it "wraps body and decrements metric when body is closed" do
				metric.increment
				expect(metric.value).to be == 1
				
				wrapped = subject.wrap(response, metric)
				expect(wrapped).to be == response
				expect(response.body).to be_a(subject)
				expect(metric.value).to be == 1
				
				response.body.close
				expect(metric.value).to be == 0
			end
			
			it "decrements metric when body close raises" do
				body = Class.new(Protocol::HTTP::Body::Buffered) do
					def close(error = nil)
						super
						raise RuntimeError, "close failed"
					end
				end.new(["Hello World"])
				response = Protocol::HTTP::Response[200, {"content-type" => "text/plain"}, body]
				
				metric.increment
				subject.wrap(response, metric)
				
				expect do
					response.body.close
				end.to raise_exception(RuntimeError, message: be =~ /close failed/)
				
				expect(metric.value).to be == 0
			end
			
			it "decrements only once on multiple close calls" do
				metric.increment
				subject.wrap(response, metric)
				
				response.body.close
				response.body.close
				
				expect(metric.value).to be == 0
			end
			
			it "closes the underlying body in a transient task and decrements the metric after it finishes" do
				close_count = 0
				body = Class.new(Protocol::HTTP::Body::Buffered) do
					define_method(:close) do |error = nil|
						close_count += 1
						sleep(0.05)
					end
				end.new(["Hello World"])
				response = Protocol::HTTP::Response[200, {"content-type" => "text/plain"}, body]
				
				metric.increment
				subject.wrap(response, metric)
				
				# Closing should return without waiting for the body to finish:
				start = Async::Clock.now
				response.body.close
				expect(Async::Clock.now - start).to be < 0.02
				
				# The body is still closing, so the request remains active:
				expect(close_count).to be == 1
				expect(metric.value).to be == 1
				
				sleep(0.1)
				
				expect(close_count).to be == 1
				expect(metric.value).to be == 0
			end
		end
		
		with "empty body" do
			let(:body) {Protocol::HTTP::Body::Buffered.new}
			
			it "decrements immediately" do
				metric.increment
				expect(metric.value).to be == 1
				
				subject.wrap(response, metric)
				expect(metric.value).to be == 0
				expect(response.body).to be_equal(body)
			end
		end
		
		with "nil body" do
			let(:response) {Protocol::HTTP::Response[204, {}, nil]}
			
			it "decrements immediately" do
				metric.increment
				expect(metric.value).to be == 1
				
				subject.wrap(response, metric)
				expect(metric.value).to be == 0
			end
		end
		
		with "nil message" do
			it "decrements immediately and returns nil" do
				metric.increment
				expect(subject.wrap(nil, metric)).to be == nil
				expect(metric.value).to be == 0
			end
		end
	end
	
	with "#rewindable?" do
		it "returns false" do
			subject.wrap(response, metric)
			expect(response.body).not.to be(:rewindable?)
		end
	end
	
	with "#rewind" do
		it "returns false" do
			subject.wrap(response, metric)
			expect(response.body.rewind).to be == false
		end
	end
end
