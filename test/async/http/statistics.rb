# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2018-2024, by Samuel Williams.

require "async/http/statistics"
require "protocol/http/body/buffered"
require "sus/fixtures/async/http"

describe Async::HTTP::Statistics do
	include Sus::Fixtures::Async::HTTP::ServerContext
	
	let(:app) do
		Protocol::HTTP::Middleware.for do |request|
			statistics = subject.start
			
			response = Protocol::HTTP::Response[200, {}, ["Hello ", "World!"]]
			
			statistics.wrap(response) do |statistics, error|
				expect(statistics.sent).to be == 12
				expect(error).to be_nil
			end.tap do |response|
				expect(response.body).to receive(:complete_statistics)
			end
		end
	end
	
	it "client can get resource" do
		response = client.get("/")
		expect(response.read).to be == "Hello World!"

		expect(response).to be(:success?)
	end
end

describe Async::HTTP::Body::Statistics do
	let(:start_time) {Async::Clock.now}
	let(:body) {Protocol::HTTP::Body::Buffered.wrap("Hello World!")}

	it "completes statistics once when fully read and then closed" do
		completions = []

		statistics = subject.new(start_time, body, proc{|statistics, error| completions << error})

		expect(statistics.read).to be == "Hello World!"
		expect(statistics.read).to be_nil

		# Redundant closes, e.g. after the connection has been reused, must not generate additional completions:
		statistics.close
		statistics.close

		expect(completions).to be == [nil]
		expect(statistics.sent).to be == 12
		expect(statistics.total_duration).not.to be_nil
	end

	it "completes statistics once when closed with an error and then closed again" do
		completions = []
		error = IOError.new("cancelled")

		statistics = subject.new(start_time, body, proc{|statistics, error| completions << error})

		statistics.close(error)

		end_time = statistics.end_time

		# A late close, e.g. after a cancellation, must not overwrite the original record:
		statistics.close

		expect(completions).to be == [error]
		expect(statistics.end_time).to be == end_time
	end
end
