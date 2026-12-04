# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/body/readable"
require "protocol/http/body/buffered"
require "protocol/http/request"
require "protocol/http/headers"

require "protocol/rack/input"
require "protocol/rack/constants"

module Protocol
	module Rack
		module Adapter
			# A genuinely single-shot, non-rewindable request body.
			#
			# It yields its single chunk once and then reports end-of-stream, modelling a streaming upload that cannot be buffered or rewound.
			class SingleShotBody < ::Protocol::HTTP::Body::Readable
				def initialize(chunk)
					@chunk = chunk
					@consumed = false
				end

				# Whether any input remains.
				#
				# @returns [Boolean] `true` once the single chunk has been consumed.
				def empty?
					@consumed
				end

				# Whether the stream can be rewound. A single-shot stream cannot.
				#
				# @returns [Boolean] Always `false`.
				def rewindable?
					false
				end

				# Rewinding a single-shot stream is not supported.
				#
				# @returns [Boolean] Always `false`.
				def rewind
					false
				end

				# Yield the chunk once, then report end-of-stream on every subsequent read.
				#
				# @returns [String | Nil] The buffered chunk on the first read, otherwise `nil`.
				def read
					if @consumed
						nil
					else
						@consumed = true
						@chunk
					end
				end
			end

			# Shared expectations for how an adapter exposes `rack.input` to the application.
			#
			# The same small request body is driven through the adapter's real entry point ({Generic.wrap}), once as a single-shot stream and once as a normal rewindable body. The application records the results of its own attempts to read, rewind and close the input, so that Rack 2 (rewindable contract) and Rack 3 (single-shot permitted) can be checked against the same scenario.
			HandlesRequestBodyInput = Sus::Shared("handles request body input") do
				# The identical, small request body used for every scenario.
				let(:request_body) {"Hello World!"}

				# Everything the application observed about `rack.input`.
				let(:observations) {Hash.new}

				# A Rack application that probes the input stream exactly once per request.
				let(:app) do
					lambda do |env|
						input = env[RACK_INPUT]
						observations[:input] = input
						observations[:rewindable?] = input.rewindable?

						# The application's single approved read of the request body:
						observations[:first_read] = input.read

						# It then asks whether it can go back and read again:
						observations[:rewind] = input.rewind

						# And attempts a second read, which must stay empty for a single-shot stream:
						observations[:second_read] = input.read

						input.close
						observations[:closed?] = input.closed?

						[200, {}, ["ok"]]
					end
				end

				let(:adapter) {subject.wrap(app)}

				def build_request(body, content_type)
					headers = ::Protocol::HTTP::Headers.new
					headers["content-type"] = content_type

					::Protocol::HTTP::Request.new(
						"https", "example.com", "POST", "/", "HTTP/1.1", headers, body
					)
				end

				with "a single-shot request body" do
					let(:body) {SingleShotBody.new(request_body)}
					let(:request) {build_request(body, "application/json")}

					it "exposes the body through a Protocol::Rack::Input" do
						adapter.call(request)

						expect(observations[:input]).to be_a(::Protocol::Rack::Input)
					end

					it "reports that the input is not rewindable" do
						adapter.call(request)

						expect(observations[:rewindable?]).to be == false
					end

					it "allows the body to be read exactly once" do
						adapter.call(request)

						expect(observations[:first_read]).to be == request_body
						expect(observations[:rewind]).to be == false
						expect(observations[:second_read]).to be == ""
					end

					it "can be closed by the application" do
						adapter.call(request)

						expect(observations[:closed?]).to be == true
						expect(body).to be(:empty?)
					end
				end

				with "a normal rewindable request body" do
					let(:body) {::Protocol::HTTP::Body::Buffered.wrap(request_body)}
					let(:request) {build_request(body, "application/json")}

					it "reports that the input is rewindable" do
						adapter.call(request)

						expect(observations[:rewindable?]).to be == true
					end

					it "keeps the body available after rewinding" do
						adapter.call(request)

						expect(observations[:first_read]).to be == request_body
						expect(observations[:rewind]).to be == true
						expect(observations[:second_read]).to be == request_body
					end

					it "can be closed by the application" do
						adapter.call(request)

						expect(observations[:closed?]).to be == true
					end
				end
			end
		end
	end
end
