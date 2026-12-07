# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http1/connection"
require "stringio"
require "json"

begin
	require "traces"
	require "traces/backend/capture"
	TRACES_AVAILABLE = true
rescue LoadError
	TRACES_AVAILABLE = false
end

describe Protocol::HTTP1::Diagnostic do
	let(:rule) do
		Protocol::HTTP1::Diagnostic.new(
			name: "billing-proxy.read",
			fields: ["X-Billing-Internal-No", "x-billing-secret"]
		)
	end

	it "projects protected field values without mutating the input" do
		headers = Protocol::HTTP::Headers.new([
			["X-Billing-Internal-No", "INTERNAL-1"],
			["X-Other", "keep"]
		])

		expect(rule.project_headers(headers)).to be == [
			["X-Billing-Internal-No", "[REDACTED]"],
			["X-Other", "keep"]
		]

		# The business headers are untouched:
		expect(headers.fields).to be == [
			["X-Billing-Internal-No", "INTERNAL-1"],
			["X-Other", "keep"]
		]
	end

	it "matches field names case-insensitively" do
		expect(rule.protected_field?("x-billing-internal-no")).to be == true
		expect(rule.protected_field?("X-BILLING-SECRET")).to be == true
		expect(rule.protected_field?("x-billing-account")).to be == false
	end

	it "supports a unified shared field name mapping" do
		mapped = Protocol::HTTP1::Diagnostic.new(
			fields: ["x-internal-id"],
			rename: {"x-internal-id" => "x-shared-reference"}
		)

		expect(mapped.project_field("X-Internal-Id", "42")).to be == ["x-shared-reference", "[REDACTED]"]
	end

	it "keeps the original field name when no rename is configured" do
		expect(rule.project_field("X-Billing-Internal-No", "1")).to be == ["X-Billing-Internal-No", "[REDACTED]"]
	end

	it "sanitizes well-formed and malformed header lines" do
		expect(rule.redact_header_line("X-Billing-Internal-No: INTERNAL-1"))
			.to be == "X-Billing-Internal-No: [REDACTED]"

		malformed = rule.redact_header_line("X-Billing-Internal-No INTERNAL-1")
		expect(malformed.include?("INTERNAL-1")).to be == false
		expect(malformed.include?("[REDACTED]")).to be == true

		message = "Could not parse header: \"X-Billing-Internal-No: INTERNAL-1\""
		sanitized = rule.sanitize(message)
		expect(sanitized.include?("INTERNAL-1")).to be == false
		expect(sanitized.include?("[REDACTED]")).to be == true
	end

	it "exposes the unified read name" do
		expect(rule.read_name).to be == "billing-proxy.read"
	end

	it "defaults to a rule that protects no fields" do
		expect(Protocol::HTTP1::Diagnostic.default.protected_field?("anything")).to be == false
		expect(Protocol::HTTP1::Diagnostic.default.project_hash("X" => "y")).to be == {"X" => "y"}
	end
end

describe Protocol::HTTP1::Connection do
	let(:secret) { "BILL-INT-2026-57407" }
	let(:checksum) { "sha256:9f86d081-checksum" }
	let(:read_name) { "billing-proxy.http1-response" }
	let(:rule) do
		Protocol::HTTP1::Diagnostic.new(name: read_name, fields: ["x-billing-internal-no"])
	end

	def chunked_response_bytes(secret:, checksum:)
		body = "{\"invoice\":\"INV-1\"}"
		buffer = +"HTTP/1.1 200 OK\r\n"
		buffer << "Content-Type: application/json\r\n"
		buffer << "X-Billing-Account: ACCT-000123\r\n"
		buffer << "X-Billing-Internal-No: #{secret}\r\n"
		buffer << "Trailer: X-Billing-Checksum\r\n"
		buffer << "Transfer-Encoding: chunked\r\n\r\n"
		buffer << "#{body.bytesize.to_s(16).upcase}\r\n#{body}\r\n"
		buffer << "0\r\nX-Billing-Checksum: #{checksum}\r\n\r\n"
		return buffer.b
	end

	it "keeps business headers and the late checksum trailer raw" do
		stream = StringIO.new(chunked_response_bytes(secret: secret, checksum: checksum))
		connection = Protocol::HTTP1::Connection.new(stream, state: :open, diagnostic: rule)

		_version, status, _reason, headers, body = connection.read_response("GET")

		expect(status).to be == 200
		expect(headers.fields.assoc("X-Billing-Internal-No").last).to be == secret
		expect(headers["x-billing-account"].to_s).to be == "ACCT-000123"

		expect(body.read).to be == "{\"invoice\":\"INV-1\"}"
		expect(body.read).to be_nil

		# The late verification summary is delivered to the business reader unchanged:
		expect(headers["x-billing-checksum"].to_s).to be == checksum
		expect(headers["x-billing-internal-no"].to_s).to be == secret
	end

	it "attaches the shared rule by keyword and allows reassignment" do
		connection = Protocol::HTTP1::Connection.new(StringIO.new(""), diagnostic: rule)
		expect(connection.diagnostic).to be == rule

		custom = Protocol::HTTP1::Diagnostic.new(name: "other")
		connection.diagnostic = custom
		expect(connection.diagnostic).to be == custom

		default_connection = Protocol::HTTP1::Connection.new(StringIO.new(""))
		expect(default_connection.diagnostic).to be == Protocol::HTTP1::Diagnostic.default
	end

	it "sanitizes parse errors that embed a protected header line" do
		stream = StringIO.new("HTTP/1.1 200 OK\r\nX-Billing-Internal-No #{secret}\r\n\r\n")
		connection = Protocol::HTTP1::Connection.new(stream, state: :open, diagnostic: rule)
		connection.read_response_line

		error = nil
		begin
			connection.read_headers
		rescue Protocol::HTTP1::BadHeader => captured
			error = captured
		end

		expect(error).to be_a(Protocol::HTTP1::BadHeader)
		expect(error.message.include?(secret)).to be == false
		expect(error.message.include?("[REDACTED]")).to be == true
	end

	it "sanitizes invalid header value diagnostics for protected fields" do
		connection = Protocol::HTTP1::Connection.new(StringIO.new(""), diagnostic: rule)

		error = nil
		begin
			connection.write_header("X-Billing-Internal-No", "bad\rvalue")
		rescue Protocol::HTTP1::BadHeader => captured
			error = captured
		end

		expect(error).to be_a(Protocol::HTTP1::BadHeader)
		expect(error.message.include?("bad\rvalue")).to be == false
		expect(error.message.include?("[REDACTED]")).to be == true
	end

	it "covers the application early-termination path" do
		stream = StringIO.new(chunked_response_bytes(secret: secret, checksum: checksum))
		connection = Protocol::HTTP1::Connection.new(stream, state: :open, diagnostic: rule)

		_version, _status, _reason, headers, body = connection.read_response("GET")
		expect(headers["x-billing-internal-no"].to_s).to be == secret

		expect(body.read).to be == "{\"invoice\":\"INV-1\"}"

		# The application ends reading before the terminal chunk and trailer:
		body.close
		expect(connection).to be(:half_closed_remote?)

		error = nil
		begin
			body.read
		rescue EOFError => captured
			error = captured
		end

		expect(error).to be_a(EOFError)
		expect(rule.sanitize(error.message).include?(secret)).to be == false
	end

	if TRACES_AVAILABLE
		describe "trace egress" do
			before do
				Traces.singleton_class.prepend(Traces::Backend::Capture::Interface)
				require "traces/provider/protocol/http1/connection"
			end

			def captured_read_spans(mark)
				Traces::Backend::Capture.spans[mark..].select do |span|
					span.name == "protocol.http1.connection.read_response"
				end
			end

			it "projects headers and uses one unified read name for complete and early reads" do
				spans_by_scenario = []

				[false, true].each do |early|
					mark = Traces::Backend::Capture.spans.size
					stream = StringIO.new(chunked_response_bytes(secret: secret, checksum: checksum))
					connection = Protocol::HTTP1::Connection.new(stream, state: :open, diagnostic: rule)
					_version, _s, _r, headers, body = connection.read_response("GET")

					if early
						body.read
						body.close
					else
						while chunk = body.read
							# drain the complete response including trailers
						end
						expect(headers["x-billing-checksum"].to_s).to be == checksum
					end

					spans_by_scenario << captured_read_spans(mark)
				end

				expect(spans_by_scenario.size).to be == 2

				spans_by_scenario.each do |spans|
					expect(spans.size).to be == 1
					span = spans.first

					expect(span.attributes["read.name"]).to be == read_name
					headers_attribute = span.attributes["headers"]
					expect(headers_attribute["X-Billing-Internal-No"]).to be == "[REDACTED]"
					expect(JSON.generate(span.attributes).include?(secret)).to be == false
				end
			end

			it "sanitizes error annotations on trace spans" do
				mark = Traces::Backend::Capture.spans.size
				stream = StringIO.new("HTTP/1.1 200 OK\r\nX-Billing-Internal-No #{secret}\r\n\r\n")
				connection = Protocol::HTTP1::Connection.new(stream, state: :open, diagnostic: rule)

				begin
					connection.read_response("GET")
				rescue Protocol::HTTP1::BadHeader
					# expected: the malformed header line carries the protected number
				end

				error_span = Traces::Backend::Capture.spans[mark..].find do |span|
					span.name == "protocol.http1.connection.read_response" && span.attributes["error.message"]
				end

				expect(error_span.nil?).to be == false
				expect(error_span.attributes["error.message"].include?(secret)).to be == false
				expect(error_span.attributes["error.type"]).to be == "Protocol::HTTP1::BadHeader"
			end

			it "projects response headers and trailers on write traces" do
				mark = Traces::Backend::Capture.spans.size
				stream = StringIO.new("".b)
				connection = Protocol::HTTP1::Connection.new(stream, state: :idle, diagnostic: rule)
				connection.open!

				connection.write_response("HTTP/1.1", 200, {
					"X-Billing-Internal-No" => secret,
					"X-Billing-Account" => "ACCT-000123"
				})

				# The trailer hash is a diagnostic attribute of the write_body span;
				# it must pass through the same shared rule.
				connection.write_body("HTTP/1.1", nil, false, {
					"X-Billing-Internal-No" => secret,
					"X-Billing-Checksum" => checksum
				})

				spans = Traces::Backend::Capture.spans[mark..]
				write_response_span = spans.find {|span| span.name == "protocol.http1.connection.write_response"}
				write_body_span = spans.find {|span| span.name == "protocol.http1.connection.write_body"}

				expect(write_response_span.attributes[:headers]["X-Billing-Internal-No"]).to be == "[REDACTED]"
				expect(write_response_span.attributes[:headers]["X-Billing-Account"]).to be == "ACCT-000123"
				expect(write_body_span.attributes[:trailer]["X-Billing-Internal-No"]).to be == "[REDACTED]"
				expect(write_body_span.attributes[:trailer]["X-Billing-Checksum"]).to be == checksum

				serialized = JSON.generate(spans.map(&:attributes))
				expect(serialized.include?(secret)).to be == false
			end
		end
	end
end
