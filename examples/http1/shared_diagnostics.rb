#!/usr/bin/env ruby
# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

# Shared header-rule comparison for the billing-proxy diagnostic scenario.
#
# Runs two in-memory HTTP/1.1 chunked responses through
# `Protocol::HTTP1::Connection`:
#
#   1. A complete response: the caller reads every chunk and the late
#      checksum trailer.
#   2. An application-terminated read: the caller reads the first chunk and
#      closes the body early, then touches the closed body once.
#
# For both runs the script compares the business fields actually accessed,
# the trace events emitted through the repository's trace provider, and the
# exception explanations. One shared `Protocol::HTTP1::Diagnostic` rule
# (with one unified read name) projects the protected internal number out of
# every shared record while the business reads keep the original values.
#
# Run from the repository root with the offline feedback bundle:
#
#   sh .feedback/ruby-env.sh ruby -Ilib examples/http1/shared_diagnostics.rb
#
# Or with the full development gems (real traces capture backend):
#
#   ruby -Ilib examples/http1/shared_diagnostics.rb

require "stringio"
require "json"

$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))

require "protocol/http1/connection"

module SharedDiagnosticsDemo
	# Sample data. The internal number is the value that must never reach the
	# shared view; the checksum is the late trailer summary the business
	# caller must still receive verbatim.
	INTERNAL_NUMBER = "BILL-INT-2026-57407"
	INTERNAL_HEADER = "X-Billing-Internal-No"
	ACCOUNT_VALUE = "ACCT-BILL-000123"
	CHECKSUM_VALUE = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

	# Unified name used by every shared record for this logical read.
	READ_NAME = "billing-proxy.http1-response"

	REDACTED = Protocol::HTTP1::Diagnostic::DEFAULT_REPLACEMENT

	def self.rule
		@rule ||= Protocol::HTTP1::Diagnostic.new(
			name: READ_NAME,
			fields: ["x-billing-internal-no"],
			replacement: REDACTED
		)
	end

	# Build the raw bytes of a small chunked response with distinct values in
	# the head section and in the trailing checksum field.
	def self.response_bytes
		chunks = [
			"{\"invoice\":\"INV-2026-0001\",\"amount\":\"128.00\"}",
			"{\"invoice\":\"INV-2026-0002\",\"amount\":\"64.50\"}"
		]

		buffer = +"HTTP/1.1 200 OK\r\n"
		buffer << "Content-Type: application/json\r\n"
		buffer << "X-Billing-Account: #{ACCOUNT_VALUE}\r\n"
		buffer << "#{INTERNAL_HEADER}: #{INTERNAL_NUMBER}\r\n"
		buffer << "Trailer: X-Billing-Checksum\r\n"
		buffer << "Transfer-Encoding: chunked\r\n"
		buffer << "\r\n"

		chunks.each do |chunk|
			buffer << "#{chunk.bytesize.to_s(16).upcase}\r\n"
			buffer << chunk
			buffer << "\r\n"
		end

		buffer << "0\r\n"
		buffer << "X-Billing-Checksum: #{CHECKSUM_VALUE}\r\n"
		buffer << "\r\n"

		return buffer.b
	end

	def self.header_value(headers, key)
		value = headers[key]
		return nil if value.nil?

		if value.respond_to?(:join)
			value.join(",")
		else
			value.to_s
		end
	end

	# A minimal recording Traces facade used when the `traces` gem is not
	# installed (the offline `.feedback` bundle). It loads the same
	# repository trace provider file, so the provider wrapper code is
	# exercised for real.
	module StubTraces
		class Span
			attr_reader :name, :attributes

			def initialize(name, attributes)
				@name = name
				@attributes = attributes || {}
			end

			def []=(key, value)
				@attributes[key] = value
			end
		end

		@spans = []

		def self.spans
			@spans
		end

		def self.trace(name, attributes: nil, &block)
			span = Span.new(name, attributes)
			@spans << span
			if block.arity.zero?
				block.call
			else
				block.call(span)
			end
		end

		def self.Provider(klass, &block)
			provider = Module.new
			provider.module_exec(&block)
			klass.prepend(provider)
			return provider
		end
	end

	# Load the repository trace provider against either the real capture
	# backend or the stub recorder, and return a callable event source.
	def self.install_trace_recorder!
		ENV["TRACES_BACKEND"] ||= "traces/backend/capture"

		real_traces =
			begin
				require "traces"
				true
			rescue LoadError
				false
			end

		provider_path = File.expand_path("../../lib/traces/provider/protocol/http1/connection.rb", __dir__)

		if real_traces
			# Make sure the capture backend is the dispatching interface even
			# if the environment selected another backend first.
			begin
				require "traces/backend/capture"
				Traces.singleton_class.prepend(Traces::Backend::Capture::Interface)
			rescue LoadError
				# The configured backend is still usable; events may simply be
				# validated rather than stored.
			end

			require provider_path unless $LOADED_FEATURES.any? {|feature| feature.end_with?("traces/provider/protocol/http1/connection.rb")}

			return ->(mark) {
				spans = Traces::Backend::Capture.spans
				spans[mark..].map {|span| {name: span.name, attributes: deep_stringify(span.attributes)}}
			}, -> { Traces::Backend::Capture.spans.size }
		else
			Object.const_set(:Traces, StubTraces) unless defined?(::Traces)
			require provider_path

			return ->(mark) {
				StubTraces.spans[mark..].map {|span| {name: span.name, attributes: deep_stringify(span.attributes)}}
			}, -> { StubTraces.spans.size }
		end
	end

	def self.deep_stringify(value)
		case value
		when Hash
			value.to_h {|key, item| [key.to_s, deep_stringify(item)]}
		when Array
			value.map {|item| deep_stringify(item)}
		when nil, String, Integer, Float, TrueClass, FalseClass
			value
		else
			value.to_s
		end
	end

	def self.shared_text(report)
		parts = []
		report[:events].each {|event| parts << JSON.generate(event)}
		if report[:exception]
			parts << report[:exception][:message].to_s
		end
		return parts.join("\n")
	end

	# Run one scenario against a fresh in-memory stream.
	def self.run_scenario(label, early:, events_since:, mark:)
		stream = StringIO.new(response_bytes)
		connection = Protocol::HTTP1::Connection.new(stream, state: :open, diagnostic: rule)

		version, status, reason, headers, body = connection.read_response("GET")

		# The fields the business caller actually accesses.
		business = {
			"version" => version,
			"status" => status,
			"reason" => reason,
			"content-type" => header_value(headers, "content-type"),
			"x-billing-account" => header_value(headers, "x-billing-account"),
			"x-billing-internal-no" => header_value(headers, INTERNAL_HEADER.downcase)
		}

		chunks = []
		exception = nil

		if early
			# The application reads only the first chunk and ends the read.
			first_chunk = body.read
			chunks << first_chunk

			body.close

			# A follow-up read on the closed early-terminated body produces the
			# exception explanation shared with diagnostics.
			begin
				body.read
			rescue => error
				exception = {
					"class" => error.class.name,
					"message" => rule.sanitize(error.message)
				}
			end
		else
			while chunk = body.read
				chunks << chunk
			end

			# The late verification summary arrives as a trailer and joins the
			# same headers collection for the business reader.
			business["x-billing-checksum"] = header_value(headers, "x-billing-checksum")
			business["body"] = chunks.join
		end

		return {
			label: label,
			early: early,
			business: business,
			chunks: chunks,
			exception: exception,
			events: events_since.call(mark),
			connection_state: connection.state
		}
	end

	# Exercise the error-diagnostic outlet directly: a parse failure on a line
	# carrying the internal number must be sanitized by the same rule.
	def self.error_outlet_check
		raw = +"HTTP/1.1 200 OK\r\n"
		raw << "#{INTERNAL_HEADER} #{INTERNAL_NUMBER}\r\n"
		raw << "\r\n"

		stream = StringIO.new(raw.b)
		connection = Protocol::HTTP1::Connection.new(stream, state: :open, diagnostic: rule)
		connection.read_response_line

		captured = nil
		begin
			connection.read_headers
		rescue Protocol::HTTP1::BadHeader => error
			captured = {"class" => error.class.name, "message" => rule.sanitize(error.message)}
		end

		return captured
	end

	def self.print_report(complete, interrupted, error_check)
		puts "=" * 78
		puts "账单代理 HTTP/1 共享头规则对比（内存流）"
		puts "统一读取名(shared read name): #{READ_NAME}"
		puts "受保护字段: #{rule.fields.inspect}  替换标记: #{REDACTED.inspect}"
		puts "样例内部编号: #{INTERNAL_NUMBER}"
		puts "=" * 78

		[complete, interrupted].each do |report|
			title = report[:early] ? "场景 B：应用提前结束读取" : "场景 A：完整响应读取"
			puts
			puts "--- #{title} [#{report[:label]}] connection=#{report[:connection_state]} ---"
			puts "业务实际访问字段:"
			report[:business].each {|key, value| puts "  #{key.ljust(24)} = #{value.inspect}"}
			puts "实际读到的 body 块: #{report[:chunks].map {|chunk| chunk.inspect}.join(", ")}"
			if report[:exception]
				puts "异常说明(经共享规则): #{report[:exception]["class"]}: #{report[:exception]["message"]}"
			else
				puts "异常说明: 无"
			end
			puts "跟踪事件(共享记录):"
			if report[:events].empty?
				puts "  (没有捕获到跟踪事件)"
			else
				report[:events].each do |event|
					puts "  span=#{event[:name]}"
					event[:attributes].each do |key, value|
						rendered = JSON.generate(value)
						puts "    #{key} = #{rendered}"
					end
				end
			end
		end

		puts
		puts "--- 出错诊断出口自检（畸形头行携带内部编号）---"
		puts "  #{error_check["class"]}: #{error_check["message"]}"
	end

	def self.run
		events_since, marker = install_trace_recorder!

		failures = []

		complete = run_scenario("complete", early: false, events_since: events_since, mark: marker.call)
		interrupted = run_scenario("early-terminated", early: true, events_since: events_since, mark: marker.call)
		error_check = error_outlet_check

		print_report(complete, interrupted, error_check)

		# 1. Business reads keep the original values.
		failures << "完整响应未读到原始内部编号" unless complete[:business]["x-billing-internal-no"] == INTERNAL_NUMBER
		failures << "完整响应未读到后到的校验摘要" unless complete[:business]["x-billing-checksum"] == CHECKSUM_VALUE
		failures << "完整响应 body 内容不一致" unless complete[:business]["body"] == "{\"invoice\":\"INV-2026-0001\",\"amount\":\"128.00\"}{\"invoice\":\"INV-2026-0002\",\"amount\":\"64.50\"}"
		failures << "提前结束路径业务侧丢失原始内部编号" unless interrupted[:business]["x-billing-internal-no"] == INTERNAL_NUMBER
		failures << "提前结束路径不应读到 trailer 校验摘要" unless interrupted[:business]["x-billing-checksum"].nil?
		failures << "提前结束后缺少 EOF 异常说明" unless interrupted[:exception]&.dig("class") == "EOFError"

		# 2. The unified name correlates the same logical read in both runs.
		[complete, interrupted].each do |report|
			read_spans = report[:events].select {|event| event[:name] == "protocol.http1.connection.read_response"}
			failures << "#{report[:label]} 缺少 read_response 跟踪事件" if read_spans.empty?
			read_spans.each do |event|
				if event[:attributes]["read.name"] != READ_NAME
					failures << "#{report[:label]} 跟踪事件缺少统一读取名: #{event[:attributes]["read.name"].inspect}"
				end
			end
		end

		# 3. The internal number must not appear anywhere in the shared view.
		[complete, interrupted].each do |report|
			text = shared_text(report)
			if text.include?(INTERNAL_NUMBER)
				failures << "#{report[:label]} 共享视图泄漏内部编号"
			end

			read_span = report[:events].find {|event| event[:name] == "protocol.http1.connection.read_response"}
			if read_span
				headers_attr = read_span[:attributes]["headers"] || {}
				protected_value = headers_attr[INTERNAL_HEADER] || headers_attr[INTERNAL_HEADER.downcase]
				failures << "#{report[:label]} 跟踪头未替换受保护值: #{protected_value.inspect}" unless protected_value == REDACTED
				unless JSON.generate(headers_attr).include?(REDACTED)
					failures << "#{report[:label]} 跟踪头中缺少脱敏标记"
				end
			end
		end

		# 4. Error diagnostics follow the same rule.
		if error_check.nil? || error_check["message"].include?(INTERNAL_NUMBER)
			failures << "出错诊断仍包含内部编号"
		end
		unless error_check&.dig("message")&.include?(REDACTED)
			failures << "出错诊断未使用共享替换标记"
		end

		puts
		puts "=" * 78
		if failures.empty?
			puts "COMPARISON PASSED: 业务字段保持原样；两条读取共享统一名字；" \
			     "跟踪事件与异常说明均无内部编号。"
			return true
		else
			puts "COMPARISON FAILED:"
			failures.each {|failure| puts "  - #{failure}"}
			return false
		end
	end
end

exit(SharedDiagnosticsDemo.run ? 0 : 1)
