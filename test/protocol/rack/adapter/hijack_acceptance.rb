# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

# 本地接管验收的 sus 包装：核心场景与断言在
# acceptance/hijack_acceptance.rb 中实现，可通过
# `sh .feedback/ruby-env.sh ruby -Ilib acceptance/hijack_acceptance.rb`
# 独立运行（仅依赖 .feedback 锁定的运行时 gem）。

require "sus"

require_relative "../../../../acceptance/hijack_acceptance"

describe Protocol::Rack::Acceptance::Scenarios do
	def report_for(adapter_class)
		report = Protocol::Rack::Acceptance::Report.new
		Protocol::Rack::Acceptance::Scenarios.run_all(adapter_class, adapter_class.name, report)
		report
	end

	it "verifies the approved full-hijack and server-response contracts on Rack31" do
		report = report_for(Protocol::Rack::Adapter::Rack31)

		report.failures.each do |failure|
			puts "FAIL [#{failure[:section]}] #{failure[:description]}: #{failure[:detail]}"
		end

		expect(report.check_count).to be > 0
		expect(report.failures).to be == []
	end

	it "verifies the IO handover contracts on the Rack2/Generic adapter line" do
		report = report_for(Protocol::Rack::Adapter::Rack2)

		report.failures.each do |failure|
			puts "FAIL [#{failure[:section]}] #{failure[:description]}: #{failure[:detail]}"
		end

		expect(report.failures).to be == []
	end

	it "verifies the factory-selected adapter honors the handover contract" do
		report = Protocol::Rack::Acceptance::Report.new
		Protocol::Rack::Acceptance.run_factory_designation(report)

		report.failures.each do |failure|
			puts "FAIL [#{failure[:section]}] #{failure[:description]}: #{failure[:detail]}"
		end

		expect(report.failures).to be == []
	end
end
