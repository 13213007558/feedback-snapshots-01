# frozen_string_literal: true

RSpec.describe "Router route table acceptance" do
  let(:audit) { RouteAudit::Audit.new.run }

  it "passes every local request acceptance check" do
    expect(audit.checks.reject(&:passed)).to be_empty
    expect(audit.results.reject(&:matched_expectation?)).to be_empty
  end

  it "proves the shared action is still reachable from the approved public entry" do
    result = audit.results.find do |item|
      item.probe.scenario == :after && item.probe.method == "GET" && item.probe.path == "/reports/42"
    end

    aggregate_failures do
      expect(result.classification).to eq(:dispatched)
      expect(result.invoked.endpoint).to eq(RouteAudit::Reports::Show.name)
      expect(result.status).to eq(200)
    end
  end

  it "proves the withdrawn admin entry cannot be dispatched" do
    results = audit.results.select do |item|
      item.probe.scenario == :after && item.probe.path == "/admin/reports/42"
    end

    aggregate_failures do
      expect(results.map(&:classification)).to eq([:not_recognized, :not_recognized])
      expect(results.map { |result| result.invoked }).to eq([nil, nil])
      expect(results.map(&:status)).to eq([404, 404])
    end
  end

  it "does not run the admin action when the public path changes method" do
    result = audit.results.find do |item|
      item.probe.scenario == :after && item.probe.method == "POST" && item.probe.path == "/reports/42"
    end

    aggregate_failures do
      expect(result.classification).to eq(:condition_unmet)
      expect(result.condition).to eq(:method_not_allowed)
      expect(result.invoked).to be_nil
      expect(result.status).to eq(405)
      expect(result.headers["allow"]).not_to include("POST")
    end
  end

  it "separates recognition failure, unmet request conditions, and endpoint rejection" do
    unknown = audit.results.find { |item| item.probe.path.end_with?("/unknown/extra") }
    constraint = audit.results.find { |item| item.probe.path == "/reports/not-a-number" }
    rejected = audit.results.find { |item| item.probe.path == "/reports/42/export" }

    aggregate_failures do
      expect(unknown.classification).to eq(:not_recognized)
      expect(unknown.invoked).to be_nil

      expect(constraint.classification).to eq(:condition_unmet)
      expect(constraint.condition).to eq(:constraint_failed)
      expect(constraint.invoked).to be_nil

      expect(rejected.classification).to eq(:endpoint_rejected)
      expect(rejected.invoked.endpoint).to eq(RouteAudit::Reports::Export.name)
      expect(rejected.status).to eq(403)
    end
  end

  it "keeps the internal reconciliation record out of the public table" do
    public_table = audit.public_table
    internal = audit.to_internal_h

    aggregate_failures do
      expect(public_table).not_to include("admin")
      expect(public_table).not_to include("INTERNAL")
      expect(internal[:internal_only]).to be(true)
      expect(internal[:probes].size).to eq(RouteAudit::Probes.all.size)
      expect(internal[:probes].any? { |probe| probe[:scenario] == "before" }).to be(true)
    end
  end

  it "reports a specific difference when the public table is missing a method or prefix" do
    gaps = audit.formatter_checks.map { |check| [check[:name], check[:passed], check[:detail]] }
    gap_names = gaps.map(&:first)

    aggregate_failures do
      expect(gap_names).to include("missing method", "missing prefix")
      missing_checks = gaps.select { |name, _, _| name.start_with?("missing") }
      expect(missing_checks.map { |_, passed, _| passed }).to all(be(true))
      expect(gaps.find { |name, _, _| name == "missing prefix" }.last).to include("/reports")
    end
  end
end
