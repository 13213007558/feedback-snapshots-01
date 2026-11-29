# frozen_string_literal: true

RSpec.describe RouteAudit do
  describe RouteAudit::Reconciler do
    let(:router) { RouteAudit::Scenarios.after.router }

    it "reports no findings when the public table matches actual dispatch" do
      table = RouteAudit::PublicTable.render(router)

      expect(described_class.new(router: router, table: table).findings).to be_empty
    end

    it "reports the specific missing method when a formatter drops one" do
      table = RouteAudit::PublicTable.render(
        router,
        formatter: RouteAudit::LossyFormatters::DropMethod.new("HEAD")
      )

      findings = described_class.new(router: router, table: table).findings

      expect(findings.map(&:kind).uniq).to eq([:missing_method])
      expect(findings.map(&:method).uniq).to eq(["HEAD"])
      expect(findings.map(&:detail)).to all(include("public table has no HEAD row"))
    end

    it "reports the specific missing prefix when a formatter drops a path segment" do
      table = RouteAudit::PublicTable.render(
        router,
        formatter: RouteAudit::LossyFormatters::DropFirstPathSegment.new
      )

      finding = described_class.new(router: router, table: table).findings.find do |item|
        item.kind == :missing_prefix
      end

      expect(finding).not_to be_nil
      expect(finding.path).to eq("/reports/:id")
      expect(finding.detail).to include("prefix \"/reports\" is missing")
    end

    it "reports an unexpected public row" do
      table = RouteAudit::PublicTable.render(router) + "GET,/admin/reports/:id,Admin::Show,,\n"

      finding = described_class.new(router: router, table: table).findings.find do |item|
        item.kind == :unexpected_route
      end

      expect(finding).not_to be_nil
      expect(finding.path).to eq("/admin/reports/:id")
    end

    it "reports a differing target for the same method and path" do
      table = RouteAudit::PublicTable.render(router).sub(RouteAudit::Reports::Show.name, "SomeOtherAction")

      finding = described_class.new(router: router, table: table).findings.find do |item|
        item.kind == :target_mismatch
      end

      expect(finding).not_to be_nil
      expect(finding.detail).to include("SomeOtherAction")
      expect(finding.detail).to include(RouteAudit::Reports::Show.name)
    end
  end

  describe RouteAudit::ProbeRunner do
    it "classifies a constrained path miss as an unmet request condition, not a bad method" do
      probe = RouteAudit::Probe.new(
        scenario: :after, method: "GET", path: "/reports/not-a-number",
        expected: :condition_unmet, expected_condition: :constraint_failed
      )

      result = described_class.new(RouteAudit::Scenarios.after).run(probe)

      expect(result.classification).to eq(:condition_unmet)
      expect(result.condition).to eq(:constraint_failed)
      expect(result.status).to eq(404)
      expect(result.invoked).to be_nil
    end

    it "classifies a method miss as method_not_allowed" do
      probe = RouteAudit::Probe.new(
        scenario: :after, method: "DELETE", path: "/reports/42",
        expected: :condition_unmet, expected_condition: :method_not_allowed
      )

      result = described_class.new(RouteAudit::Scenarios.after).run(probe)

      expect(result.condition).to eq(:method_not_allowed)
      expect(result.headers["allow"]).to eq("GET, HEAD")
    end

    it "classifies a 4xx from a reached endpoint as endpoint_rejected" do
      probe = RouteAudit::Probe.new(
        scenario: :after, method: "GET", path: "/reports/42/export",
        expected: :endpoint_rejected, expected_endpoint: RouteAudit::Reports::Export.name
      )

      result = described_class.new(RouteAudit::Scenarios.after).run(probe)

      expect(result.classification).to eq(:endpoint_rejected)
      expect(result.status).to eq(403)
      expect(result.invoked.endpoint).to eq(RouteAudit::Reports::Export.name)
    end

    it "classifies an unknown path as not_recognized" do
      probe = RouteAudit::Probe.new(
        scenario: :after, method: "GET", path: "/reports/42/unknown/extra",
        expected: :not_recognized
      )

      result = described_class.new(RouteAudit::Scenarios.after).run(probe)

      expect(result.classification).to eq(:not_recognized)
      expect(result.status).to eq(404)
    end
  end
end
