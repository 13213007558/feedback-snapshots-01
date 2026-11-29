# frozen_string_literal: true

RSpec.describe "Route table acceptance negative control" do
  # If the "after" router incorrectly kept the withdrawn entry, the acceptance must fail. This
  # guards against checks that pass simply because they never exercise the withdrawn path.
  def scenario_with_withdrawn_entry_restored
    log = RouteAudit::DispatchLog.new
    show = RouteAudit::Reports::Show.new(log)
    approve = RouteAudit::Reports::Approve.new(log)
    export = RouteAudit::Reports::Export.new(log)

    router = Hanami::Router.new do
      scope "admin" do
        scope "reports" do
          get  "/:id",        to: show,    id: /\d+/, as: :report
          post "/:id",        to: approve, id: /\d+/, as: :approve
          get  "/:id/export", to: export,  id: /\d+/, as: :export
        end
      end
    end

    RouteAudit::Scenario.new(:after, log, router)
  end

  it "fails when the withdrawn admin entry would still dispatch" do
    scenario = scenario_with_withdrawn_entry_restored
    probe = RouteAudit::Probe.new(
      scenario: :after, method: "POST", path: "/admin/reports/42",
      expected: :not_recognized
    )

    result = RouteAudit::ProbeRunner.new(scenario).run(probe)

    expect(result.classification).to eq(:dispatched)
    expect(result.invoked.endpoint).to eq(RouteAudit::Reports::Approve.name)
    expect(result).not_to be_matched_expectation
  end

  it "fails when the public table silently loses a method" do
    router = RouteAudit::Scenarios.after.router
    table = RouteAudit::PublicTable.render(router, formatter: RouteAudit::LossyFormatters::DropMethod.new("HEAD"))

    findings = RouteAudit::Reconciler.new(router: router, table: table).findings

    expect(findings).not_to be_empty
    expect(findings.map(&:kind)).to all(eq(:missing_method))
  end
end
