# frozen_string_literal: true

module RouteAudit
  class Audit
    attr_reader :before, :after, :probes, :results, :public_table, :public_findings,
                :checks, :formatter_checks

    def initialize(before: Scenarios.before, after: Scenarios.after, probes: Probes.all)
      @before = before
      @after = after
      @probes = probes
    end

    def run
      @results = @probes.map do |probe|
        scenario = probe.scenario == :before ? before : after
        ProbeRunner.new(scenario).run(probe)
      end

      @public_table = PublicTable.render(after.router)
      @public_findings = Reconciler.new(router: after.router, table: @public_table).findings
      @formatter_checks = FormatterChecks.new(after.router).checks
      @checks = Acceptance.new(
        results: @results,
        public_findings: @public_findings,
        formatter_checks: @formatter_checks
      ).checks

      self
    end

    def passed?
      results.all?(&:matched_expectation?) && checks.all?(&:passed)
    end

    def public_summary
      lines = []
      lines << "PUBLIC ROUTE TABLE"
      lines << "Generated at #{Time.now.utc.iso8601}"
      lines << ""
      lines << public_table
      lines << ""
      lines << "LOCAL REQUEST ACCEPTANCE"
      checks.each do |check|
        lines << "#{check.passed ? 'PASS' : 'FAIL'} #{check.name}"
      end
      lines << ""
      lines << "RESULT: #{passed? ? 'PASS' : 'FAIL'}"
      lines.join("\n")
    end

    def to_internal_h
      {
        internal_only: true,
        warning: "INTERNAL RECONCILIATION RECORD. Do not include in the public release artifacts.",
        generated_at: Time.now.utc.iso8601,
        result: passed? ? "PASS" : "FAIL",
        scenarios: {
          before: scenario_h(before),
          after: scenario_h(after)
        },
        probes: results.map(&:to_h),
        acceptance: checks.map(&:to_h),
        public_table: {
          formatter: "Hanami::Router::Formatter::CSV",
          include_head: true,
          findings: public_findings.map(&:to_h)
        },
        formatter_self_checks: formatter_checks
      }
    end

    private

    def scenario_h(scenario)
      {
        routes: scenario.router.routes.map do |route|
          {
            method: route.http_method.to_s,
            path: route.path,
            to: route.inspect_to,
            as: route.as? ? route.as.to_s : nil,
            constraints: route.constraints? ? route.inspect_constraints : nil
          }
        end
      }
    end
  end
end
