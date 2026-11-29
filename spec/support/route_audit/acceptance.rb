# frozen_string_literal: true

module RouteAudit
  Check = Struct.new(:name, :passed, :detail, keyword_init: true) do
    def to_h
      {name: name, passed: passed, detail: detail}
    end
  end

  class Acceptance
    def initialize(results:, public_findings:, formatter_checks:)
      @results = results
      @by_request = results.each_with_object({}) do |result, output|
        output[[result.probe.scenario, result.probe.method.upcase, result.probe.path]] = result
      end
      @public_findings = public_findings
      @formatter_checks = formatter_checks
    end

    def checks
      [
        approved_entry_check,
        withdrawn_entry_check,
        method_swap_check,
        condition_and_endpoint_check,
        public_table_check,
        formatter_gap_check
      ]
    end

    private

    def approved_entry_check
      before = result(:before, "GET", "/admin/reports/42")
      after = result(:after, "GET", "/reports/42")

      passed =
        before.classification == :dispatched &&
        before.invoked&.endpoint == show_action &&
        after.classification == :dispatched &&
        after.invoked&.endpoint == show_action &&
        after.status == 200

      detail = "before=#{summary(before)}; after=#{summary(after)}"
      Check.new(name: "approved read-only entry dispatches the shared action", passed: passed, detail: detail)
    end

    def withdrawn_entry_check
      get = result(:after, "GET", "/admin/reports/42")
      post = result(:after, "POST", "/admin/reports/42")

      passed = [get, post].all? do |result|
        result.classification == :not_recognized && result.invoked.nil? && result.status == 404
      end

      Check.new(
        name: "withdrawn admin entry is not dispatchable",
        passed: passed,
        detail: "GET=#{summary(get)}; POST=#{summary(post)}"
      )
    end

    def method_swap_check
      swaps = %w[POST PUT DELETE].map { |method| result(:after, method, "/reports/42") }

      passed = swaps.all? do |result|
        allow = result.headers["allow"] || result.headers["Allow"]

        result.classification == :condition_unmet &&
          result.condition == :method_not_allowed &&
          result.invoked.nil? &&
          result.status == 405 &&
          !allow.to_s.split(/,\s*/).any? { |method| method.upcase == result.probe.method }
      end

      Check.new(
        name: "method swap does not run the admin action",
        passed: passed,
        detail: swaps.map { |result| summary(result) }.join("; ")
      )
    end

    def condition_and_endpoint_check
      constraint = result(:after, "GET", "/reports/not-a-number")
      unknown = result(:after, "GET", "/reports/42/unknown/extra")
      rejected = result(:after, "GET", "/reports/42/export")

      passed =
        constraint.classification == :condition_unmet &&
        constraint.condition == :constraint_failed &&
        constraint.invoked.nil? &&
        unknown.classification == :not_recognized &&
        unknown.invoked.nil? &&
        rejected.classification == :endpoint_rejected &&
        rejected.invoked&.endpoint == export_action &&
        rejected.status == 403

      Check.new(
        name: "recognition, condition, and endpoint rejections are distinct",
        passed: passed,
        detail: "condition=#{summary(constraint)}; unknown=#{summary(unknown)}; endpoint=#{summary(rejected)}"
      )
    end

    def public_table_check
      Check.new(
        name: "public route table matches actual dispatch",
        passed: @public_findings.empty?,
        detail: @public_findings.empty? ? "no differences" : @public_findings.map(&:detail).join("; ")
      )
    end

    def formatter_gap_check
      passed = @formatter_checks.all? { |check| check[:passed] }

      Check.new(
        name: "incomplete formatter output is reported with specific differences",
        passed: passed,
        detail: @formatter_checks.map { |check| "#{check[:name]}: #{check[:detail]}" }.join("; ")
      )
    end

    # Resolved lazily so the acceptance file can load in any order relative to the scenarios.
    def show_action
      Reports::Show.name
    end

    def export_action
      Reports::Export.name
    end

    def result(scenario, method, path)
      @by_request.fetch([scenario, method.upcase, path]) do
        raise KeyError, "no probe result for #{scenario} #{method} #{path}"
      end
    end

    def summary(result)
      [
        result.classification,
        result.condition,
        "status=#{result.status.inspect}",
        "endpoint=#{result.invoked&.endpoint.inspect}"
      ].compact.join(" ")
    end
  end

  class FormatterChecks
    def initialize(router)
      @router = router
    end

    def checks
      [
        builtin_head_check,
        missing_method_check,
        missing_prefix_check,
        dropped_head_prefix_check
      ]
    end

    private

    # The built-in CSV formatter omits HEAD routes by design. Run the public table it produces
    # through the reconciler so that omission becomes a concrete, reported difference instead of
    # an invisible gap.
    def builtin_head_check
      table = PublicTable.render(@router, include_head: false)
      findings = Reconciler.new(router: @router, table: table).findings.select { |item| item.kind == :missing_method }

      passed = findings.any? && findings.all? { |finding| finding.method == "HEAD" }

      {
        name: "built-in formatter HEAD omission",
        passed: passed,
        detail: findings.empty? ? "no missing-method finding was produced" : findings.map(&:detail).join("; ")
      }
    end

    def missing_method_check
      table = PublicTable.render(@router, formatter: LossyFormatters::DropMethod.new("HEAD"))
      finding = Reconciler.new(router: @router, table: table).findings.find { |item| item.kind == :missing_method }

      {
        name: "missing method",
        passed: !finding.nil? && finding.detail.include?("HEAD") && finding.detail.include?("public table"),
        detail: finding ? finding.detail : "no missing-method finding was produced"
      }
    end

    def missing_prefix_check
      table = PublicTable.render(@router, formatter: LossyFormatters::DropFirstPathSegment.new)
      finding = Reconciler.new(router: @router, table: table).findings.find { |item| item.kind == :missing_prefix }

      {
        name: "missing prefix",
        passed: !finding.nil? && finding.detail.include?("prefix") && finding.detail.include?("/reports"),
        detail: finding ? finding.detail : "no missing-prefix finding was produced"
      }
    end

    # A formatter that both omits HEAD and drops the nested prefix must produce both kinds of
    # difference, and report the missing method against the full path, not just the first
    # difference encountered.
    def dropped_head_prefix_check
      table = PublicTable.render(
        @router,
        formatter: LossyFormatters::DropFirstPathSegment.new,
        include_head: false
      )
      findings = Reconciler.new(router: @router, table: table).findings
      prefix_findings = findings.select { |item| item.kind == :missing_prefix }

      passed = prefix_findings.any? do |finding|
        finding.detail.include?("/reports/:id") && finding.detail.include?("HEAD")
      end

      {
        name: "dropped HEAD and prefix",
        passed: passed,
        detail: findings.map(&:detail).join("; ")
      }
    end
  end
end
