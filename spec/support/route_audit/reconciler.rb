# frozen_string_literal: true

module RouteAudit
  Finding = Struct.new(:kind, :method, :path, :detail, keyword_init: true) do
    def to_h
      {
        kind: kind.to_s,
        method: method,
        path: path,
        detail: detail
      }
    end
  end

  class Reconciler
    def initialize(router:, table:)
      @router = router
      @rows = PublicTable.parse(table)
    end

    def findings
      expected = @router.routes
      rows = @rows

      missing = expected.reject do |route|
        rows.any? { |row| row.method.to_s == route.http_method.to_s && row.path == route.path }
      end

      findings = missing.map { |route| missing_finding(route, rows) }

      extra = rows.reject do |row|
        expected.any? { |route| route.http_method.to_s == row.method.to_s && route.path == row.path }
      end

      findings.concat(extra.map { |row| unexpected_finding(row) })
      findings.concat(target_findings(expected, rows))
      findings
    end

    def passed?
      findings.empty?
    end

    private

    def missing_finding(route, rows)
      same_path = rows.select { |row| row.path == route.path }

      if same_path.any?
        return Finding.new(
          kind: :missing_method,
          method: route.http_method.to_s,
          path: route.path,
          detail: "public table has no #{route.http_method} row for #{route.path}; " \
                  "it records #{method_list(same_path)} instead"
        )
      end

      prefix_row = rows.find do |row|
        row.path != route.path && route.path.end_with?(row.path)
      end

      if prefix_row
        prefix = route.path[0, route.path.length - prefix_row.path.length]
        same_path_methods = rows.select { |row| row.path == prefix_row.path }.map { |row| row.method.to_s }.uniq

        return Finding.new(
          kind: :missing_prefix,
          method: route.http_method.to_s,
          path: route.path,
          detail: "public table records #{prefix_row.path} (#{same_path_methods.join(", ")}), " \
                  "but actual dispatch uses #{route.http_method} #{route.path}; prefix #{prefix.inspect} is missing"
        )
      end

      Finding.new(
        kind: :missing_route,
        method: route.http_method.to_s,
        path: route.path,
        detail: "public table does not record #{route.http_method} #{route.path}"
      )
    end

    def unexpected_finding(row)
      Finding.new(
        kind: :unexpected_route,
        method: row.method.to_s,
        path: row.path,
        detail: "public table records #{row.method} #{row.path}, but the router has no matching route"
      )
    end

    def target_findings(expected, rows)
      expected.filter_map do |route|
        row = rows.find { |candidate| candidate.method.to_s == route.http_method.to_s && candidate.path == route.path }
        next unless row
        next if row.to.to_s == route.inspect_to.to_s

        Finding.new(
          kind: :target_mismatch,
          method: route.http_method.to_s,
          path: route.path,
          detail: "public table sends #{route.http_method} #{route.path} to #{row.to.inspect}, " \
                  "but actual dispatch uses #{route.inspect_to.inspect}"
        )
      end
    end

    def method_list(rows)
      rows.map { |row| row.method.to_s }.uniq.join(", ")
    end
  end
end
