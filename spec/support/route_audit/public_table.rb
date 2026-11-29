# frozen_string_literal: true

module RouteAudit
  Row = Struct.new(:method, :path, :to, :as, :constraints, keyword_init: true)

  module PublicTable
    module_function

    def render(router, formatter: Hanami::Router::Formatter::CSV.new, include_head: true)
      formatter.call(router.routes, include_head: include_head)
    rescue ArgumentError
      # A formatter that does not accept the option may also omit HEAD routes; reconciling its
      # output will report that as a concrete difference rather than failing to produce a table.
      formatter.call(router.routes)
    end

    def parse(table)
      ::CSV.parse(table, headers: true).map do |row|
        Row.new(
          method: row["METHOD"],
          path: row["PATH"],
          to: row["TO"],
          as: row["AS"],
          constraints: row["CONSTRAINTS"]
        )
      end
    end
  end

  # Formatters used only to prove that incomplete public tables are reported, rather than
  # silently accepted.
  module LossyFormatters
    class DropMethod
      def initialize(method)
        @method = method.to_s.upcase
      end

      def call(routes, **)
        table(routes.reject { |route| route.http_method.to_s.upcase == @method })
      end

      private

      def table(routes)
        ::CSV.generate do |csv|
          csv << %w[METHOD PATH TO AS CONSTRAINTS]
          routes.each do |route|
            csv << [route.http_method, route.path, route.inspect_to, name(route), constraints(route)]
          end
        end
      end

      def name(route)
        route.as? ? route.inspect_as : ""
      end

      def constraints(route)
        route.constraints? ? route.inspect_constraints : ""
      end
    end

    class DropFirstPathSegment
      def call(routes, **)
        ::CSV.generate do |csv|
          csv << %w[METHOD PATH TO AS CONSTRAINTS]
          routes.each do |route|
            csv << [route.http_method, drop_segment(route.path), route.inspect_to, name(route), constraints(route)]
          end
        end
      end

      private

      def drop_segment(path)
        path.sub(%r{\A/[^/]+}, "")
      end

      def name(route)
        route.as? ? route.inspect_as : ""
      end

      def constraints(route)
        route.constraints? ? route.inspect_constraints : ""
      end
    end
  end
end
