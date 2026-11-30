# frozen_string_literal: true
#--
# typed: true
module GraphQL
  class Backtrace
    # A class for turning a context into a human-readable table or array
    class Table
      MIN_COL_WIDTH = 4
      MAX_COL_WIDTH = 100
      HEADERS = [
        "Loc",
        "Field",
        "Object",
        "Arguments",
        "Result",
      ]

      def initialize(context, value:)
        @context = context
        @override_value = value
      end

      # **Returns**
      #
      # - `String` — A table layout of backtrace with metadata
      #
      # :call-seq:
      #   to_table() -> String
      def to_table
        @to_table ||= render_table(rows)
      end

      # **Returns**
      #
      # - `Array<String>` — An array of position + field name entries
      #
      # :call-seq:
      #   to_backtrace() -> Array[String]
      def to_backtrace
        @to_backtrace ||= begin
          backtrace = rows.map { |r| "#{r[0]}: #{r[1]}" }
          # skip the header entry
          backtrace.shift
          backtrace
        end
      end

      # A redacted backtrace which is safe to share outside of your organization,
      # for example, in support tickets.
      #
      # Each entry contains a location and a response path (including field aliases
      # and list indices), and the innermost entry may include a stable error class
      # and the execution phase. It never contains arguments, objects, results,
      # or error messages.
      #
      # **Returns**
      #
      # - `Array<String>` — An array of position + response path entries
      #
      # :call-seq:
      #   to_public_backtrace(phase: nil, error_class: nil) -> Array[String]
      def to_public_backtrace(phase: nil, error_class: nil)
        public_backtrace = frames.reverse.map do |frame|
          if (response_path = frame[:response_path])
            "#{frame[:loc]}: #{response_path.join(".")}"
          else
            "#{frame[:loc]}: #{frame[:field]}"
          end
        end

        error_details = [error_class, phase].compact
        if !error_details.empty? && !public_backtrace.empty?
          public_backtrace[0] = "#{public_backtrace[0]} (#{error_details.join(" during ")})"
        end

        public_backtrace
      end

      private

      def rows
        @rows ||= begin
          rows = frames.map { |frame| [frame[:loc], frame[:field], frame[:object], frame[:arguments], frame[:result]] }
          rows << HEADERS
          rows.reverse!
          rows
        end
      end

      def frames
        @frames ||= begin
          query = @context.query
          query_ctx = @context
          runtime_inst = query_ctx.namespace(:interpreter_runtime)[:runtime]
          result = runtime_inst.instance_variable_get(:@response)
          frames = []
          result_path = []
          last_part = nil #: untyped
          path = @context.current_path
          path.each do |path_part|
            value = value_at(runtime_inst, result_path)

            if result_path.empty?
              name = query.selected_operation.operation_type || "query"
              if (n = query.selected_operation_name)
                name += " #{n}"
              end
              args = query.variables
              response_path = nil
            else
              name = result.graphql_field.path
              args = result.graphql_arguments
              response_path = result_path.dup
            end

            object = result.graphql_parent ? result.graphql_parent.graphql_application_value : result.graphql_application_value
            object = object.object.inspect

            frames << {
              loc: result.ast_node.position.join(":"),
              field: name,
              object: "#{object}",
              arguments: args.to_h.inspect,
              result: inspect_result(value),
              response_path: response_path,
            }

            result_path << path_part
            if path_part == path.last
              last_part = path_part
            else
              result = result[path_part]
            end
          end

          object = result.graphql_application_value.object.inspect
          ast_node = nil #: untyped
          result.graphql_selections.each do |s|
            found_ast_node = find_ast_node(s, last_part)
            if found_ast_node
              ast_node = found_ast_node
              break
            end
          end

          if ast_node
            field_defn = query.get_field(result.graphql_result_type, ast_node.name)
            args = begin
              if (cached_args = query.arguments_cache.cached_arguments_for(ast_node, field_defn))
                cached_args.to_h
              else
                EmptyObjects::EMPTY_HASH
              end
            rescue StandardError => err
              "Failed to load arguments, #{err.class}: #{err.message}"
            end

            field_path = field_defn.path
            if ast_node.alias
              field_path += " as #{ast_node.alias}"
            end

            frames << {
              loc: ast_node.position.join(":"),
              field: field_path,
              object: "#{object}",
              arguments: args.inspect,
              result: inspect_result(@override_value),
              response_path: path,
            }
          end

          frames
        end
      end

      def find_ast_node(node, last_part)
        return nil unless node
        return node if node.respond_to?(:alias) && node.respond_to?(:name) && (node.alias == last_part || node.name == last_part)
        return nil unless node.respond_to?(:selections)
        return nil if node.selections.nil? || node.selections.empty?

        node.selections.each do |child|
          child_ast_node = find_ast_node(child, last_part)
          return child_ast_node if child_ast_node
        end

        nil
      end

      # **Returns**
      #
      # - `String`
      #
      # :call-seq:
      #   render_table(rows) -> String
      def render_table(rows)
        max = Array.new(HEADERS.length, MIN_COL_WIDTH)

        rows.each do |row|
          row.each_with_index do |col, idx|
            col_len = col.length
            max_len = max[idx]
            if col_len > max_len
              if col_len > MAX_COL_WIDTH
                max[idx] = MAX_COL_WIDTH
              else
                max[idx] = col_len
              end
            end
          end
        end

        table = "".dup
        last_col_idx = max.length - 1
        rows.each do |row|
          table << row.map.each_with_index do |col, idx|
            max_len = max[idx]
            if idx < last_col_idx
              col = col.ljust(max_len)
            end
            if col.length > max_len
              col = col[0, max_len - 3] + "..."
            end
            col
          end.join(" | ")
          table << "\n"
        end
        table
      end


      def value_at(runtime, path)
        response = runtime.final_result
        path.each do |key|
          response && (response = response[key])
        end
        response
      end

      def inspect_result(obj)
        case obj
        when Hash
          "{" +
            obj.map do |key, val|
              "#{key}: #{inspect_truncated(val)}"
            end.join(", ") +
            "}"
        when Array
          "[" +
            obj.map { |v| inspect_truncated(v) }.join(", ") +
            "]"
        else
          inspect_truncated(obj)
        end
      end

      def inspect_truncated(obj)
        case obj
        when Hash
          "{...}"
        when Array
          "[...]"
        when GraphQL::Execution::Lazy
          "(unresolved)"
        else
          "#{obj.inspect}"
        end
      end
    end
  end
end
