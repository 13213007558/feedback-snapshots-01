# frozen_string_literal: true

module Dry
  module Configurable
    # Setting compiler used internally by the DSL
    #
    # @api private
    class Compiler
      def call(ast)
        Settings.new.tap do |settings|
          ast.each do |node|
            settings << visit(node)
          end
        end
      end

      # @api private
      def visit(node)
        type, rest = node
        public_send(:"visit_#{type}", rest)
      end

      # @api private
      def visit_setting(node)
        name, opts = node
        Setting.new(name, **opts)
      end

      # @api private
      def visit_nested(node)
        # The DSL already built the children table (including any inherited
        # declarations), so reuse it instead of rebuilding a second table.
        name, opts, children = node

        if children.is_a?(Settings)
          Setting.new(name, **opts, children: children)
        else
          Setting.new(name, **opts, children: Settings.new(call(children)))
        end
      end
    end
  end
end
