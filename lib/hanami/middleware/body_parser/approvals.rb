# frozen_string_literal: true

require_relative "approval"

module Hanami
  module Middleware
    class BodyParser
      # The set of body parser approvals in effect for a deployment.
      #
      # Approving the same scope again replaces the previous approval, so a new generation takes
      # over without the previous parser being consulted for any later request. Approvals for
      # different scopes can coexist; when they overlap, the most specific scope wins.
      #
      # @since 3.1.0
      # @api public
      class Approvals
        # @api public
        def initialize
          @approvals = []
        end

        # Approves the parser for the given route subtree.
        #
        # @param scope [String] the route subtree, such as `"/admin"`
        # @param parser [#parse] the parser to use for that subtree
        # @param generation [Object] identifies this approval generation
        #
        # @return [Approval] the approval now in effect
        #
        # @api public
        def approve(scope, parser:, generation:)
          approval = Approval.new(scope: scope, parser: parser, generation: generation)
          @approvals = @approvals.reject { |existing| existing.scope == approval.scope } + [approval]
          approval
        end

        # Returns the approval covering the given route path, if any.
        #
        # @param route_path [String, nil] a path as recorded for a route
        #
        # @return [Approval, nil]
        #
        # @api public
        def for(route_path)
          @approvals.select { |approval| approval.covers?(route_path) }.max_by(&:depth)
        end

        # @return [Array<Approval>]
        # @api public
        def to_a
          @approvals.dup
        end

        # @return [Boolean]
        # @api public
        def empty?
          @approvals.empty?
        end
      end
    end
  end
end
