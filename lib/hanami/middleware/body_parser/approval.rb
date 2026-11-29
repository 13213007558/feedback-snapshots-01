# frozen_string_literal: true

module Hanami
  module Middleware
    class BodyParser
      # A deployment approval for a custom body parser within one route subtree.
      #
      # An approval is scoped to the paths recorded for the router's routes, not to the raw request
      # path. This means a parser approved for `/admin` also applies to a variable route such as
      # `/admin/books/:id`, but never to a route such as `/administrator/books`, even though that
      # request path starts with the same characters.
      #
      # @since 3.1.0
      # @api public
      class Approval
        # @return [String] the route subtree this approval covers
        # @api public
        attr_reader :scope

        # @return [#parse] the parser approved for the subtree
        # @api public
        attr_reader :parser

        # @return [Object] identifies this approval generation
        # @api public
        attr_reader :generation

        # @api private
        def initialize(scope:, parser:, generation:)
          @scope = normalize_scope(scope)
          @parser = parser
          @generation = generation
          @segments = segments_for(@scope)
          freeze
        end

        # Returns true if the given route path belongs to this approval's subtree.
        #
        # The comparison is segment-based: `"/admin"` covers `"/admin"` and `"/admin/books/:id"`,
        # but not `"/administrator/books"`. The root scope (`"/"`) covers every route.
        #
        # @param route_path [String, nil] a path as recorded for a route
        #
        # @return [Boolean]
        #
        # @api public
        def covers?(route_path)
          return false if route_path.nil?

          path_segments = segments_for(route_path)
          path_segments.first(@segments.length) == @segments
        end

        # @return [Integer] how many path segments the scope has, for specificity comparison
        # @api private
        def depth
          @segments.length
        end

        # @return [Hash] the non-sensitive description recorded in the Rack env
        # @api private
        def to_env
          {scope: scope, generation: generation, parser: parser.class.name}
        end

        private

        # @api private
        def normalize_scope(scope)
          scope = scope.to_s
          scope = "/" if scope.empty?
          scope = "/#{scope}" unless scope.start_with?("/")
          scope.length > 1 ? scope.sub(%r{/+\z}, "") : scope
        end

        # @api private
        def segments_for(path)
          path.to_s.split("/").reject(&:empty?)
        end
      end
    end
  end
end
