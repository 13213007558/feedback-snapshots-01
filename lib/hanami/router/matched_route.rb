# frozen_string_literal: true

module Hanami
  class Router
    # The route that would handle a Rack request.
    #
    # Unlike {Router#recognize}, resolving a request with {Router#match_route} does not change the
    # Rack env (for example, it never moves a mounted app's path from `PATH_INFO` to `SCRIPT_NAME`)
    # and never reads `rack.input`. This makes it safe to use at middleware boundaries that need to
    # know where a request is really going before touching the request body.
    #
    # @since 3.1.0
    # @api public
    class MatchedRoute
      # @return [String] the HTTP method for the matched route
      # @api public
      attr_reader :http_method

      # @return [String] the path recorded for the matched route
      # @api public
      attr_reader :path

      # @return [Object] the route's endpoint
      # @api public
      attr_reader :endpoint

      # @return [Hash] the path variables captured by the matched route
      # @api public
      attr_reader :params

      # @api private
      def initialize(http_method:, path:, endpoint:, params: {})
        @http_method = http_method
        @path = path
        @endpoint = endpoint
        @params = params
        freeze
      end

      # @return [Boolean]
      # @api public
      def routable?
        !endpoint.nil?
      end
    end
  end
end
