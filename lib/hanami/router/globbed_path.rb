# frozen_string_literal: true

module Hanami
  class Router
    class GlobbedPath
      # @api private
      attr_reader :route_path, :endpoint

      def initialize(http_method, path, to)
        @http_method = http_method
        @path = path
        @to = to
        @route_path = path.to_s
        @endpoint = to
      end

      # Returns the matched path variables, without changing the Rack env.
      #
      # @api private
      def match(env)
        return unless @http_method == env[::Rack::REQUEST_METHOD]

        match = @path.match(env[::Rack::PATH_INFO])
        match&.named_captures
      end

      def endpoint_and_params(env)
        return [] unless @http_method == env[::Rack::REQUEST_METHOD]

        if (match = @path.match(env[::Rack::PATH_INFO]))
          [@to, match.named_captures]
        else
          []
        end
      end
    end
  end
end
