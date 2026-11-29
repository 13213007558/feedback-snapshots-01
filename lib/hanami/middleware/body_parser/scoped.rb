# frozen_string_literal: true

require "rack"
require "hanami/router/params"
require "hanami/middleware/error"
require_relative "../../router/constants"
require_relative "approvals"

module Hanami
  module Middleware
    class BodyParser
      # Body parser that only runs for the route subtrees a deployment has approved.
      #
      # Unlike {BodyParser}, which parses every request whose media type it knows, this middleware
      # asks the router where the request would really be dispatched before reading `rack.input`.
      # It parses the body only when the resolved route belongs to an approved subtree; every other
      # request passes through untouched, so its normal form handling remains the router's default
      # behavior.
      #
      # Where the approval check happens is deliberate: the check runs in this middleware, before
      # the router's endpoint is invoked, and the middleware records what happened in the Rack env.
      # The endpoint therefore sees a request whose body has only been read when an approval
      # covered it.
      #
      # @since 3.1.0
      # @api public
      class Scoped
        # Rack env key holding the description of the approval that was consulted, if any.
        #
        # @api public
        ROUTER_BODY_PARSER_APPROVAL = "router.body_parser_approval"

        # Rack env key holding how many times `rack.input` was read before the endpoint ran.
        #
        # @api public
        ROUTER_BODY_READS = "router.body_parser_reads"

        # Rack env key holding whether the request body was left readable for the endpoint.
        #
        # @api public
        ROUTER_BODY_REWOUND = "router.body_parser_rewound"

        RACK_INPUT = "rack.input"
        ROUTER_PARAMS = "router.params"
        CONTENT_TYPE = "CONTENT_TYPE"
        MEDIA_TYPE_MATCHER = /\s*[;,]\s*/
        FALLBACK_KEY = "_"

        # @return [Hanami::Router] the router whose real resolution decides each request
        # @api public
        attr_reader :router

        # @return [Hanami::Middleware::BodyParser::Approvals]
        # @api public
        attr_reader :approvals

        # @api public
        def initialize(app, router:, approvals: nil)
          @app = app
          @router = router
          @approvals = approvals || Approvals.new
        end

        # Approves a parser for a route subtree.
        #
        # @see Approvals#approve
        # @api public
        def approve(...)
          approvals.approve(...)
        end

        # @api public
        def call(env)
          matched = router.match_route(env)
          approval = approvals.for(matched.routable? ? matched.path : nil)

          env[ROUTER_BODY_PARSER_APPROVAL] = approval&.to_env
          env[ROUTER_BODY_READS] = 0

          return @app.call(env) unless approval && !env.key?(Router::ROUTER_PARSED_BODY)

          parser = parser_for(approval, env)
          return @app.call(env) unless parser

          read_body(env, parser)

          @app.call(env)
        end

        private

        # @api private
        def parser_for(approval, env)
          parser = approval.parser
          return parser if Array(parser.media_types).include?(media_type(env))

          nil
        end

        # @api private
        def read_body(env, parser)
          input = env[RACK_INPUT]
          return unless input

          input = env[RACK_INPUT] = Rack::RewindableInput.new(input) unless input.respond_to?(:rewind)
          input.rewind
          body = input.read
          env[ROUTER_BODY_READS] = env[ROUTER_BODY_READS].to_i + 1
          input.rewind
          env[ROUTER_BODY_REWOUND] = true

          return if body.nil? || body.empty?

          env[Router::ROUTER_PARSED_BODY] = parser.parse(body, env)
          env[ROUTER_PARAMS] = _symbolize(env[Router::ROUTER_PARSED_BODY])
        end

        # @api private
        def _symbolize(body)
          if body.is_a?(::Hash)
            Router::Params.deep_symbolize(body)
          else
            {FALLBACK_KEY => body}
          end
        end

        # @api private
        def media_type(env)
          content_type = env[CONTENT_TYPE]
          return unless content_type && !content_type.empty?

          content_type.split(MEDIA_TYPE_MATCHER, 2).first.downcase
        end
      end
    end
  end
end
