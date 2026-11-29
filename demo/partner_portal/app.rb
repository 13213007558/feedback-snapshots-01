# frozen_string_literal: true

require 'json'
require 'logger'
require 'rack'
require 'rack/cors'

require_relative 'cors_grant_registry'

module PartnerPortal
  # Keeps Rack::Cors debug logging (and thus the X-Rack-CORS classification
  # header) enabled without flooding the demo's standard output.
  module DemoLogger
    def self.instance
      @instance ||= Logger.new($stderr, level: Logger::WARN)
    end
  end

  class App
    # Origin of the partner portal whose write permission operations may revoke.
    PARTNER_ORIGIN = 'https://partner.example.com'
    # A second, independently-registered origin that must keep working.
    SIBLING_ORIGIN = 'https://sibling.example.com'
    # Action name for the sensitive write endpoint.
    WRITE_ACTION = 'orders:create'

    SENSITIVE_PATH = '/api/orders'
    PUBLIC_PATH = '/api/catalog'

    # Entry-point guard. This runs *inside* the Rack::Cors layer and is the
    # real security boundary. CORS headers never authorize anything: a browser
    # that cached an approved preflight will still send the actual request
    # after the grant is gone, and non-browser clients ignore CORS entirely.
    class WriteGrantGuard
      def initialize(app, registry)
        @app = app
        @registry = registry
      end

      def call(env)
        request = Rack::Request.new(env)
        if sensitive_write?(request)
          origin = env[Rack::Cors::HTTP_ORIGIN]
          unless origin && @registry.granted?(origin, App::WRITE_ACTION)
            return [
              403,
              { 'content-type' => 'application/json' },
              [{ error: 'write permission revoked', origin: origin }.to_json]
            ]
          end
        end
        @app.call(env)
      end

      private

      def sensitive_write?(request)
        request.post? && request.path_info == App::SENSITIVE_PATH
      end
    end

    # In-memory business write counter; incremented only when a write is
    # actually performed, never when the guard rejects the request.
    class WriteCounter
      def initialize
        @mutex = Mutex.new
        @count = 0
      end

      def increment
        @mutex.synchronize { @count += 1 }
      end

      def value
        @mutex.synchronize { @count }
      end
    end

    def self.build(registry, counter = WriteCounter.new, logger: DemoLogger.instance)
      # Both the Rack::Cors block and the guard close over the *same* registry
      # object. That shared object is the convention between the two layers.
      Rack::Builder.new do
        use Rack::Cors, debug: true, logger: logger do
          # Sensitive, credentialed writes. The origin block consults the live
          # registry on every request, so a fresh preflight reflects revocation
          # immediately even while old preflights stay cached in browsers.
          allow do
            origins do |source, _env|
              registry.granted?(source, App::WRITE_ACTION)
            end
            resource App::SENSITIVE_PATH,
                     methods: %i[post options],
                     headers: :any,
                     credentials: true,
                     max_age: registry.max_age_for(PARTNER_ORIGIN, App::WRITE_ACTION) || 86_400
          end

          # Public read surface. Always open, wildcard origin, no credentials.
          # Revoking a write grant never changes this rule.
          allow do
            origins '*'
            resource "#{PUBLIC_PATH}/*",
                     methods: %i[get options],
                     headers: :any,
                     max_age: 600
          end
        end

        use WriteGrantGuard, registry

        run(lambda do |env|
          request = Rack::Request.new(env)
          case [request.request_method, request.path_info]
          in ['POST', SENSITIVE_PATH]
            counter.increment
            [201, { 'content-type' => 'application/json' },
             [{ ok: true, writes: counter.value }.to_json]]
          in ['GET', %r{\A#{PUBLIC_PATH}/}]
            [200, { 'content-type' => 'application/json' },
             [{ items: %w[widget gadget] }.to_json]]
          else
            [404, { 'content-type' => 'application/json' },
             [{ error: 'not found' }.to_json]]
          end
        end)
      end
    end
  end
end
