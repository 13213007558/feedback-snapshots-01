# frozen_string_literal: true

module Rack
  class Cors
    class Result
      MISS_NO_ORIGIN = 'no-origin'
      MISS_NO_PATH   = 'no-path'

      MISS_NO_METHOD   = 'no-method'
      MISS_DENY_METHOD = 'deny-method'
      MISS_DENY_HEADER = 'deny-header'

      attr_accessor :preflight, :hit, :miss_reason

      def hit?
        !!hit
      end

      def preflight?
        !!preflight
      end

      def miss(reason)
        self.hit = false
        self.miss_reason = reason
      end

      def self.hit(env)
        r = Result.new
        r.preflight = false
        r.hit = true
        env[Rack::Cors::ENV_KEY] = r
      end

      def self.miss(env, reason)
        r = Result.new
        r.preflight = false
        r.hit = false
        r.miss_reason = reason
        env[Rack::Cors::ENV_KEY] = r
      end

      def self.preflight(env)
        r = Result.new
        r.preflight = true
        env[Rack::Cors::ENV_KEY] = r
      end

      # Internal-only summary of how the request was handled. It is written to
      # the logger in debug mode and must never be exposed on the HTTP response,
      # where it would be readable by browsers.
      def debug_message
        if hit?
          preflight? ? 'preflight-hit' : 'hit'
        else
          [
            (preflight? ? 'preflight-miss' : 'miss'),
            miss_reason
          ].join('; ')
        end
      end
    end
  end
end
