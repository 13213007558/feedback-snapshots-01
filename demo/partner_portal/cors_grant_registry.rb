# frozen_string_literal: true

module PartnerPortal
  # CorsGrantRegistry is the single, mutable source of truth shared by the
  # Rack::Cors middleware (which only decides which CORS headers a browser sees)
  # and the application entry point (which decides whether a real request may
  # touch a sensitive action).
  #
  # Why both sides must consult this registry:
  #
  # A preflight response carrying `Access-Control-Max-Age` is cached by the
  # browser. Revoking a grant on the server cannot invalidate a cached
  # preflight that the browser already holds. Rack::Cors therefore cannot be
  # the security boundary. It reads the registry to emit headers for *fresh*
  # requests, while the entry-point guard reads the same registry on every
  # actual request and enforces the decision server-side, regardless of any
  # preflight the browser reused.
  #
  # A grant is keyed by [origin, action]. An action names a sensitive write
  # endpoint, e.g. "orders:create". `revoke` removes exactly one write
  # permission for one origin and never affects unrelated origins or the
  # public read surface.
  class CorsGrantRegistry
    Grant = Struct.new(:origin, :action, :max_age, keyword_init: true)

    def initialize
      @grants = {}
      @mutex = Mutex.new
    end

    def grant(origin, action, max_age:)
      @mutex.synchronize do
        @grants[key(origin, action)] =
          Grant.new(origin: origin, action: action, max_age: max_age)
      end
    end

    def revoke(origin, action)
      @mutex.synchronize { @grants.delete(key(origin, action)) }
    end

    def granted?(origin, action)
      @mutex.synchronize { @grants.key?(key(origin, action)) }
    end

    def max_age_for(origin, action)
      @mutex.synchronize do
        record = @grants[key(origin, action)]
        record&.max_age
      end
    end

    # Snapshot used by tests / diagnostics.
    def entries
      @mutex.synchronize { @grants.values.map(&:dup) }
    end

    private

    def key(origin, action)
      [origin, action]
    end
  end
end
