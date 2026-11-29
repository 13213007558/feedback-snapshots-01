# frozen_string_literal: true

require "uri"
require "rack"
require "rack/mock_request"
require "secure_headers"

# Offline attribution fixture for SecureHeaders::Middleware and
# Referrer-Policy. Two Rack applications are exercised in-process through
# Rack::MockRequest. No sockets are opened and no browser is involved.
module ReferrerAttribution
  DEFAULT_POLICY = "strict-origin-when-cross-origin"
  NAMED_POLICIES = {
    relay_private: "no-referrer",
    landing_view: "same-origin",
  }.freeze
  APP_POLICIES = {
    launch: "origin-when-cross-origin",
    relay: "no-referrer-when-downgrade",
    landing: "unsafe-url",
  }.freeze

  # Fictional sites. Raw URLs are used only to drive the local apps; records
  # below expose target codes instead.
  SITES = {
    "EDGE-1" => "portal.alpha.test",
    "RELAY-1" => "relay.beta.test",
    "LANDING-1" => "portal.alpha.test",
  }.freeze
  APPROVED_TARGET_CODES = SITES.keys.freeze
  APPROVED_PATH_CODES = %w(PATH-A PATH-B CONTROL).freeze

  # A step is either executed ({from:, to:, path:, app_policy:, override:}) or
  # missing ({missing: "RELAY-1"}). `override: nil` means the default config.
  PATHS = {
    "PATH-A" => [
      {from: "EDGE-1", to: "RELAY-1", path: "/start/amber", app_policy: APP_POLICIES[:launch]},
      {from: "RELAY-1", to: "RELAY-1", path: "/relay/amber/1", app_policy: APP_POLICIES[:relay], override: :relay_private},
      {from: "RELAY-1", to: "LANDING-1", path: "/relay/amber/2", app_policy: APP_POLICIES[:relay]},
      {from: "LANDING-1", to: nil, path: "/landing", app_policy: APP_POLICIES[:landing], override: :landing_view},
    ],
    "PATH-B" => [
      {from: "EDGE-1", to: "RELAY-1", path: "/start/blue", app_policy: APP_POLICIES[:launch]},
      {from: "RELAY-1", to: "RELAY-1", path: "/relay/blue/1", app_policy: APP_POLICIES[:relay]},
      {from: "RELAY-1", to: "LANDING-1", path: "/relay/blue/2", app_policy: APP_POLICIES[:relay], override: :relay_private},
      {from: "LANDING-1", to: nil, path: "/landing", app_policy: APP_POLICIES[:landing], override: :landing_view},
    ],
    "CONTROL" => [
      {from: "EDGE-1", to: "LANDING-1", path: "/start/control", app_policy: APP_POLICIES[:launch]},
      {missing: "RELAY-1"},
      {missing: "RELAY-1"},
      {from: "LANDING-1", to: nil, path: "/landing", app_policy: APP_POLICIES[:landing], override: :landing_view},
    ],
  }.freeze
  PLANNED_SHAPE = %w(EDGE-1 RELAY-1 RELAY-1 LANDING-1).freeze

  Snapshot = Struct.new(:status, :headers) do
    def self.capture(status, headers)
      normalized = {}
      headers.each do |name, value|
        normalized[name.to_s.downcase] = value.is_a?(Array) ? value.map(&:dup) : value.to_s.dup
      end
      new(status, normalized)
    end

    def [](name)
      headers[name.to_s.downcase]
    end
  end

  # Inner probe snapshots exactly what the application returned before
  # SecureHeaders::Middleware merges its own headers.
  class Probe
    attr_reader :app_response

    def initialize(app)
      @app = app
    end

    def call(env)
      status, headers, body = @app.call(env)
      @app_response = Snapshot.capture(status, headers)
      [status, headers, body]
    end
  end

  class PortalApp
    def call(env)
      request = Rack::Request.new(env)
      case request.path
      when "/start/amber"
        redirect("https://#{SITES["RELAY-1"]}/relay/amber/1", APP_POLICIES[:launch])
      when "/start/blue"
        redirect("https://#{SITES["RELAY-1"]}/relay/blue/1", APP_POLICIES[:launch])
      when "/start/control"
        redirect("https://#{SITES["LANDING-1"]}/landing", APP_POLICIES[:launch])
      when "/landing"
        SecureHeaders.use_secure_headers_override(request, :landing_view)
        response(200, "text/html", APP_POLICIES[:landing], "landing")
      else
        response(404, "text/plain", nil, "not found")
      end
    end

    private

    def redirect(location, policy)
      status, headers, body = response(302, "text/plain", policy, "")
      headers["location"] = location
      [status, headers, body]
    end

    def response(status, content_type, policy, body)
      headers = {"content-type" => content_type}
      headers["referrer-policy"] = policy if policy
      [status, headers, [body]]
    end
  end

  class RelayApp
    def call(env)
      request = Rack::Request.new(env)
      case request.path
      when "/relay/amber/1"
        SecureHeaders.use_secure_headers_override(request, :relay_private)
        redirect("https://#{SITES["RELAY-1"]}/relay/amber/2")
      when "/relay/amber/2"
        redirect("https://#{SITES["LANDING-1"]}/landing")
      when "/relay/blue/1"
        redirect("https://#{SITES["RELAY-1"]}/relay/blue/2")
      when "/relay/blue/2"
        SecureHeaders.use_secure_headers_override(request, :relay_private)
        redirect("https://#{SITES["LANDING-1"]}/landing")
      else
        [404, {"content-type" => "text/plain"}, ["not found"]]
      end
    end

    private

    def redirect(location)
      headers = {
        "content-type" => "text/plain",
        "referrer-policy" => APP_POLICIES[:relay],
        "location" => location,
      }
      [302, headers, [""]]
    end
  end

  PORTAL_APP = PortalApp.new
  RELAY_APP = RelayApp.new

  class << self
    def timeline
      configure!
      {
        "fixture" => "secure_headers_referrer_attribution",
        "fixture_version" => 1,
        "approved_target_codes" => APPROVED_TARGET_CODES,
        "approved_path_codes" => APPROVED_PATH_CODES,
        "default_policy" => DEFAULT_POLICY,
        "paths" => PATHS.map { |path_code, steps| run_path(path_code, steps) },
      }
    end

    private

    def configure!
      reset_secure_headers!
      SecureHeaders::Configuration.default do |config|
        config.referrer_policy = DEFAULT_POLICY
      end
      NAMED_POLICIES.each do |name, policy|
        SecureHeaders::Configuration.override(name) do |config|
          config.referrer_policy = policy
        end
      end
    end

    def reset_secure_headers!
      configuration = SecureHeaders::Configuration
      %i(@default_config @overrides @appends @disabled @noop_config).each do |ivar|
        configuration.send(:remove_instance_variable, ivar) if configuration.instance_variable_defined?(ivar)
      end
    end

    def run_path(path_code, steps)
      hops = steps.each_with_index.map { |step, index| run_hop(path_code, index + 1, step) }
      {
        "path" => path_code,
        "planned_shape" => PLANNED_SHAPE,
        "terminal_target" => "LANDING-1",
        "hops" => hops,
      }
    end

    def run_hop(path_code, index, step)
      if step[:missing]
        return missing_hop(path_code, index, step[:missing])
      end

      host = SITES.fetch(step[:from])
      app = host == SITES["RELAY-1"] ? RELAY_APP : PORTAL_APP
      probe = Probe.new(app)
      stack = SecureHeaders::Middleware.new(probe)
      env = Rack::MockRequest.env_for("https://#{host}#{step[:path]}")
      status, headers, = stack.call(env)

      app_snapshot = probe.app_response
      middleware_snapshot = Snapshot.capture(status, headers)
      app_policy = app_snapshot["referrer-policy"]
      wire_policy = middleware_snapshot["referrer-policy"]

      {
        "path" => path_code,
        "hop" => index,
        "executed" => true,
        "from_target" => step[:from],
        "to_target" => target_code(middleware_snapshot["location"]),
        "app_response" => safe_response(app_snapshot),
        "middleware_response" => safe_response(middleware_snapshot),
        "config_basis" => step[:override] ? "named:#{step[:override]}" : "default",
        "attribution" => attribution(step[:override], wire_policy),
        "provenance" => {
          "app_header" => app_policy,
          "middleware_header" => wire_policy,
          "set_by" => set_by(app_policy, wire_policy),
        },
      }
    end

    def missing_hop(path_code, index, planned_target)
      {
        "path" => path_code,
        "hop" => index,
        "executed" => false,
        "planned_target" => planned_target,
        "from_target" => nil,
        "to_target" => nil,
        "app_response" => nil,
        "middleware_response" => nil,
        "config_basis" => nil,
        "attribution" => "unattributable",
        "provenance" => {
          "app_header" => nil,
          "middleware_header" => nil,
          "set_by" => "unattributable",
        },
      }
    end

    def attribution(override, wire_policy)
      if override
        wire_policy == NAMED_POLICIES.fetch(override) ? "named_override" : "unexpected"
      else
        wire_policy == DEFAULT_POLICY ? "default_policy" : "unexpected"
      end
    end

    def set_by(app_policy, wire_policy)
      if wire_policy.nil?
        "none"
      elsif app_policy.nil?
        "middleware_added"
      elsif app_policy == wire_policy
        "app"
      else
        "middleware_overwrite"
      end
    end

    def safe_response(snapshot)
      headers = {}
      %w(content-type referrer-policy).each do |name|
        value = snapshot[name]
        headers[name] = value unless value.nil?
      end
      {
        "status" => snapshot.status,
        "headers" => headers,
        "location_target" => target_code(snapshot["location"]),
      }
    end

    def target_code(url)
      return nil if url.nil?

      uri = URI.parse(url)
      return "RELAY-1" if uri.host == SITES["RELAY-1"] && uri.path.match?(%r{\A/relay/[a-z]+/\d\z})
      return "LANDING-1" if uri.host == SITES["LANDING-1"] && uri.path == "/landing"
      return "EDGE-1" if uri.host == SITES["EDGE-1"] && uri.path.start_with?("/start/")

      raise "Unregistered target URL encountered in fixture"
    end
  end
end
