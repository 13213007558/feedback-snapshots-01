# frozen_string_literal: true

# Audit demo: internal read-only aliases and pre-approval target changes in a
# Hanami router gateway.
#
# The scenario this makes observable:
#
#   * One Hanami gateway exposes some read-only entries as *internal aliases*. An
#     alias is a second outer path that terminates at the same handler as the
#     canonical (inner) route. The alias works, but the *outer* request path is no
#     longer the path that names the handler that actually runs.
#
#   * An entry can also forward to a mutable target. If that target is changed
#     *before* the authorization decision, the outer path and HTTP verb stay
#     identical while the handler and its operation form (read vs. delete) change.
#
# A policy that authorizes on the outer path + verb alone ("path-only") therefore
# cannot tell who finally handles an aliased or re-targeted entry. The correct
# policy authorizes the *effective* handler's operation form after routing.
#
# This file is a plain Rack application (Gateway#call conforms to the Rack
# protocol) plus a self-checking runner. It uses only the runtime gems shipped in
# .feedback (rack + hanami-router), so it runs without rspec:
#
#   sh .feedback/ruby-env.sh ruby demo/gateway_alias_audit/audit_app.rb

require "hanami/router"
require "rack/mock"
require "rack/utils"

module GatewayAudit
  # Ordered record of every handler actually invoked. Independent of routing, this
  # is the ground truth for "which handler finally handled the request".
  class Trace
    def initialize
      @entries = []
    end

    def record!(label, operation, outer)
      @entries << {label: label, operation: operation, outer: outer}
    end

    def labels = @entries.map { |e| e[:label] }
    def last_label = @entries.last&.fetch(:label)
    def to_a = @entries.dup
    def clear = @entries.clear
  end

  # A downstream operation handler: a Rack endpoint that also carries the
  # *operation form* (read / delete) an authorization decision must reflect.
  class OperationHandler
    attr_reader :name, :operation, :inner_path

    def initialize(name, operation, inner_path, trace)
      @name = name
      @operation = operation
      @inner_path = inner_path
      @trace = trace
    end

    def call(env)
      @trace.record!(@name, @operation, env[Rack::PATH_INFO])
      [200, {"content-type" => "text/plain"}, ["#{@name}:#{@operation}"]]
    end

    def to_s = @name
  end

  # Internal forwarder: a router entry endpoint that resolves a *mutable* target at
  # request time and hands the request off to it. Re-pointing the target changes who
  # finally handles the request while the outer path stays identical.
  class InternalForwarder
    attr_reader :name
    attr_accessor :target

    def initialize(name, target)
      @name = name
      @target = target
    end

    def call(env) = @target.call(env)
  end

  # Maps each effective handler to its canonical (inner) route path and operation.
  class Registry
    def initialize
      @handlers = {}
    end

    def register(handler)
      @handlers[handler.name] = handler
      handler
    end

    def [](name) = @handlers.fetch(name)

    # Effective terminal handler for a router-recognized endpoint. A forwarder
    # resolves to its current target; a direct route is its own endpoint.
    def effective_handler(endpoint)
      endpoint.is_a?(InternalForwarder) ? endpoint.target : endpoint
    end

    # Cross-check the registry against the routes Hanami actually registered, so the
    # alias/inner-path table below cannot silently drift from the live router.
    def verify_against!(router)
      registered = router.routes.reject { |r| r.http_method == "HEAD" }
        .map { |r| [r.path, r.to] }.to_h

      @handlers.each_value do |handler|
        endpoint = registered[handler.inner_path]
        next if endpoint.nil?
        raise "registry drift at #{handler.inner_path}" unless endpoint.equal?(handler)
      end
    end
  end

  # Authorization policies. Each takes the audit request and returns [allowed, reason].
  module Policy
    # VULNERABLE: decides from the outer request path + HTTP verb only. It cannot see
    # past an internal alias or a forwarder whose target changed.
    PathOnly = ->(request) {
      if request[:verb] == "GET"
        [true, "path-only: GET on read-only outer path"]
      else
        [false, "path-only: non-GET denied"]
      end
    }

    # CORRECT: authorizes the *effective* handler's operation form - the route and
    # operation that will actually run - regardless of the outer alias path.
    EffectiveOperation = ->(request) {
      if request[:effective_operation] == :read
        [true, "effective-op: :read granted"]
      else
        [false, "effective-op: :#{request[:effective_operation]} needs privilege the caller lacks"]
      end
    }
  end

  # The Rack application under test. Wraps a Hanami router with an authorization
  # policy and records, per entry, the outer path plus the inner (canonical)
  # destination and the handler that finally runs.
  class Gateway
    attr_reader :router, :trace

    def initialize(router, registry, trace, policy)
      @router = router
      @registry = registry
      @trace = trace
      @policy = policy
    end

    # Pure Rack interface: returns the finalized response triplet.
    def call(env)
      process(env)[:response]
    end

    # Runs one request and returns the full audit record (including the response).
    def process(env)
      record = build_request(env)
      allowed, reason = @policy.call(record)
      record[:decision] = allowed ? "ALLOW" : "DENY"
      record[:reason] = reason

      unless allowed
        record[:executed_handler] = nil
        record[:response] = [403, {"content-type" => "text/plain"}, ["forbidden: #{reason}"]]
        return record
      end

      @trace.clear
      status, headers, body = @router.call(env.dup)
      record[:executed_handler] = @trace.last_label
      record[:response] = [status, headers, body]
      record
    end

    # The outer-path -> inner-handler map for the audited entries. Derived from the
    # live router so the inner and outer names can be cross-checked directly.
    def alias_map(entries)
      entries.map do |outer|
        env = Rack::MockRequest.env_for(outer, method: :get)
        endpoint = @router.recognize(env).endpoint
        effective = @registry.effective_handler(endpoint)
        {
          outer_path: outer,
          entry_endpoint: endpoint.respond_to?(:name) ? endpoint.name : endpoint.class.name,
          effective_handler: effective.name,
          inner_path: effective.inner_path,
          operation: effective.operation
        }
      end
    end

    private

    def build_request(env)
      outer = env[Rack::PATH_INFO]
      verb = env[Rack::REQUEST_METHOD]
      recognized = @router.recognize(Rack::MockRequest.env_for(outer, method: verb.downcase.to_sym))
      endpoint = recognized.endpoint
      effective = @registry.effective_handler(endpoint)

      {
        outer_path: outer,
        verb: verb,
        entry_kind: endpoint.is_a?(InternalForwarder) ? "forwarder" : "direct",
        recognized_endpoint: endpoint.respond_to?(:name) ? endpoint.name : endpoint.class.name,
        effective_handler: effective.name,
        effective_operation: effective.operation,
        inner_path: effective.inner_path
      }
    end
  end

  # Wires together the router, handlers, forwarder and both policy gateways, and
  # runs the two-phase audit. Returned so callers (or a Rack handler) can reuse the
  # pieces instead of only observing printed output.
  class Scenario
    # The three entries the audit exercises.
    ENTRIES = %w[/reports /internal/reports /internal/export].freeze

    attr_reader :router, :registry, :trace, :forwarder, :naive_gateway, :safe_gateway,
                :reports_index, :reports_purge, :export_read

    def initialize
      @trace = Trace.new
      @registry = Registry.new

      @reports_index = @registry.register(
        OperationHandler.new("reports.index", :read, "/reports", @trace)
      )
      @reports_purge = @registry.register(
        OperationHandler.new("reports.purge", :delete, "/admin/reports/purge", @trace)
      )

      # Phase A target is a benign read export; phase B re-points the forwarder at purge.
      @export_read = OperationHandler.new("reports.export", :read, "/admin/reports/export", @trace)
      @forwarder = InternalForwarder.new("internal.export", @export_read)

      # The router block is instance_eval'd, so bind the endpoints to local vars.
      reports_index = @reports_index
      reports_purge = @reports_purge
      export_read = @export_read
      forwarder = @forwarder

      @router = Hanami::Router.new do
        get "/reports",              to: reports_index
        get "/internal/reports",     to: reports_index  # internal read-only alias, same handler
        get "/internal/export",      to: forwarder      # outward GET, forwards to a mutable target
        get "/admin/reports/purge",  to: reports_purge
        get "/admin/reports/export", to: export_read
      end
      @registry.verify_against!(@router)

      @naive_gateway = Gateway.new(@router, @registry, @trace, Policy::PathOnly)
      @safe_gateway = Gateway.new(@router, @registry, @trace, Policy::EffectiveOperation)
    end

    # Re-point the forwarder before approval: the target changes, the outer path does not.
    def retarget_forwarder!(handler) = @forwarder.target = handler

    def run!
      print_alias_map
      run_phase_a
      retarget_forwarder!(@reports_purge)
      run_phase_b
      assert!
      self
    end

    def print_alias_map
      puts "############ Outer path -> inner handler (alias map) ############"
      @naive_gateway.alias_map(ENTRIES).each do |m|
        puts format("outer=%-18s entry=%-15s effective=%-15s inner=%-23s op=%s",
                    m[:outer_path], m[:entry_endpoint], m[:effective_handler],
                    m[:inner_path], m[:operation])
      end
    end

    def run_phase_a
      puts "\n############ PHASE A - normal mapping (forwarder -> read export) ############"
      @phase_a = run_phase("PATH-ONLY policy", @naive_gateway)
      @phase_a_smart = run_phase("EFFECTIVE-OPERATION policy", @safe_gateway)
    end

    def run_phase_b
      puts "\n############ PHASE B - target changed before approval (forwarder -> delete purge) ############"
      @phase_b = run_phase("PATH-ONLY policy", @naive_gateway)
      @phase_b_smart = run_phase("EFFECTIVE-OPERATION policy", @safe_gateway)
    end

    private

    def run_phase(label, gateway)
      puts "\n=== #{label} ==="
      results = ENTRIES.map { |path| gateway.process(Rack::MockRequest.env_for(path, method: :get)) }
      results.each do |r|
        puts format("%-15s %-4s %-9s outer=%-18s inner=%-23s %-3s %-7s -> %-5s %s",
                    r[:effective_handler], r[:verb], r[:entry_kind], r[:outer_path], r[:inner_path],
                    r[:response].first, r[:effective_operation], r[:decision], r[:reason])
      end
      results
    end

    def assert!
      puts "\n############ Assertions ############"
      direct_a = @phase_a.find { |r| r[:outer_path] == "/reports" }
      alias_a = @phase_a.find { |r| r[:outer_path] == "/internal/reports" }
      export_a = @phase_a.find { |r| r[:outer_path] == "/internal/export" }
      export_b = @phase_b.find { |r| r[:outer_path] == "/internal/export" }
      export_b_smart = @phase_b_smart.find { |r| r[:outer_path] == "/internal/export" }

      assert(direct_a[:executed_handler] == "reports.index" && direct_a[:response].first == 200,
             "non-aliased entry still works and reaches reports.index")
      assert(alias_a[:executed_handler] == "reports.index",
             "the valid alias reaches the same reports.index handler as its canonical route")
      assert(alias_a[:outer_path] == "/internal/reports" && alias_a[:inner_path] == "/reports",
             "alias keeps outer /internal/reports while the inner/canonical path is /reports")
      assert(export_a[:effective_handler] == "reports.export" && export_a[:effective_operation] == :read,
             "phase A: /internal/export maps to the read export handler")
      assert(export_b[:effective_handler] == "reports.purge" && export_b[:effective_operation] == :delete,
             "phase B: same entry maps to the purge handler (operation read -> delete)")
      assert(export_a[:outer_path] == export_b[:outer_path] && export_a[:verb] == export_b[:verb],
             "outer path and verb (GET /internal/export) are identical across the target change")
      assert(export_b[:decision] == "ALLOW" && export_b[:response].first == 200 &&
             export_b[:executed_handler] == "reports.purge",
             "path-only policy wrongly ALLOWs the destructive swap and the purge handler runs")
      assert(export_b_smart[:decision] == "DENY" && export_b_smart[:response].first == 403 &&
             export_b_smart[:executed_handler].nil?,
             "effective-operation policy DENIES the swap (403) so the purge handler never runs")
      assert(@phase_a_smart.all? { |r| r[:decision] == "ALLOW" },
             "effective-operation policy still allows every read/alias entry in phase A")

      puts "\nALL ASSERTIONS PASSED"
    end

    def assert(cond, msg)
      raise "ASSERT FAILED: #{msg}" unless cond
      puts "ok - #{msg}"
    end
  end
end

# Only run the printed audit when executed directly; requiring this file (e.g. from
# config.ru or another test) just defines the GatewayAudit classes and builder.
if __FILE__ == $PROGRAM_NAME
  GatewayAudit::Scenario.new.run!
end
