# frozen_string_literal: true

module RouteAudit
  Probe = Struct.new(
    :scenario,
    :method,
    :path,
    :expected,
    :expected_condition,
    :expected_endpoint,
    :note,
    keyword_init: true
  )

  module Probes
    module_function

    def all
      [
        Probe.new(
          scenario: :before, method: "GET", path: "/admin/reports/42",
          expected: :dispatched, expected_endpoint: Reports::Show.name,
          note: "before: the admin read entry reached the shared Show action"
        ),
        Probe.new(
          scenario: :before, method: "POST", path: "/admin/reports/42",
          expected: :dispatched, expected_endpoint: Reports::Approve.name,
          note: "before: POST on the admin path reached the admin Approve action"
        ),
        Probe.new(
          scenario: :after, method: "GET", path: "/reports/42",
          expected: :dispatched, expected_endpoint: Reports::Show.name,
          note: "after: the approved public entry still reaches the same Show action"
        ),
        Probe.new(
          scenario: :after, method: "GET", path: "/admin/reports/42",
          expected: :not_recognized,
          note: "after: the withdrawn admin path is not dispatchable"
        ),
        Probe.new(
          scenario: :after, method: "POST", path: "/admin/reports/42",
          expected: :not_recognized,
          note: "after: the withdrawn admin method is not dispatchable"
        ),
        Probe.new(
          scenario: :after, method: "POST", path: "/reports/42",
          expected: :condition_unmet, expected_condition: :method_not_allowed,
          note: "after: swapping the method on the public path must not invoke Approve"
        ),
        Probe.new(
          scenario: :after, method: "PUT", path: "/reports/42",
          expected: :condition_unmet, expected_condition: :method_not_allowed,
          note: "after: another write method on the public path must not invoke Approve"
        ),
        Probe.new(
          scenario: :after, method: "DELETE", path: "/reports/42",
          expected: :condition_unmet, expected_condition: :method_not_allowed,
          note: "after: deleting through the public path must not invoke Approve"
        ),
        Probe.new(
          scenario: :after, method: "GET", path: "/reports/not-a-number",
          expected: :condition_unmet, expected_condition: :constraint_failed,
          note: "after: the numeric id request condition rejected the request before the endpoint"
        ),
        Probe.new(
          scenario: :after, method: "GET", path: "/reports/42/export",
          expected: :endpoint_rejected, expected_endpoint: Reports::Export.name,
          note: "after: the endpoint was entered and then rejected the request"
        ),
        Probe.new(
          scenario: :after, method: "GET", path: "/reports/42/unknown/extra",
          expected: :not_recognized,
          note: "after: an unknown path is a recognition failure, not a condition failure"
        )
      ]
    end
  end

  class Result
    attr_reader :probe, :classification, :condition, :status, :headers, :body,
                :recognized, :invoked, :error

    def initialize(probe:, classification:, condition: nil, status: nil, headers: {}, body: "",
                   recognized: {}, invoked: nil, error: nil)
      @probe = probe
      @classification = classification
      @condition = condition
      @status = status
      @headers = headers
      @body = body
      @recognized = recognized
      @invoked = invoked
      @error = error
    end

    def matched_expectation?
      classification == probe.expected &&
        (probe.expected_condition.nil? || condition == probe.expected_condition) &&
        (probe.expected_endpoint.nil? || invoked&.endpoint == probe.expected_endpoint)
    end

    def to_h
      {
        scenario: probe.scenario.to_s,
        method: probe.method,
        path: probe.path,
        expectation: probe.expected.to_s,
        expected_condition: probe.expected_condition&.to_s,
        expected_endpoint: probe.expected_endpoint,
        note: probe.note,
        classification: classification.to_s,
        condition: condition&.to_s,
        status: status,
        headers: headers,
        body: body,
        recognized: recognized,
        invoked_endpoint: invoked && {
          name: invoked.endpoint,
          method: invoked.method,
          path: invoked.path,
          params: invoked.params
        },
        error: error,
        matched_expectation: matched_expectation?
      }
    end
  end

  class ProbeRunner
    def initialize(scenario)
      @scenario = scenario
      @path_matchers = {}
    end

    def run(probe)
      @scenario.log.clear

      status, headers, body, error = call_router(probe)
      invoked = @scenario.log.last
      recognized = recognize(probe)
      classification, condition = classify(status, invoked, error, probe)

      Result.new(
        probe: probe,
        classification: classification,
        condition: condition,
        status: status,
        headers: headers,
        body: body,
        recognized: recognized,
        invoked: invoked,
        error: error
      )
    end

    private

    def call_router(probe)
      env = ::Rack::MockRequest.env_for(probe.path, method: probe.method)
      status, headers, body = @scenario.router.call(env)

      [status.to_i, normalize_headers(headers), read_body(body), nil]
    rescue StandardError => e
      [nil, {}, "", "#{e.class}: #{e.message}"]
    end

    def recognize(probe)
      env = ::Rack::MockRequest.env_for(probe.path, method: probe.method)
      route = @scenario.router.recognize(env)

      {
        routable: route.routable?,
        verb: route.verb,
        path: route.path,
        endpoint: route.endpoint&.class&.name,
        redirect: route.redirect?,
        params: route.params
      }
    rescue StandardError => e
      {error: "#{e.class}: #{e.message}"}
    end

    def classify(status, invoked, error, probe)
      return [:error, nil] if error

      if invoked
        return [status && status >= 400 ? :endpoint_rejected : :dispatched, nil]
      end

      case condition_reason(probe)
      when :method_not_allowed
        [:condition_unmet, :method_not_allowed]
      when :constraint_failed
        [:condition_unmet, :constraint_failed]
      when :unexpected_miss
        [:error, :unexpected_miss]
      else
        [:not_recognized, nil]
      end
    end

    # The router returns 404 for both an unknown path and a path whose constraints failed, and
    # 405 for a known path with the wrong method. Inspect the recorded routes, including their
    # constraints, to tell those cases apart without changing the router's response.
    def condition_reason(probe)
      shaped = @scenario.router.routes.select { |route| path_matches?(route, probe.path) }
      return nil if shaped.empty?

      matched = shaped.select { |route| constraints_match?(route, probe.path) }
      return :constraint_failed if matched.empty?

      method_matches = matched.any? { |route| method_matches?(route.http_method, probe.method) }
      method_matches ? :unexpected_miss : :method_not_allowed
    end

    def path_matches?(route, request_path)
      matcher_for(route, constraints: false).match(unescaped(request_path))
    rescue StandardError
      false
    end

    def constraints_match?(route, request_path)
      matcher_for(route, constraints: true).match(unescaped(request_path))
    rescue StandardError
      false
    end

    def matcher_for(route, constraints:)
      key = [route.path, constraints, constraints ? route.constraints : nil]
      @path_matchers[key] ||= Mustermann.new(
        route.path,
        type: :rails,
        version: "5.0",
        capture: constraints ? route.constraints : {}
      )
    end

    def unescaped(path)
      ::Rack::Utils.unescape_path(path)
    end

    def method_matches?(route_method, request_method)
      route_method == "*" || route_method.to_s.upcase == request_method.to_s.upcase
    end

    def normalize_headers(headers)
      headers.each_with_object({}) do |(key, value), output|
        output[key.to_s.downcase] = value
      end
    end

    def read_body(body)
      chunks = []

      if body.respond_to?(:each)
        body.each { |chunk| chunks << chunk.to_s }
      else
        chunks << body.to_s
      end

      body.close if body.respond_to?(:close)
      chunks.join
    end
  end
end
