# frozen_string_literal: true

# Demo: canary ("gray") rollout of per-route CSP candidates on top of an
# already-enforced Content Security Policy, using a fake Rack app.
#
# Scenario:
#   * The environment already enforces a mandatory CSP (the default config).
#   * Ops attaches one candidate policy to each of two routes.
#   * A candidate is served as Content-Security-Policy-Report-Only until it
#     is individually approved; only then is it merged into the enforced
#     Content-Security-Policy.
#   * Existing building blocks (named-append presets and route-local
#     overrides) still compose with both outcomes.
#
# Run with: ruby -Ilib examples/gray_rollout_demo.rb

require "rack"
require "secure_headers"

# Middleware that gates per-route candidate policies behind approval.
#
# Unapproved candidates are evaluated as report-only (the enforced policy is
# left untouched); approved candidates are promoted into the enforced policy.
class GrayRollout
  Candidate = Struct.new(:directives, :approved, keyword_init: true)

  def initialize(app, candidates)
    @app = app
    @candidates = candidates
  end

  def call(env)
    request = Rack::Request.new(env)
    candidate = @candidates[request.path_info]

    if candidate
      if candidate.approved
        SecureHeaders.append_content_security_policy_directives(request, candidate.directives, :enforced)
      else
        attach_report_only(request, candidate.directives)
      end
    end

    @app.call(env)
  end

  private

  # The report-only header carries the policy that *would* be enforced if the
  # candidate were promoted: the current enforced policy plus the candidate.
  def attach_report_only(request, directives)
    config = SecureHeaders.config_for(request)
    raise "GrayRollout requires an enforced base policy" if config.csp.opt_out?

    report_only = SecureHeaders::ContentSecurityPolicy.combine_policies(config.csp.to_h, directives)
    SecureHeaders.override_content_security_policy_directives(request, report_only, :report_only)
  end
end

# 1. The gray environment already enforces this mandatory policy.
SecureHeaders::Configuration.default do |config|
  config.csp = {
    default_src: %w('self'),
    script_src: %w('self' https://cdn.example.com),
    img_src: %w('self' https://images.example.com),
    style_src: %w('self'),
    report_uri: %w(/csp-report)
  }
end

# 2. An existing preset (named append) that routes already opt into.
SecureHeaders::Configuration.named_append(:analytics) do |_request|
  { script_src: %w(https://analytics.example.com) }
end

# 3. Fake Rack app. /checkout also uses a route-local override to show that
#    presets and overrides still compose with the gray mechanism.
app = lambda do |env|
  request = Rack::Request.new(env)
  case request.path_info
  when "/checkout"
    SecureHeaders.use_content_security_policy_named_append(request, :analytics)
    SecureHeaders.override_content_security_policy_directives(request, { img_src: %w('self' https://payments.example.com) }, :enforced)
    [200, { "content-type" => "text/plain" }, ["checkout"]]
  when "/search"
    SecureHeaders.use_content_security_policy_named_append(request, :analytics)
    [200, { "content-type" => "text/plain" }, ["search"]]
  else
    [200, { "content-type" => "text/plain" }, ["home"]]
  end
end

# 4. Ops' candidates: /checkout's is approved, /search's is still observing.
candidates = {
  "/checkout" => GrayRollout::Candidate.new(
    directives: { script_src: %w(https://checkout-v2.example.com) },
    approved: true
  ),
  "/search" => GrayRollout::Candidate.new(
    directives: { script_src: %w(https://search-v2.example.com) },
    approved: false
  )
}

stack = SecureHeaders::Middleware.new(GrayRollout.new(app, candidates))

# --- Demo run ---------------------------------------------------------------

ENFORCED = "content-security-policy".freeze
REPORT_ONLY = "content-security-policy-report-only".freeze

def assert(condition, message)
  raise "ASSERTION FAILED: #{message}" unless condition
  puts "  ok - #{message}"
end

mock = Rack::MockRequest.new(stack)

{
  "/checkout (candidate APPROVED)" => "/checkout",
  "/search (candidate observing)" => "/search",
  "/ (default route)" => "/"
}.each do |label, path|
  response = mock.get(path)
  puts "#{label}:"
  puts "  #{ENFORCED}: #{response[ENFORCED]}"
  puts "  #{REPORT_ONLY}: #{response[REPORT_ONLY] || '(none)'}"
  puts
end

checkout = mock.get("/checkout")
assert checkout[ENFORCED].include?("checkout-v2.example.com"), "approved candidate is enforced on /checkout"
assert checkout[ENFORCED].include?("analytics.example.com"), "named-append preset still composes on /checkout"
assert checkout[ENFORCED].include?("payments.example.com"), "route-local override still composes on /checkout"
assert checkout[ENFORCED].include?("cdn.example.com"), "base enforced policy is preserved on /checkout"
assert checkout[REPORT_ONLY].nil?, "no report-only header once the candidate is approved"

search = mock.get("/search")
assert !search[ENFORCED].include?("search-v2.example.com"), "unapproved candidate does not affect the enforced policy on /search"
assert search[ENFORCED].include?("analytics.example.com"), "preset still composes into the enforced policy on /search"
assert search[REPORT_ONLY].include?("search-v2.example.com"), "observing candidate is reported on /search"
assert search[REPORT_ONLY].include?("cdn.example.com"), "report-only policy is based on the enforced policy"
assert search[REPORT_ONLY].include?("analytics.example.com"), "preset also composes into the report-only policy"

home = mock.get("/")
assert home[ENFORCED] == "default-src 'self'; img-src 'self' images.example.com; " \
  "script-src 'self' cdn.example.com; style-src 'self'; report-uri /csp-report",
  "default route keeps exactly the original enforced policy"
assert home[REPORT_ONLY].nil?, "default route has no report-only header"

puts
puts "All assertions passed."
