# frozen_string_literal: true

# On-call approval workflow for lifting a *temporary* Rack::Attack disable.
#
# Scenario
# --------
# An organisation (discriminator "org-77") was temporarily blocked from two
# business entries by two named blocklist rules. The on-call engineer holds an
# approval for ONE of them. This script shows that:
#
#   * the recovery is scoped to that single rule/discriminator pair,
#   * the window is time-boxed and the rule returns to enforcing afterwards,
#   * replaying the same recovery while the window is live does not extend it,
#   * the organisation stays limited by the other rule,
#   * a concurrent normal request observes a consistent entry decision,
#   * the two rules' persistent state and the actual request path stay in sync.
#
# Everything runs in process memory: a plain hash cache store, an in-memory
# temporary-disable registry, and a controllable clock. No external services.
#
# Run with the project's minimal runtime:
#   sh .feedback/ruby-env.sh ruby examples/temporary_disable_approval.rb

require "rack"
require "rack/mock"
require "rack/attack"

ORG = "org-77"
CHECKOUT_RULE = "block_checkout_org".freeze
LOGIN_RULE = "block_login_org".freeze
CHECKOUT_PATH = "/checkout"
LOGIN_PATH = "/login"
TTL_SECONDS = 300

# Minimal in-memory cache store implementing the surface Rack::Attack expects.
class MemoryCacheStore
  def initialize
    @data = {}
  end

  def read(key)
    @data[key]
  end

  def write(key, value, options = {})
    @data[key] = value
  end

  def delete(key)
    @data.delete(key)
  end

  def increment(key, count = 1, _options = {})
    @data[key] = (@data[key] || 0) + count
  end
end

# Deterministic, manually advanced clock so the TTL window is reproducible.
class ControlledClock
  attr_reader :now

  def initialize(start)
    @now = start
  end

  def call
    @now
  end

  def advance(seconds)
    @now += seconds
  end
end

# Thread rendezvous: every thread waits until +release+ is called.
class StartBarrier
  def initialize
    @mutex = Mutex.new
    @condition = ConditionVariable.new
    @open = false
  end

  def wait
    @mutex.synchronize do
      @condition.wait(@mutex) until @open
    end
  end

  def release
    @mutex.synchronize do
      @open = true
      @condition.broadcast
    end
  end
end

# Tiny assertion helper so the demo verifies itself without a test framework.
module Checks
  def self.check(label, actual, expected)
    if actual == expected
      puts "  ok   #{label} (#{actual.inspect})"
    else
      puts "  FAIL #{label}: expected #{expected.inspect}, got #{actual.inspect}"
      raise "assertion failed: #{label}"
    end
  end
end

clock = ControlledClock.new(Time.utc(2026, 11, 29, 10, 0, 0))
registry = Rack::Attack::TemporaryDisable.new(clock: clock)
registry.register_rule(CHECKOUT_RULE)
registry.register_rule(LOGIN_RULE)

Rack::Attack.cache.store = MemoryCacheStore.new
Rack::Attack.clear_configuration

# A blocklist that defers to the registry: when an approved, unexpired override
# exists for exactly this rule + discriminator, the block is skipped. The rule
# itself is never deleted, so it keeps enforcing for everyone else and resumes
# the moment the window expires. Each rule also guards its own entry path.
block_with_override = lambda do |rule_name, path, discriminator|
  lambda do |request|
    org = request.get_header("HTTP_X_ORG_ID")
    request.path == path && org == discriminator && !registry.active?(rule_name, org)
  end
end

Rack::Attack.blocklist(CHECKOUT_RULE, &block_with_override.call(CHECKOUT_RULE, CHECKOUT_PATH, ORG))
Rack::Attack.blocklist(LOGIN_RULE, &block_with_override.call(LOGIN_RULE, LOGIN_PATH, ORG))

downstream = lambda { |_env| [200, { "content-type" => "text/plain" }, ["entry reached"]] }
app = Rack::Attack.new(downstream)

def request_entry(app, path, org)
  env = Rack::MockRequest.env_for(path, "HTTP_X_ORG_ID" => org)
  status, _headers, _body = app.call(env)
  matched = env["rack.attack.matched"]
  [status, matched]
end

def print_snapshot(registry, title, at:)
  puts "\n#{title}"
  registry.snapshot(ORG, at: at).each do |rule_name, state|
    grant = registry.grant_for(rule_name, ORG)
    detail = grant.nil? ? "no override" : "window #{grant.starts_at.utc.iso8601}..#{grant.expires_at.utc.iso8601} [#{grant.ticket}]"
    puts format("  %-20<rule>s %<state>-22s %<detail>s", rule: rule_name, state: state, detail: detail)
  end
end

puts "=== 1. Baseline: both entries blocked, no approvals yet ==="
status, matched = request_entry(app, CHECKOUT_PATH, ORG)
Checks.check("checkout blocked before approval", [status, matched], [403, CHECKOUT_RULE])
status, matched = request_entry(app, LOGIN_PATH, ORG)
Checks.check("login blocked before approval", [status, matched], [403, LOGIN_RULE])
status, = request_entry(app, CHECKOUT_PATH, "org-other")
Checks.check("unrelated org still passes checkout", status, 200)
print_snapshot(registry, "persistent rule state:", at: clock.now)

puts "\n=== 2. Approval authority issues an approval for the CHECKOUT rule only ==="
checkout_approval = Rack::Attack::TemporaryDisable::Approval.new(
  rule_name: CHECKOUT_RULE,
  discriminator: ORG,
  ttl_seconds: TTL_SECONDS,
  ticket: "APPR-1001",
  approver: "on-call:liwei"
)
outcome, grant = registry.apply(checkout_approval)
Checks.check("first recovery is granted", outcome, :granted)
Checks.check("grant starts now", grant.starts_at, clock.now)
Checks.check("grant expires after TTL", grant.expires_at, clock.now + TTL_SECONDS)

puts "\n=== 3. Replay the identical recovery while the window is live ==="
replay_outcome, replay_grant = registry.apply(checkout_approval)
Checks.check("duplicate recovery does not stack", replay_outcome, :already_active)
Checks.check("duplicate keeps the same expiry", replay_grant.expires_at, grant.expires_at)
print_snapshot(registry, "persistent rule state:", at: clock.now)

puts "\n=== 4. Actual request path after the scoped recovery ==="
status, matched = request_entry(app, CHECKOUT_PATH, ORG)
Checks.check("checkout entry now reached", [status, matched], [200, nil])
status, matched = request_entry(app, LOGIN_PATH, ORG)
Checks.check("login entry still blocked by the other rule", [status, matched], [403, LOGIN_RULE])

puts "\n=== 5. Concurrent duplicate recovery + normal traffic on the same key ==="
barrier = StartBarrier.new
outcomes = []
request_results = []
threads = 4.times.map do |index|
  Thread.new do
    barrier.wait
    if index.zero?
      outcomes << registry.apply(checkout_approval)
    else
      request_results << request_entry(app, CHECKOUT_PATH, ORG)
    end
  end
end
barrier.release
threads.each(&:join)

Checks.check("concurrent recovery stays idempotent", outcomes.map(&:first), [:already_active])
Checks.check("concurrent normal traffic reaches the entry",
            request_results.uniq, [[200, nil]])
Checks.check("all three normal requests were served", request_results.size, 3)

puts "\n=== 6. Approval cannot reach a rule it was not issued for ==="
wrong_rule_approval = Rack::Attack::TemporaryDisable::Approval.new(
  rule_name: "block_admin_org",
  discriminator: ORG,
  ttl_seconds: TTL_SECONDS,
  ticket: "APPR-9999",
  approver: "on-call:liwei"
)
begin
  registry.apply(wrong_rule_approval)
  raise "expected UnknownRuleError"
rescue Rack::Attack::TemporaryDisable::UnknownRuleError => e
  Checks.check("unknown rule approval rejected", e.message, "block_admin_org")
end

puts "\n=== 7. Window elapses: the rule returns to enforcing on its own ==="
clock.advance(TTL_SECONDS + 1)
print_snapshot(registry, "persistent rule state after TTL:", at: clock.now)
Checks.check("checkout override marked expired",
            registry.state_for(CHECKOUT_RULE, ORG), :expired)
Checks.check("login rule was never overridden",
            registry.state_for(LOGIN_RULE, ORG), :enforced)
status, matched = request_entry(app, CHECKOUT_PATH, ORG)
Checks.check("checkout blocked again once expired", [status, matched], [403, CHECKOUT_RULE])
status, matched = request_entry(app, LOGIN_PATH, ORG)
Checks.check("login still blocked by its own rule", [status, matched], [403, LOGIN_RULE])

puts "\nAll checks passed."
