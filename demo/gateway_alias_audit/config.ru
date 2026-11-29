# frozen_string_literal: true

# Mounts the audit gateway as a plain Rack application.
#
# The policy is chosen with the AUDIT_POLICY env var so both behaviors can be hit
# over real HTTP without editing code:
#
#   AUDIT_POLICY=safe      (default) authorize the effective handler's operation
#   AUDIT_POLICY=path_only authorize on outer path + verb only (vulnerable)
#
# With no server (local binding is disabled in some sandboxes) the same app can be
# exercised in-process via Rack::MockRequest; see audit_app.rb and the README.

require_relative "audit_app"

scenario = GatewayAudit::Scenario.new

run case ENV["AUDIT_POLICY"]
    when "path_only"
      scenario.naive_gateway
    else
      scenario.safe_gateway
    end
