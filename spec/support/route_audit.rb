# frozen_string_literal: true

require "csv"
require "json"
require "mustermann/rails"
require "rack"
require "time"
require "hanami/router"
require "hanami/router/formatter/csv"

# Local-request acceptance for a router's route table.
#
# This is release review tooling. It keeps two route definitions (before and after a
# deployment), sends real Rack requests through real Hanami::Router instances, and records
# whether a request was not recognized, was stopped by a method/path constraint, reached an
# endpoint, or reached an endpoint that then rejected it.
#
# The public route table is rendered separately from the internal reconciliation record, so
# details about withdrawn internal entries never leak into the table meant for distribution.
module RouteAudit
  require_relative "route_audit/dispatch_log"
  require_relative "route_audit/scenarios"
  require_relative "route_audit/probe"
  require_relative "route_audit/public_table"
  require_relative "route_audit/reconciler"
  require_relative "route_audit/acceptance"
  require_relative "route_audit/audit"
end
