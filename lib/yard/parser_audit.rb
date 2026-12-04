# frozen_string_literal: true

require "yard"

# Offline verification kit for the security-review policy that only registered,
# per-run approved YARD parser extensions may participate in a build.
#
# The kit correlates three independent kinds of evidence for every run:
#
# 1. Enablement decision - {DecisionGate} writes `decisions.json`, one
#    decision per catalogue entry (approved/installed or denied) plus any
#    approval id absent from the catalogue.
# 2. Actual invocation - the marker-only extensions append a record to
#    `invocations-<run-id>.jsonl` every time their parser `#parse` runs.
# 3. Final product - {RegistryIndex} snapshots the `.yardoc` registry before
#    and after the run and {Evidence} partitions objects into freshly
#    generated and cache-retained (stale) objects.
#
# Both the command-line entry (`bin/yardoc -e yardoc_bootstrap.rb`) and the
# Ruby entry (`YARD::CLI::Yardoc.new.run(argv)`) drive the same gate and the
# same evidence model, so their dispositions are directly comparable.
module YARD
  module ParserAudit
    class << self
      # The gate installed by the `-e` bootstrap in the current process.
      # @return [DecisionGate, nil]
      attr_accessor :current_gate
    end
  end
end

require_relative "parser_audit/catalogue"
require_relative "parser_audit/invocation_sink"
require_relative "parser_audit/marker_parser"
require_relative "parser_audit/decision_gate"
require_relative "parser_audit/registry_index"
require_relative "parser_audit/evidence"
require_relative "parser_audit/runner"
require_relative "parser_audit/cli"
