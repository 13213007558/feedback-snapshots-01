# frozen_string_literal: true

# Bootstrap for the REAL YARD command-line / Ruby entries.
#
# Loaded through `yardoc -e examples/parser_audit/yardoc_bootstrap.rb`
# (YARD::CLI::Command#load_script uses Kernel#load while option parsing,
# before any source is parsed). The same file is passed in argv to the
# in-process Ruby entry `YARD::CLI::Yardoc.new.run(argv)`, so the command-line
# and Ruby ends execute the identical enablement path.
#
# Run context is supplied by environment variables (the matrix runner sets
# them per phase and per entry):
#
#   YARD_AUDIT_RUN_ID        required; correlation id for this run
#   YARD_AUDIT_EVIDENCE_DIR  required; directory for decisions/traces
#   YARD_AUDIT_APPROVE       optional; comma-separated approved extension ids
#   YARD_AUDIT_POLICY        optional; policy name recorded in decisions

audit_root = File.expand_path("../../..", __dir__)
lib_dir = File.join(audit_root, "lib")
$LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)

require "yard/parser_audit"

run_id = ENV["YARD_AUDIT_RUN_ID"].to_s
evidence_dir = ENV["YARD_AUDIT_EVIDENCE_DIR"].to_s
approved = ENV.fetch("YARD_AUDIT_APPROVE", "").split(",").map(&:strip).reject(&:empty?)
policy_name = ENV["YARD_AUDIT_POLICY"]

if run_id.empty? || evidence_dir.empty?
  warn "yardoc_bootstrap: YARD_AUDIT_RUN_ID and YARD_AUDIT_EVIDENCE_DIR must be set"
  exit 2
end

gate = YARD::ParserAudit::DecisionGate.new(
  approved,
  run_id: run_id,
  evidence_dir: evidence_dir,
  policy_name: policy_name.nil? || policy_name.empty? ? nil : policy_name
)
gate.install!

YARD::ParserAudit.current_gate = gate

$stderr.puts "yardoc_bootstrap: run=#{run_id} approved=#{approved.inspect} " \
             "installed=#{gate.installed_ids.inspect} denied=#{gate.denied_ids.inspect}" \
  unless ENV["YARD_AUDIT_QUIET"] == "1"
