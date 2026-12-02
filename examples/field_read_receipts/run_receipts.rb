# frozen_string_literal: true

# End-to-end acceptance check for the per-rule field-read permission feature.
#
# Run from the repository root with the locked local environment:
#
#   sh .feedback/ruby-env.sh ruby examples/field_read_receipts/run_receipts.rb
#
# or with plain Ruby from the repository root:
#
#   ruby -Ilib examples/field_read_receipts/run_receipts.rb
#
# The script drives `FieldReadReceipts::TicketContract` through the exact
# scenario from the task and asserts every checkpoint:
#   1. reasonable billing input: rule 1 only reads granted (transformed) paths;
#      rule 2 reaches the same leaf name at another path via another access
#      method and is rejected at that precise read;
#   2. an input error on rule 1's declared dependency keeps rule 1 from ever
#      entering, while the rejection is still attributed to rule 2;
#   3. a fresh re-validation after the denial proves per-call/per-rule grant
#      isolation (no borrowing of the previous rule's permission);
#   4. schema coercion, defaults, missing values, array items and ordinary
#      rule errors keep their historical behavior;
#   5. a focused two-rule probe proves a later rule/call cannot reuse an
#      earlier rule's grant through a different access method.

LIB_PATH = File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift(LIB_PATH) unless $LOAD_PATH.include?(LIB_PATH)

require_relative "ticket_contract"

module FieldReadReceipts
  # Minimal assertion collector with readable PASS/FAIL output.
  class Checker
    attr_reader :passed, :failures

    def initialize(out = $stdout)
      @out = out
      @passed = 0
      @failures = []
    end

    def section(title)
      @out.puts
      @out.puts "== #{title} =="
    end

    def check(label, expected, actual)
      if expected == actual
        @passed += 1
        @out.puts "  PASS  #{label}: #{actual.inspect}"
      else
        @failures << [label, expected, actual]
        @out.puts "  FAIL  #{label}: expected=#{expected.inspect} actual=#{actual.inspect}"
      end
    end

    def check_true(label, actual)
      check(label, true, !!actual)
    end

    def finish
      @out.puts
      @out.puts "RECEIPT CHECKS: #{@passed} passed, #{@failures.size} failed"
      return if @failures.empty?

      @failures.each do |label, expected, actual|
        @out.puts "  FAILED CHECK: #{label} (expected #{expected.inspect}, got #{actual.inspect})"
      end
      exit 1
    end
  end

  # Drives one call and normalizes the denied-read outcome.
  def self.invoke(contract, input, context = {})
    result = contract.call(input, context)
    {outcome: :ok, result: result, ledger: result.read_ledger}
  rescue Dry::Validation::ReadDeniedError => error
    {outcome: :denied, error: error, ledger: error.ledger}
  end

  # Prints the rule lifecycle and every actual read as a receipt trail.
  def self.print_ledger(out, ledger, title)
    out.puts "  -- receipt: #{title} --"
    ledger.rule_events.each do |event|
      if event.entered?
        out.puts format("  RULE  #%d ENTERED keys=%s", event.rule_index, event.rule_keys.inspect)
      else
        out.puts format("  RULE  #%d SKIPPED  reason=%s keys=%s",
                        event.rule_index, event.reason.inspect, event.rule_keys.inspect)
      end
    end

    ledger.reads.each do |event|
      out.puts format(
        "  READ  r%d#%02d rule=%d via %-5s spec=%-30s path=%-34s value=%-26s %-7s @%s",
        event.rule_index, event.sequence, event.rule_index, "##{event.method}",
        event.spec.inspect, event.path.inspect, event.value.inspect[0, 26],
        event.decision.upcase, event.location
      )
    end

    ledger.denials.each { |event| out.puts "  DENY  #{event.inspect}" }
  end

  # Legacy-compatibility contract: no `reads:` grants, so the gate runs in
  # audit-only mode and every historical validation behavior must be intact.
  class LegacyBehaviorContract < Dry::Validation::Contract
    Types = Dry.Types()

    params do
      required(:name).filled(:string)
      optional(:age).value(Types::Integer.default(18))
      required(:tags).array(:string)
      required(:items).array(:hash) do
        required(:sku).filled(:string)
        required(:qty).filled(:integer)
      end
    end

    rule(:name) do
      key.failure("name too short") if values[:name].length < 2
    end

    rule(:items).each do |index:|
      key([:items, index, :qty]).failure("qty must be positive") if value[:qty] <= 0
    end
  end

  # Isolation probe: rule 1 may read shared.name; rule 2 is granted only
  # other.name and tries to reach shared.name through a positional dig read.
  class BorrowProbeContract < Dry::Validation::Contract
    params do
      required(:shared).hash { required(:name).filled(:string) }
      required(:other).hash { required(:name).filled(:string) }
    end

    rule(:shared, reads: [[:shared, :name]]) do
      values[[:shared, :name]]
    end

    rule(:other, reads: [[:other, :name]]) do
      values[[:other, :name]]
      values[:shared, :name]
    end
  end
end

if $PROGRAM_NAME == __FILE__
  out = $stdout
  checks = FieldReadReceipts::Checker.new(out)
  contract = FieldReadReceipts::TicketContract.new

  checks.section("STEP 0  library loaded from this checkout")
  call_location = Dry::Validation::Contract.instance_method(:call).source_location.first
  out.puts "  Contract#call loaded from: #{call_location}"
  checks.check_true("local dry-validation lib is loaded", call_location.end_with?("lib/dry/validation/contract.rb"))

  # ---------------------------------------------------------------------------
  # STEP 1: reasonable billing input. Rule 1 stays inside its grants and reads
  # normalized/defaulted/coerced values; rule 2's cross-path access is denied.
  # ---------------------------------------------------------------------------
  checks.section("STEP 1  reasonable billing input (rule 1 approved-only, rule 2 cross-path)")
  billing_input = {
    ticket_type: "billing",
    subject: "Invoice question",
    tags: ["vip", "urgent"],
    attachments: [{name: "invoice.pdf", kind: "pdf"}],
    billing: {contact: "billing-ada@example.test", sla_hours: "24"},
    agent: {name: "Agent Lin"},
    metadata: {name: "Q3 billing template"}
  }

  run1 = FieldReadReceipts.invoke(contract, billing_input)
  FieldReadReceipts.print_ledger(out, run1[:ledger], "billing happy path")

  checks.check("run1 outcome", :denied, run1[:outcome])
  denial1 = run1[:error]
  ledger1 = run1[:ledger]

  checks.check("run1 rule lifecycle count", 2, ledger1.rule_events.size)
  checks.check("run1 entered rule indexes", [1, 2], ledger1.rule_entries.map(&:rule_index))
  checks.check("run1 skipped rule indexes", [], ledger1.rule_skips.map(&:rule_index))

  rule1_reads = ledger1.reads(rule_index: 1)
  checks.check("run1 rule1 actual read count", 6, rule1_reads.size)
  checks.check(
    "run1 rule1 actual read paths (order)",
    [[:ticket_type], [:priority], [:channel], [:tags], [:billing, :contact], [:billing, :sla_hours]],
    rule1_reads.map(&:path)
  )
  checks.check_true("run1 rule1 every read allowed", rule1_reads.all?(&:allowed?))

  values_by_path = rule1_reads.to_h { |event| [event.path, event.value] }
  checks.check("run1 transformed ticket_type", "billing", values_by_path[[:ticket_type]])
  checks.check("run1 default priority applied by schema", "normal", values_by_path[[:priority]])
  checks.check("run1 default channel applied by schema", "web", values_by_path[[:channel]])
  checks.check("run1 normalized array tags", ["vip", "urgent"], values_by_path[[:tags]])
  checks.check("run1 normalized nested contact", "billing-ada@example.test", values_by_path[[:billing, :contact]])
  checks.check("run1 coerced nested sla_hours", 24, values_by_path[[:billing, :sla_hours]])
  checks.check("run1 sla_hours transformed class", Integer, values_by_path[[:billing, :sla_hours]].class)

  declared_r1_grants = FieldReadReceipts::TicketContract.rules[0].read_grants
  checks.check("rule1 declared grant specs (dependencies/grants are not the read log)", 8, declared_r1_grants.size)
  checks.check_true("rule1 actual reads are a subset of declared grants",
                    rule1_reads.all? { |event| Dry::Validation::ReadGate.new(
                      rule_index: 1, rule_keys: [], grants: declared_r1_grants, ledger: nil
                    ).allowed?(event.path) })

  rule2_reads = ledger1.reads(rule_index: 2)
  checks.check("run1 rule2 observed reads (incl. denied)", 2, rule2_reads.size)
  approved_name = rule2_reads.first
  rejected_name = rule2_reads.last
  checks.check("run1 rule2 approved same-name path", [:agent, :name], approved_name.path)
  checks.check("run1 rule2 approved access method", :[], approved_name.method)
  checks.check("run1 rule2 approved value", "Agent Lin", approved_name.value)
  checks.check("run1 rule2 approved decision", :allowed, approved_name.decision)
  checks.check("run1 rule2 rejected same-name other path", [:metadata, :name], rejected_name.path)
  checks.check("run1 rule2 rejected access method", :dig, rejected_name.method)
  checks.check("run1 rule2 rejected spec", [:metadata, :name], rejected_name.spec)
  checks.check("run1 rule2 rejected decision", :denied, rejected_name.decision)

  checks.check("denial error class", Dry::Validation::ReadDeniedError, denial1.class)
  checks.check("denial attributed to rule index", 2, denial1.rule_index)
  checks.check("denial path", [:metadata, :name], denial1.path)
  checks.check("denial method", :dig, denial1.method)
  checks.check("denial grant snapshot is rule2's own", [[:agent, :name]], denial1.granted_paths)
  checks.check_true(
    "denial location references the delivered contract",
    denial1.location.include?("ticket_contract.rb")
  )
  call_site_path = denial1.location.sub(/:\d+\z/, "")
  call_site_line = denial1.location.split(":").last.to_i
  source_line = File.read(call_site_path).lines[call_site_line - 1].to_s
  checks.check_true(
    "denied read is exactly the metadata dig call",
    source_line.include?("values.dig(:metadata, :name)")
  )
  checks.check("denial carries the call ledger", ledger1, denial1.ledger)
  checks.check("ledger denial count", 1, ledger1.denials.size)
  checks.check("all denials attributed to rule 2", [2], ledger1.denials.map(&:rule_index).uniq)
  checks.check_true("rule2 gate did not inherit rule1 billing grant",
                    !denial1.granted_paths.include?([:billing, :contact]))

  # ---------------------------------------------------------------------------
  # STEP 2: input error on rule 1's dependency -> rule 1 never executes.
  # ---------------------------------------------------------------------------
  checks.section("STEP 2  invalid ticket_type keeps rule 1 out of execution")
  bad_type_input = {
    ticket_type: "urgent",
    subject: "bad ticket",
    tags: ["x"],
    agent: {name: "Agent Lin"},
    metadata: {name: "M"}
  }

  schema_result = contract.schema.(bad_type_input)
  checks.check_true("schema rejects the bad ticket type", !schema_result.success?)
  checks.check_true("schema error is on ticket_type", schema_result.errors.to_h.key?(:ticket_type))
  checks.check_true("schema ticket_type message names allowed values",
                    schema_result.errors.to_h[:ticket_type].first.to_s.include?("billing"))

  run2 = FieldReadReceipts.invoke(contract, bad_type_input)
  FieldReadReceipts.print_ledger(out, run2[:ledger], "invalid ticket_type")

  checks.check("run2 outcome", :denied, run2[:outcome])
  denial2 = run2[:error]
  ledger2 = run2[:ledger]

  checks.check("run2 schema error paths snapshot", [[:ticket_type]], ledger2.schema_error_paths)
  skip1 = ledger2.rule_skips.find { |event| event.rule_index == 1 }
  checks.check_true("run2 rule1 skip event recorded", !skip1.nil?)
  checks.check("run2 rule1 skip reason", :schema_error, skip1&.reason)
  checks.check("run2 rule1 declared keys", [:ticket_type], skip1&.rule_keys)
  checks.check("run2 rule1 entered count", 0, ledger2.rule_entries.count { |event| event.rule_index == 1 })
  checks.check("run2 rule1 actual read events", 0, ledger2.reads(rule_index: 1).size)
  checks.check("run2 rule1 denial events", 0, ledger2.denials.count { |event| event.rule_index == 1 })
  checks.check("run2 entered rules", [2], ledger2.rule_entries.map(&:rule_index))
  checks.check("run2 denial still attributed to rule2", 2, denial2.rule_index)
  checks.check("run2 denial path unchanged", [:metadata, :name], denial2.path)
  checks.check("run2 sole denial rule", [2], ledger2.denials.map(&:rule_index).uniq)

  # ---------------------------------------------------------------------------
  # STEP 3: re-validate after the denial with the security branch. Proves the
  # next call gets a fresh ledger/gate and rule 2 still uses only its own
  # grant instead of borrowing rule 1's permissions.
  # ---------------------------------------------------------------------------
  checks.section("STEP 3  re-validation after denial (fresh per-call permission scope)")
  security_input = {
    ticket_type: "security",
    subject: "Clearance review",
    priority: "high",
    tags: ["audit", "soc2"],
    security: {clearance: "L2"},
    agent: {name: "Agent Chen"},
    metadata: {name: "Vault metadata"}
  }

  run3 = FieldReadReceipts.invoke(contract, security_input)
  FieldReadReceipts.print_ledger(out, run3[:ledger], "security re-validation")

  checks.check("run3 outcome", :denied, run3[:outcome])
  denial3 = run3[:error]
  ledger3 = run3[:ledger]

  checks.check_true("run3 uses a brand-new ledger object", ledger3 != ledger1 && ledger3 != ledger2)
  checks.check("run3 denial reproduces at same path", [:metadata, :name], denial3.path)
  checks.check("run3 denial reproduces via same method", :dig, denial3.method)

  rule1_run3 = ledger3.reads(rule_index: 1)
  checks.check(
    "run3 rule1 security-branch read paths",
    [[:ticket_type], [:priority], [:channel], [:tags], [:security, :clearance]],
    rule1_run3.map(&:path)
  )
  clearance_event = rule1_run3.find { |event| event.path == [:security, :clearance] }
  checks.check("run3 dot-string access method", :[], clearance_event&.method)
  checks.check("run3 dot-string spec preserved", "security.clearance", clearance_event&.spec)
  checks.check("run3 normalized clearance value", "L2", clearance_event&.value)
  checks.check_true("run3 rule1 all reads allowed", rule1_run3.all?(&:allowed?))
  checks.check("run3 rule1 entered once", 1, ledger3.rule_entries.count { |event| event.rule_index == 1 })

  rule2_run3 = ledger3.reads(rule_index: 2)
  checks.check("run3 rule2 per-invocation sequence restarts", [1, 2], rule2_run3.map(&:sequence))
  checks.check("run3 rule2 grant snapshot stays own-only", [[:agent, :name]], denial3.granted_paths)
  checks.check_true("run3 rule2 does not borrow rule1 security grant",
                    !denial3.granted_paths.include?([:security, :clearance]))
  checks.check("run3 rule2 approved value for fresh call", "Agent Chen", rule2_run3.first&.value)

  declared_r2_grants = FieldReadReceipts::TicketContract.rules[1].read_grants
  checks.check("rule2 declared grants", [[:agent, :name]], declared_r2_grants)

  # ---------------------------------------------------------------------------
  # STEP 4: historical behavior preservation on a grant-free contract.
  # ---------------------------------------------------------------------------
  checks.section("STEP 4  schema transformation, defaults, missing values and ordinary rules")
  legacy = FieldReadReceipts::LegacyBehaviorContract.new

  valid_legacy = legacy.call(name: "ada", tags: ["t"], items: [{sku: "s1", qty: "3"}])
  checks.check("legacy params coercion of array item integer", 3, valid_legacy.to_h.dig(:items, 0, :qty))
  checks.check("legacy top-level default applied", 18, valid_legacy.to_h[:age])
  checks.check("legacy valid result success", true, valid_legacy.success?)
  checks.check_true("legacy audit ledger records reads without grants", valid_legacy.read_ledger.reads.size > 0)
  checks.check("legacy grant-free gate never denies", [], valid_legacy.read_ledger.denials)

  short_name = legacy.call(name: "a", tags: [], items: [])
  checks.check("legacy ordinary rule error attribution", ["name too short"], short_name.errors.to_h[:name])
  checks.check("legacy invalid result failure?", true, short_name.failure?)

  negative_qty = legacy.call(name: "ada", tags: ["t"], items: [{sku: "s", qty: -1}])
  checks.check(
    "legacy each-rule indexed error",
    {items: {0 => {qty: ["qty must be positive"]}}},
    negative_qty.errors.to_h
  )

  schema_bad_item = legacy.call(name: "ada", tags: ["t"], items: [{qty: -1}])
  schema_errors = schema_bad_item.errors.to_h
  checks.check("legacy array item schema error path", ["is missing"], schema_errors.dig(:items, 0, :sku))
  out.puts "  INFO  schema-invalid item errors: #{schema_errors.inspect}"

  # ---------------------------------------------------------------------------
  # STEP 5: focused no-borrow probe across two rules and two calls.
  # ---------------------------------------------------------------------------
  checks.section("STEP 5  denial then re-validation: no borrowing of the previous rule's grant")
  probe = FieldReadReceipts::BorrowProbeContract.new
  probe_input = {shared: {name: "shared-name"}, other: {name: "other-name"}}

  probe_run1 = FieldReadReceipts.invoke(probe, probe_input)
  FieldReadReceipts.print_ledger(out, probe_run1[:ledger], "borrow probe call 1")
  checks.check("probe call1 outcome", :denied, probe_run1[:outcome])
  probe_denial1 = probe_run1[:error]
  checks.check("probe call1 denial rule", 2, probe_denial1.rule_index)
  checks.check("probe call1 denied borrowed path", [:shared, :name], probe_denial1.path)
  checks.check("probe call1 rule2 grants", [[:other, :name]], probe_denial1.granted_paths)
  checks.check("probe call1 rule1 own read allowed", "shared-name",
               probe_run1[:ledger].reads(rule_index: 1).first&.value)

  probe_run2 = FieldReadReceipts.invoke(probe, probe_input)
  FieldReadReceipts.print_ledger(out, probe_run2[:ledger], "borrow probe call 2 (re-validation)")
  checks.check("probe call2 outcome after denial", :denied, probe_run2[:outcome])
  probe_denial2 = probe_run2[:error]
  checks.check("probe call2 denial rule", 2, probe_denial2.rule_index)
  checks.check("probe call2 denied path still rejected", [:shared, :name], probe_denial2.path)
  checks.check("probe call2 ledger is fresh", true, probe_run2[:ledger] != probe_run1[:ledger])
  checks.check("probe call2 rule2 still uses only its own grant", [[:other, :name]], probe_denial2.granted_paths)
  checks.check("probe call2 rule1 grant still works for rule1", "shared-name",
               probe_run2[:ledger].reads(rule_index: 1).first&.value)

  checks.finish
end
