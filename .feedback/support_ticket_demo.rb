# frozen_string_literal: true

# End-to-end verification for Dry::Types::Support.
#
# Run with the locked feedback bundle:
#   sh .feedback/ruby-env.sh ruby -Ilib .feedback/support_ticket_demo.rb
#
# The script exercises two concrete inputs:
#   1. an ordinary input that relies on plain (nested) default values;
#   2. an input whose alternative (sum) constructor raises an exception.
#
# It then cross-checks the tickets against what dry-types itself returns and
# asserts that no raw input value ever reaches a serialized ticket, while the
# original raising contract of the wrapped type is preserved.

require "json"
require "dry/types/support"

module Types
  include Dry.Types()
end

# A service-side constructor. The sentinel makes it raise a *plain* exception
# (not a Dry::Types::CoercionError), whose message embeds the raw value.
module PaymentBuilder
  SENTINEL = "BOOM"

  def self.build(value)
    raise "token construction exploded for #{value.inspect}" if value == SENTINEL

    value.to_s
  end
end

positive_integer = Types::Strict::Integer.constrained(gt: 0)
token_string     = Types::String.constructor(PaymentBuilder.method(:build))
amount_type      = positive_integer | token_string

schema = Types::Hash.schema(
  name:   Types::Strict::String,
  amount: amount_type,
  note:   Types::String.default("standard".freeze),
  detail: Types::Hash.schema(flag: Types::Bool.default(false)).default({}.freeze)
)

converter = Dry::Types::Support::Converter.new(schema)

def assert(condition, message)
  raise "ASSERTION FAILED: #{message}" unless condition

  puts "  ok - #{message}"
end

def assert_includes(haystack, needle, message)
  assert(haystack.include?(needle), "#{message} (contains #{needle.inspect})")
end

def refute_includes(haystack, needle, message)
  assert(!haystack.include?(needle), "#{message} (excludes #{needle.inspect})")
end

puts "== Input 1: ordinary value, plain nested defaults =="
ordinary_input = {name: "Ada", amount: 7}
library_result = schema.try(ordinary_input)
outcome = converter.convert(ordinary_input)

assert(library_result.success?, "dry-types reports success for the ordinary input")
assert(outcome.success?, "outcome reports success")
assert(outcome.tickets.empty?, "no tickets on success")
assert(outcome.value == {name: "Ada", amount: 7, note: "standard", detail: {}},
       "plain defaults are applied to the value")
serialized_ok = outcome.to_json
parsed_ok = JSON.parse(serialized_ok)
assert(parsed_ok == {"success" => true, "tickets" => []}, "success payload serializes cleanly")

puts "\n== Input 2: alternative constructor raises =="
failing_input = {name: "Ada", amount: PaymentBuilder::SENTINEL}

# dry-types itself lets the constructor exception escape Type#try.
raw_error =
  begin
    schema.try(failing_input)
    nil
  rescue RuntimeError => e
    e
  end
assert(!raw_error.nil?, "dry-types Type#try surfaces the constructor RuntimeError")
assert_includes(raw_error.message, PaymentBuilder::SENTINEL, "library error message holds the raw value in-process")

outcome = converter.convert(failing_input)
assert(outcome.failure?, "outcome reports failure without raising")
assert(outcome.tickets.length == 1, "exactly one ticket for the failing branch")

ticket = outcome.tickets.first
assert(ticket.path == [:amount], "ticket keeps the real field path")
assert(ticket.stage == :constructor, "ticket identifies the constructor stage")
assert(ticket.error_class == "RuntimeError", "ticket keeps the real raised error class")
assert_includes(ticket.branch.to_s, "PaymentBuilder.build", "ticket names the failing alternative branch")
assert(ticket.details[:constructor] == "PaymentBuilder.build", "ticket records the constructor id")
assert(ticket.details[:unhandled] == true, "ticket flags the non-CoercionError exception")

serialized = outcome.to_json
parsed = JSON.parse(serialized)
assert(parsed["success"] == false, "serialized payload reports failure")
assert(parsed["tickets"].length == 1, "serialized payload carries one ticket")
first = parsed["tickets"].first
assert(first["path"] == ["amount"], "serialized path is preserved")
assert(first["stage"] == "constructor", "serialized stage is preserved")
refute_includes(serialized, PaymentBuilder::SENTINEL, "serialized ticket never leaks the raw value")
refute_includes(serialized, raw_error.message, "serialized ticket never leaks the error message")

# The raw value stays reachable in-process for service-side diagnostics only.
assert(outcome.respond_to?(:input), "outcome keeps the input in-process")
refute_includes(serialized, ordinary_input[:name], "even benign values stay out of the serialized ticket")

puts "\n== Cross-check: missing key and both sum branches rejected =="
multi_input = {amount: -5}
multi = converter.convert(multi_input)
stages = multi.tickets.map(&:stage)
assert_includes(stages, :missing_key, "missing required field is recognizable")
assert(multi.tickets.any? { |t| t.stage == :constraint && t.path == [:amount] },
       "constraint failure keeps the field path")
assert(multi.tickets.map(&:branch).compact.length >= 2, "each rejected alternative branch is labeled")
refute_includes(multi.to_json, "-5", "constraint ticket does not embed the rejected raw value")

missing = multi.tickets.find(&:missing_key?)
assert(missing.path == [:name], "missing-key ticket points at the absent field")
assert(missing.details[:key] == "name", "missing-key ticket names the key")

puts "\n== Original raising contract is preserved =="
begin
  converter.call(failing_input)
  raise "expected converter#call to raise"
rescue RuntimeError => e
  assert(e.equal?(raw_error) || e.message == raw_error.message,
         "converter#call raises the same error the wrapped type would")
end

begin
  converter.call(multi_input)
  raise "expected converter#call to raise on missing key"
rescue Dry::Types::MissingKeyError => e
  assert_includes(e.message, ":name", "existing MissingKeyError handling still works")
end

puts "\nAll support-ticket assertions passed."
