# frozen_string_literal: true

require "dry/types"

module Types
  include Dry.Types()
end

# The key type normalizes raw setting names, so "Theme" and "theme" from
# different sources end up claiming the same managed field after coercion.
normalized_key = Types::Coercible::String.constructor { |key| key.to_s.downcase }

settings_map = Types::Hash.map(normalized_key, Types::Nominal::Any)

puts "== two well-behaved sources =="
local = {"Theme" => "dark", "retries" => 3}
remote = {"region" => "eu", "timeout" => 10}

merged = settings_map.merge(local:, remote:)
p merged
# {"theme"=>"dark", "retries"=>3, "region"=>"eu", "timeout"=>10}

puts
puts "== reversing the input order gives the same answer =="
reversed = settings_map.merge(remote:, local:)
p reversed
puts reversed == merged ? "order-independent: OK" : "ORDER DEPENDENT!"

# Both sources now claim the same final key, but with the same value.
agreeing_local = {"theme" => "dark"}
agreeing_remote = {"Theme" => "dark"}

# The coalesce rule accepts identical values regardless of source order.
coalescing = settings_map.with(on_conflict: :coalesce)
puts
p coalescing.merge(local: agreeing_local, remote: agreeing_remote)
p coalescing.merge(remote: agreeing_remote, local: agreeing_local)

# The same final key with different values is a real collision.
conflicting_local = {"theme" => "dark"}
conflicting_remote = {"Theme" => "light"}

puts
puts "== a rejection never hands back a half-built hash =="
strict_map = settings_map.with(on_conflict: :reject)

begin
  strict_map.merge(local: conflicting_local, remote: conflicting_remote)
rescue Dry::Types::MapConflictError => e
  puts e.message
  # conflicting settings for key "theme": :local => "dark", :remote => "light"
  p e.conflicts.first.key       # "theme"
  p e.conflicts.first.sources   # [:local, :remote]
  p e.conflicts.first.values    # ["dark", "light"]
end

# Sources passed in the opposite order produce the identical conclusion.
begin
  strict_map.merge(remote: conflicting_remote, local: conflicting_local)
rescue Dry::Types::MapConflictError => e
  puts e.message
  puts "reversed-order conclusion: OK"
end

# try_merge keeps the failure inside a Result instead of raising, so the
# caller never receives partially processed settings.
result = strict_map.try_merge(local: conflicting_local, remote: conflicting_remote)
puts
puts result.class                                  # Dry::Types::Result::Failure
conflict = result.error
puts conflict.is_a?(Dry::Types::MapConflictError)
p conflict.conflicts.first.key                     # "theme"
p conflict.conflicts.first.sources                 # [:local, :remote]
p conflict.conflicts.first.values                  # ["dark", "light"]
puts "no partial output exposed: #{result.input.inspect}"

puts
puts "== custom rule decides without relying on input order =="
priority = settings_map.with(on_conflict: ->(conflict) {
  # entries are always presented in sorted source-label order
  conflict.entries.find { |entry| entry[:source] == :remote }.fetch(:value)
})
p priority.merge(local: conflicting_local, remote: conflicting_remote)
p priority.merge(remote: conflicting_remote, local: conflicting_local)

puts
puts "== values can be nested schemas, coerced per source =="
schema_value = Types::Hash.schema(
  enabled: Types::Params::Bool,
  level: Types::Coercible::Integer
)
nested_map = Types::Hash.map(normalized_key, schema_value).with(on_conflict: :reject)
p nested_map.merge(
  local: {"Feature" => {enabled: "true", level: "2"}},
  remote: {"other" => {enabled: false, level: 1}}
)
