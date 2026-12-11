# frozen_string_literal: true

# Standalone unit checks for GoodJob::ParameterFormat. Runs with the vendored
# Rails gems:
#   GEM_HOME=.venv/gems /opt/homebrew/opt/ruby@3.3/bin/ruby \
#     scenarios/t013_parameter_rollover/check_parameter_format.rb
#
# It deliberately loads only ActiveJob::Arguments and stubs the error class so
# the codec can be exercised without a database or the full GoodJob stack.

require "active_support/all"
require "active_job"

module GoodJob
  class Job
    ActiveJobDeserializationError = Class.new(StandardError)
    UnsupportedParameterFormatError = Class.new(ActiveJobDeserializationError)
  end
end

require_relative "../../lib/good_job/parameter_format"

failures = []
def check(name)
  puts "  - #{name}"
  yield
rescue StandardError => e
  $failures ||= []
  $failures << "#{name}: #{e.class}: #{e.message}"
  puts "    FAIL #{e.class}: #{e.message}"
end

def assert_equal(expected, actual, label = nil)
  raise "expected #{expected.inspect}, got #{actual.inspect}#{label ? " (#{label})" : ""}" unless expected == actual
end

def assert_raises(klass, label = nil)
  yielded = false
  begin
    yield
  rescue StandardError => e
    yielded = true
    raise "expected #{klass}, got #{e.class}: #{e.message}" unless e.is_a?(klass)
    puts "    raised #{e.class}: #{e.message[0, 160]}"
    return e
  end
  raise "expected #{klass} to be raised#{label ? " (#{label})" : ""}" unless yielded
end

$failures = []

puts "standard envelope passes through"
check("unstamped arguments are validated and untouched in shape") do
  data = { "job_class" => "ArchiveExportJob", "job_id" => "j1", "arguments" => ["REQ-1", { "template" => "zip" }] }
  resolved = GoodJob::ParameterFormat.resolve(data)
  assert_equal ["REQ-1", { "template" => "zip" }], ActiveJob::Arguments.deserialize(resolved["arguments"])
  assert_equal false, resolved.equal?(data)
  assert_equal "Array", data["arguments"].class.name # input not mutated
end

puts "legacy v1 generation decodes losslessly"
GoodJob::ParameterFormat.register("archive-params/legacy-v1", generation: "legacy") do |data|
  p = data["arguments"]["archive"]
  [p["req"], { "template" => p["fmt"], "body" => p["data"], "tags" => p["tags"] }]
end
check("legacy envelope -> canonical ruby args -> AJ wire -> ruby") do
  legacy = {
    "job_class" => "ArchiveExportJob", "job_id" => "same-number-1",
    "arguments" => { "archive" => { "req" => "ARCH-0001", "fmt" => "legacy-zip", "data" => "LEGACY-BYTES", "tags" => %w[a b] } },
  }
  GoodJob::ParameterFormat.stamp(legacy, "archive-params/legacy-v1", generation: "legacy")
  resolved = GoodJob::ParameterFormat.resolve(legacy)
  args = ActiveJob::Arguments.deserialize(resolved["arguments"])
  assert_equal ["ARCH-0001", { "template" => "legacy-zip", "body" => "LEGACY-BYTES", "tags" => %w[a b] }], args
  # Original persisted payload remains the versioned shape (no mutation).
  assert_equal "archive-params/legacy-v1", legacy["_good_job"]["parameter_format"]
  assert_equal({ "archive" => { "req" => "ARCH-0001", "fmt" => "legacy-zip", "data" => "LEGACY-BYTES", "tags" => %w[a b] } }, legacy["arguments"])
end

puts "new v2 generation decodes same business number with different params"
GoodJob::ParameterFormat.register("archive-params/new-v2", generation: "new") do |data|
  p = data["arguments"]["archive_params"]
  [p["requestNumber"], { "template" => p["profile"], "body" => p["bundle"] }]
end
check("new envelope for ARCH-0001 yields the NEW artifacts parameters") do
  new = {
    "job_class" => "ArchiveExportJob", "job_id" => "same-number-2",
    "arguments" => { "archive_params" => { "requestNumber" => "ARCH-0001", "profile" => "new-tar", "bundle" => "NEW-BYTES-v2" } },
  }
  GoodJob::ParameterFormat.stamp(new, "archive-params/new-v2", generation: "new")
  args = ActiveJob::Arguments.deserialize(GoodJob::ParameterFormat.resolve(new)["arguments"])
  assert_equal ["ARCH-0001", { "template" => "new-tar", "body" => "NEW-BYTES-v2" }], args
end

puts "unknown format is a deterministic rejection"
check("unregistered marker raises UnsupportedParameterFormatError with format id") do
  bad = { "job_id" => "jx", "arguments" => [], "_good_job" => { "parameter_format" => "archive-params/future-v9" } }
  err = assert_raises(GoodJob::Job::UnsupportedParameterFormatError) { GoodJob::ParameterFormat.resolve(bad) }
  raise "message must name the format" unless err.message.include?("archive-params/future-v9")
  raise "message must list known formats" unless err.message.include?("archive-params/legacy-v1")
end

puts "malformed envelopes are rejected"
check("arguments as a Hash raises") do
  assert_raises(GoodJob::Job::UnsupportedParameterFormatError) do
    GoodJob::ParameterFormat.resolve({ "job_id" => "jm", "arguments" => { "nope" => true } })
  end
end
check("non-Hash payload raises") do
  assert_raises(GoodJob::Job::UnsupportedParameterFormatError) { GoodJob::ParameterFormat.resolve([1, 2]) }
end
check("marker without metadata hash is treated as standard and arguments validated") do
  assert_raises(GoodJob::Job::UnsupportedParameterFormatError) do
    GoodJob::ParameterFormat.resolve({ "job_id" => "k", "arguments" => "broken" })
  end
end

puts "decoder contract"
check("decoder returning non-Array raises") do
  GoodJob::ParameterFormat.register("bad/decoder", decoder: ->(_data) { { not: :array } })
  assert_raises(GoodJob::Job::UnsupportedParameterFormatError) do
    GoodJob::ParameterFormat.resolve({ "_good_job" => { "parameter_format" => "bad/decoder" } })
  end
end

if $failures.empty?
  puts "\nPARAMETER_FORMAT_UNIT_OK"
  exit 0
else
  puts "\nPARAMETER_FORMAT_UNIT_FAILED (#{$failures.size})"
  $failures.each { |f| puts " - #{f}" }
  exit 1
end
