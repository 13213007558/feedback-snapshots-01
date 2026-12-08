#!/usr/bin/env ruby
# frozen_string_literal: true

# Deterministic end-to-end migration drill over two in-process Redis stand-ins
# (TicketMigration::FakeRedis). It reproduces the production protocol using the
# exact Lua sources that run on real Redis; see run_live_drill.rb for the
# variant that points the same code at two real servers.
#
# Usage: ruby examples/ticket_migration/run_drill.rb
$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))

require 'ticket_migration/drill'

report = TicketMigration::Drill.build_fake.run

puts '== phase log =='
report.phase_log.each do |phase, message, at|
  puts format('  %-8<phase>s @%<at>d ms  %<message>s',
              phase: phase, at: at, message: message)
end

status_counts = report.outcomes.group_by(&:status).transform_values(&:size)
puts "\n== migration outcomes == #{report.outcomes.size} keys touched"
status_counts.sort.each { |status, count| puts "  #{status}: #{count}" }

puts "\n== verification =="
v = report.verification
puts "  checks run:        #{v.checks}"
puts "  failures:          #{v.failures.size}"
puts "  max abs drift:     #{v.max_abs_drift_ms} ms (budget 100)"
unless v.failures.empty?
  puts "\nFAILURE DETAIL:"
  v.failures.each { |failure| puts "  - #{failure}" }
  exit 1
end
puts "\nPASS: no revival, deadlines honored, drift within budget, zero client failures"
