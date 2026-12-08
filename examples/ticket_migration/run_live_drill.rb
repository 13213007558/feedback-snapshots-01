#!/usr/bin/env ruby
# frozen_string_literal: true

# Live migration drill against two *real* independent Redis servers. It runs the
# exact same Migrator/Writer/Verifier protocol as the in-process run_drill.rb,
# but each backend is a Backends::RedisBackend that SCRIPT LOADs the canonical
# Lua onto a genuine server. Deadlines are read back with PEXPIRETIME, so the
# 100ms assertion is against server-reported absolute expiry, not client TTLs.
#
# Bring up two standalone servers, e.g.:
#   redis-server --port 6391 --save '' --appendonly no
#   redis-server --port 6392 --save '' --appendonly no
#
# Usage:
#   REDIS_A_URL=redis://127.0.0.1:6391 REDIS_B_URL=redis://127.0.0.1:6392 \
#     ruby examples/ticket_migration/run_live_drill.rb
$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))

require 'redis'
require 'ticket_migration'
require 'ticket_migration/backends/redis_backend'

url_a = ENV.fetch('REDIS_A_URL', 'redis://127.0.0.1:6391')
url_b = ENV.fetch('REDIS_B_URL', 'redis://127.0.0.1:6392')
key_count = Integer(ENV.fetch('KEY_COUNT', '64'))
ttl_ms = Integer(ENV.fetch('TTL_MS', '20000'))
max_drift = Integer(ENV.fetch('MAX_DRIFT_MS', '100'))

redis_a = Redis.new(url: url_a)
redis_b = Redis.new(url: url_b)
backend_a = TicketMigration::Backends::RedisBackend.new(redis_a, name: :A)
backend_b = TicketMigration::Backends::RedisBackend.new(redis_b, name: :B)
[backend_a, backend_b].each(&:flushdb)

store_a = TicketMigration::TicketStore.new(backend_a)
store_b = TicketMigration::TicketStore.new(backend_b)
migrator = TicketMigration::Migrator.new(store_a, store_b)

keys = Array.new(key_count) { |i| "backoff:ticket:#{i.to_s.rjust(3, '0')}" }
writers = [
  TicketMigration::Writer.new('live-0', migrator, key_pool: keys, ttl_ms: ttl_ms, rng: Random.new(11)),
  TicketMigration::Writer.new('live-1', migrator, key_pool: keys, ttl_ms: ttl_ms, rng: Random.new(22))
]
clock = -> { backend_a.now_ms }

# Phase 1: normal source-only traffic.
keys.each { |key| store_a.create(key, 'seed', clock.call + ttl_ms) }
80.times { writers.each { |writer| writer.step(clock) } }

# Phase 2: open dual-write and backfill with a mid-batch renew/delete storm.
migrator.begin_migration
ordered = migrator.keys_on(store_a)
halfway = (ordered.length / 2.0).floor
ordered.each_with_index do |key, index|
  if index == halfway && halfway.positive?
    writers.first.renew_now(ordered.first, clock.call + ttl_ms * 2)
    writers.last.withdraw_now(ordered.last)
    puts "mid-batch storm fired at index #{halfway}"
  end
  migrator.migrate_key(key)
end
50.times { writers.each { |writer| writer.step(clock) } }

# Phase 3/4: hand off to B, roll back to A, keep dual-write throughout.
migrator.drain(store_a, store_b)
migrator.bump_authority_epoch(:target)
50.times { writers.each { |writer| writer.step(clock) } }
migrator.drain(store_b, store_a)
migrator.bump_authority_epoch(:source)
50.times { writers.each { |writer| writer.step(clock) } }
migrator.drain(store_a, store_b)
migrator.drain(store_b, store_a)

verification = TicketMigration::Verifier.new(
  migrator, writers: writers, max_drift_ms: max_drift, now: clock
).verify

puts "checks=#{verification.checks} failures=#{verification.failures.size} " \
     "max_drift=#{verification.max_abs_drift_ms}ms"
unless verification.failures.empty?
  verification.failures.each { |failure| puts "  - #{failure}" }
  exit 1
end
puts 'PASS: no revival, deadlines honored, drift within budget, zero client failures'
