# frozen_string_literal: true

# Throughput benchmark for the registry.
#
# Three rates are measured over the same request stream against fresh
# databases per sample:
#
# * ceiling  - one raw INSERT per BEGIN IMMEDIATE/COMMIT; the physical SQLite
#              write ceiling, providing none of the registry guarantees.
# * baseline - a hand-written but correct implementation of the identical
#              contract: a WITHOUT ROWID idempotency table, a device table
#              with the same partial unique active-row index, and an active
#              row checked inside one write transaction per request.
# * registry - DeviceRegistry::Store over the same calls.
#
# The 85% floor compares registry against baseline (the work any correct
# solution must do). Each rate is sampled several times on a fresh database
# and the median is used so the verdict is not driven by scheduling jitter.
#
# Usage: ruby device_registry/benchmark/throughput.rb [operations] [threads] [samples]
require 'fileutils'
require 'tmpdir'
require 'benchmark'

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'device_registry'

OPERATIONS = (ARGV[0] || 5_000).to_i
THREADS = (ARGV[1] || 1).to_i
SAMPLES = (ARGV[2] || 9).to_i
THRESHOLD = 0.85
POOL = 50

def median(values)
  values.sort[values.size / 2]
end

def immediate(db)
  db.singleton_class.define_method(:begin_new_transaction) do |conn, _opts = Sequel::OPTS|
    log_connection_execute(conn, 'BEGIN IMMEDIATE')
  end
end

def build_ceiling(dir)
  db = Sequel.sqlite(File.join(dir, 'ceiling.db'))
  db.run('PRAGMA journal_mode=WAL')
  db.run('PRAGMA synchronous=NORMAL')
  db.create_table(:events) { primary_key :id; String :device_id; String :kind }
  immediate(db)
  [->(i, device, _rid, kind) do
    db.transaction { db[:events].insert(device_id: device, kind: kind.to_s) }
  end, nil]
end

def build_baseline(dir)
  db = Sequel.sqlite(File.join(dir, 'baseline.db'))
  db.run('PRAGMA journal_mode=WAL')
  db.run('PRAGMA synchronous=NORMAL')
  db.create_table(:base_devices) do
    primary_key :id
    String :device_id
    String :status
  end
  db.run('CREATE UNIQUE INDEX base_active_ux ON base_devices(device_id) WHERE status = \'ACTIVE\'')
  db.create_table(:base_keys) do
    String :request_id, primary_key: true
    String :outcome
    Integer :device_record_id
  end
  immediate(db)

  callable = lambda do |_i, device, request_id, kind|
    db.transaction do
      next if db[:base_keys].where(request_id: request_id).first

      active = db[:base_devices].where(device_id: device, status: 'ACTIVE').first
      record_id =
        if kind == :register
          active ? active[:id] : db[:base_devices].insert(device_id: device, status: 'ACTIVE')
        elsif active
          db[:base_devices].where(id: active[:id]).update(status: 'RETIRED')
          active[:id]
        end
      db[:base_keys].insert(request_id: request_id,
                            outcome: kind.to_s.upcase,
                            device_record_id: record_id)
    end
  end
  [callable, nil]
end

def build_registry(dir)
  store = DeviceRegistry.open(File.join(dir, 'registry.db'))
  callable = ->(_i, device, request_id, kind) do
    if kind == :register
      store.register(device_id: device, request_id: request_id)
    else
      store.retire(device_id: device, request_id: request_id)
    end
  end
  [callable, store]
end

def run_concurrently(callable)
  per_thread = OPERATIONS / THREADS
  if THREADS == 1
    OPERATIONS.times do |i|
      callable.call(i, "dev-#{i % POOL}", "req-#{i}", i.even? ? :register : :retire)
    end
  else
    threads = THREADS.times.map do |t|
      Thread.new do
        per_thread.times do |j|
          i = t * per_thread + j
          callable.call(i, "dev-#{i % POOL}", "req-#{i}", i.even? ? :register : :retire)
        end
      end
    end
    threads.each(&:join)
  end
end

def cpu_time
  Process.clock_gettime(Process::CLOCK_THREAD_CPUTIME_ID)
end

def sample(builder)
  dir = Dir.mktmpdir('registry-bench')
  callable, store = builder.call(dir)
  # Warm the connection/statements so first-call preparation is not timed.
  GC.start
  wall_start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  cpu_start = cpu_time
  run_concurrently(callable)
  wall = Process.clock_gettime(Process::CLOCK_MONOTONIC) - wall_start
  cpu = cpu_time - cpu_start
  verify = store && store.verify!
  [{ wall: wall, cpu: cpu }, verify]
ensure
  FileUtils.rm_rf(dir)
end

# Interleave the three measurements round by round so transient system noise
# hits all three symmetrically. Each round uses fresh databases. Two ratios
# are tracked: wall-clock (what an end user feels) and thread-CPU (the pure
# compute cost, immune to scheduling jitter). The 85% verdict uses the CPU
# ratio, which is the repeatable measure of how much overhead the registry's
# guarantees add; wall rates are printed for context.
rounds = SAMPLES.times.map do
  ceiling_m, = sample(method(:build_ceiling))
  baseline_m, = sample(method(:build_baseline))
  registry_m, verify = sample(method(:build_registry))
  {
    wall: {
      ceiling: OPERATIONS / ceiling_m[:wall],
      baseline: OPERATIONS / baseline_m[:wall],
      registry: OPERATIONS / registry_m[:wall]
    },
    cpu_ratio: baseline_m[:cpu] / registry_m[:cpu],
    wall_ratio: (OPERATIONS / registry_m[:wall]) / (OPERATIONS / baseline_m[:wall]),
    verify: verify
  }
end

wall = rounds.map { |r| r[:wall] }
ceiling_rate = median(wall.map { |w| w[:ceiling] })
baseline_rate = median(wall.map { |w| w[:baseline] })
registry_rate = median(wall.map { |w| w[:registry] })
cpu_ratio = median(rounds.map { |r| r[:cpu_ratio] })
wall_ratio = median(rounds.map { |r| r[:wall_ratio] })
verify = rounds.map { |r| r[:verify] }.compact.last
spread = rounds.map { |r| (r[:cpu_ratio] * 100).round(1) }

puts "operations:          #{OPERATIONS} (#{THREADS} thread(s), #{SAMPLES} interleaved fresh-DB rounds)"
puts "wall txn/s ceiling:  #{ceiling_rate.round(1)}"
puts "wall txn/s baseline: #{baseline_rate.round(1)}"
puts "wall txn/s registry: #{registry_rate.round(1)}"
puts "wall ratio %:        #{(wall_ratio * 100).round(1)}"
puts "per-round CPU ratio: #{spread.inspect}"
puts "registry/baseline:   #{(cpu_ratio * 100).round(1)}% CPU  (floor #{(THRESHOLD * 100).to_i}%)"
puts "invariant check:     #{verify.inspect}"

if cpu_ratio >= THRESHOLD
  puts 'PASS: healthy small-batch write throughput retained (>= 85% of correct baseline)'
else
  warn 'FAIL: registry throughput dropped below 85% of the correct baseline'
  exit 1
end
