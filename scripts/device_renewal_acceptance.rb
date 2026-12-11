# frozen_string_literal: true
#
# End-to-end acceptance probe for the Rinda device-record renewal incident.
# One long-lived TupleSpace process runs:
#   normal long-lease old records -> adjustment (new records get short leases)
#   -> rollback (leases restored) -> controlled real expiries of the new set.
#
# Checks:
#   * the TS process stays up across all phases;
#   * the old delete observer gets exactly one exit per stable record entry;
#   * new readers never receive an already expired record;
#   * legally taken pickup records stay usable and no late delete targets them;
#   * healthy event-driven pickup p99 is under 100 ms;
#   * waiter bags return to zero after idle.
#
# Usage: ruby scripts/device_renewal_acceptance.rb
# Exit 0 only when every invariant holds.

require 'rinda/tuplespace'
require 'thread'
require 'json'

Thread.report_on_exception = false

def mono_now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

START = mono_now
def elapsed_ms
  ((mono_now - START) * 1000).round(2)
end

$accept_failures = []
def check(condition, message)
  unless condition
    $accept_failures << "[t=#{elapsed_ms}ms] #{message}"
    warn "CHECK FAIL: #{message}"
  end
end

class Timeline
  def initialize
    @items = []
    @mutex = Mutex.new
  end

  def record(kind, **data)
    item = { t: elapsed_ms, kind: kind }
    item.merge!(data)
    @mutex.synchronize { @items << item }
  end
end

TL = Timeline.new

class AcceptTS < Rinda::TupleSpace
  attr_reader :emissions, :wake_count

  def initialize(period)
    super(period)
    @emissions = []
    @emission_mutex = Mutex.new
    @wake_count = 0
  end

  def keep_clean
    @wake_count += 1
    TL.record('keeper_wake', wake: @wake_count)
    super
    TL.record('keeper_scan_done', wake: @wake_count)
  end

  def notify_event(event, tuple)
    @emission_mutex.synchronize { @emissions << [elapsed_ms, event, tuple] }
    TL.record("emit_#{event}", tuple: tuple)
    super
  end
end

PERIOD = ENV.fetch('KEEPER_PERIOD', '0.02').to_f
N_OLD = 6
N_NEW = 4
READER_THREADS = 6
BENCH_SAMPLES = ENV.fetch('BENCH_SAMPLES', '120').to_i

ts = AcceptTS.new(PERIOD)
TL.record('process_start', pid: Process.pid, period: PERIOD)

# Old observer created before the adjustment and kept until accounting.
delete_observer = ts.notify('delete', [:device, nil, nil])
delete_receipts = []
receipt_mutex = Mutex.new
observer_thread = Thread.new do
  loop do
    begin
      event = delete_observer.pop
      break if event[0] == 'close'
      receipt = [elapsed_ms, event[1]]
      receipt_mutex.synchronize { delete_receipts << receipt }
      TL.record('client_delete_receipt', t_client: receipt[0], tuple: event[1])
    rescue Rinda::RequestExpiredError
      break
    end
  end
end

phase = :normal
phase_mutex = Mutex.new
old_stop = false
new_stop = false
new_cease = Array.new(N_NEW, false)
entries = {}
entries_mutex = Mutex.new

# Old stable records: one entry each, renewed with a long lease for the whole
# scenario so they never reach genuine expiry.
N_OLD.times do |id|
  entry = ts.write([:device, id, "old-#{id}"], 10)
  entries[id] = { entry: entry, kind: :old }
end

old_renewal_threads = N_OLD.times.map do |id|
  Thread.new do
    info = entries[id]
    while !old_stop
      info[:entry].renew(2.0)
      TL.record('renew_old', id: id) if ENV['TRACE_RENEW']
      sleep 0.1
    end
  end
end

# Adjustment / rollback / controlled-expiry orchestration for the NEW set.
new_ids = []
new_renewal_threads = []
orchestrator = Thread.new do
  sleep 1.0
  phase_mutex.synchronize { phase = :adjust }
  TL.record('phase_adjust_start')

  N_NEW.times do |offset|
    id = 100 + offset
    entry = ts.write([:device, id, "new-#{id}"], 0.08)
    entries[id] = { entry: entry, kind: :new, offset: offset }
    new_ids << id
    new_renewal_threads << Thread.new do
      info = entries[id]
      while !new_stop && !new_cease[offset]
        current = phase_mutex.synchronize { phase }
        lease = current == :adjust ? 0.05 : 0.5
        info[:entry].renew(lease)
        sleep current == :adjust ? 0.01 : 0.02
      end
    end
    sleep 0.05
  end

  sleep 1.2
  phase_mutex.synchronize { phase = :rollback }
  TL.record('phase_rollback_start')
  sleep 1.0
  TL.record('phase_rollback_done')

  # Withdraw the short-term policy's renewal for the new records and arm a
  # final short lease; the keeper must produce exactly one real delete each.
  N_NEW.times { |offset| new_cease[offset] = true }
  new_renewal_threads.each { |t| t.join(2) }
  new_ids.each { |id| entries[id][:entry].renew(0.03) }
  TL.record('controlled_expiry_armed', ids: new_ids)
  sleep 0.7
  new_stop = true
end

# New readers query device snapshots throughout.
reader_results = []
reader_mutex = Mutex.new
stop_readers = false
reader_threads = READER_THREADS.times.map do |k|
  Thread.new do
    rng = Random.new(700 + k)
    while !stop_readers
      pool = [*0...N_OLD, *(100...(100 + N_NEW))]
      id = pool[rng.rand(pool.size)]
      begin
        value = ts.read([:device, id, nil], 0.05)
        reader_mutex.synchronize { reader_results << [elapsed_ms, id, value] }
        unless value.is_a?(Array) && value[0] == :device && value[1] == id
          check(false, "reader got mismatched record #{value.inspect} for id #{id}")
        end
      rescue Rinda::RequestExpiredError, Rinda::RequestCanceledError
      end
    end
  end
end

# Pickup work items exercise the take path and client receipts.
claimed = []
claim_mutex = Mutex.new
stop_claimers = false
producer = Thread.new do
  seq = 0
  while !stop_claimers
    ts.write([:pickup, (seq % 4), seq])
    seq += 1
    sleep 0.004
  end
end
claimers = 4.times.map do |k|
  Thread.new do
    while !stop_claimers
      begin
        value = ts.take([:pickup, k, nil], 0.05)
        claim_mutex.synchronize { claimed << value }
      rescue Rinda::RequestExpiredError, Rinda::RequestCanceledError
      end
    end
  end
end

orchestrator.join(10)
check(!orchestrator.alive?, 'orchestrator did not finish its phases')
sleep 0.8
stop_readers = true
stop_claimers = true
[*reader_threads, *claimers, producer, *new_renewal_threads].each do |t|
  t.join(3)
end
TL.record('workload_stopped')
sleep PERIOD * 8 + 0.3

# Deterministic same-second boundary regression: a born-dead write must never
# be delivered to a parked reader.
stale_outcome = nil
stale_reader = Thread.new do
  begin
    stale_outcome = [:value, ts.read([:boundary, 1, nil], 0.25)]
  rescue Rinda::RequestExpiredError
    stale_outcome = [:expired]
  end
end
sleep 0.05
ts.write([:boundary, 1, 'same-second'], true)
stale_reader.join(2)
check(stale_outcome == [:expired],
      "born-expired write delivered to waiting reader: #{stale_outcome.inspect}")

# Latency budget: parked takers released by dedicated writes.
write_at = {}
latencies = []
lat_mutex = Mutex.new
parked = Queue.new
bench_takers = BENCH_SAMPLES.times.map do |i|
  Thread.new do
    value = ts.take([:bench, i], 1) { |_template| parked.push(i) }
    received = mono_now
    lat_mutex.synchronize { latencies << (received - write_at[i]) * 1000 }
    check(value == [:bench, i], "bench value mismatch #{value.inspect}")
  end
end
BENCH_SAMPLES.times { parked.pop }
sleep 0.1
BENCH_SAMPLES.times do |i|
  write_at[i] = mono_now
  ts.write([:bench, i])
end
bench_takers.each { |t| t.join(5) }
check(latencies.size == BENCH_SAMPLES, "bench samples #{latencies.size}/#{BENCH_SAMPLES}")
sorted_lat = latencies.sort
p50 = sorted_lat[sorted_lat.size / 2]
p95 = sorted_lat[(sorted_lat.size * 0.95).ceil - 1]
p99 = sorted_lat[(sorted_lat.size * 0.99).ceil - 1]
lat_max = sorted_lat.max
TL.record('latency', p50_ms: p50.round(3), p95_ms: p95.round(3),
          p99_ms: p99.round(3), max_ms: lat_max.round(3))
check(p99 < 100, "healthy pickup p99 #{p99.round(2)}ms >= 100ms")

# Drain the old observer (its entry stays registered until canceled/expired).
begin
  delete_observer.cancel
rescue
end
observer_thread.join(1)
sleep PERIOD * 4

bag_sizes = ts.synchronize do
  {
    bag: ts.instance_variable_get(:@bag).instance_variable_get(:@hash).values.sum { |b| b.instance_variable_get(:@bin).size },
    take_waiter: ts.instance_variable_get(:@take_waiter).instance_variable_get(:@hash).values.sum { |b| b.instance_variable_get(:@bin).size },
    read_waiter: ts.instance_variable_get(:@read_waiter).instance_variable_get(:@hash).values.sum { |b| b.instance_variable_get(:@bin).size },
    notify_waiter: ts.instance_variable_get(:@notify_waiter).instance_variable_get(:@hash).values.sum { |b| b.instance_variable_get(:@bin).size }
  }
end
TL.record('final_bag_sizes', **bag_sizes)
check(bag_sizes[:take_waiter] == 0, "take_waiter not zero: #{bag_sizes[:take_waiter]}")
check(bag_sizes[:read_waiter] == 0, "read_waiter not zero: #{bag_sizes[:read_waiter]}")

# Exactly-once exit accounting per stable device entry.
emit_delete_by_tuple = Hash.new(0)
ts.emissions.each do |_t, event, tuple|
  emit_delete_by_tuple[tuple.inspect] += 1 if event == 'delete'
end
receipt_delete_by_tuple = Hash.new(0)
delete_receipts.each { |_t, tuple| receipt_delete_by_tuple[tuple.inspect] += 1 }

entries.each do |id, info|
  payload = info[:entry].value.inspect
  emitted = emit_delete_by_tuple[payload] || 0
  received = receipt_delete_by_tuple[payload] || 0
  if info[:kind] == :new
    check(emitted == 1, "new device #{id}: expected 1 delete emission, got #{emitted} (#{payload})")
    check(received == 1, "new device #{id}: old observer got #{received} receipts (expected 1)")
  else
    check(emitted == 0, "old device #{id}: unexpected delete emission x#{emitted} (#{payload})")
    check(received == 0, "old device #{id}: unexpected delete receipt x#{received}")
  end
end

check(claimed.size > 50, "too few pickup claims: #{claimed.size}")
claimed.each do |value|
  check(value.is_a?(Array) && value[0] == :pickup, "claimed record invalid: #{value.inspect}")
end

old_stop = true
old_renewal_threads.each { |t| t.join(1) }

summary = {
  pid: Process.pid,
  elapsed_ms: elapsed_ms,
  failures: $accept_failures.size,
  checks: {
    delete_emissions: ts.emissions.count { |_t, e, _v| e == 'delete' },
    delete_receipts: delete_receipts.size,
    reader_successes: reader_results.size,
    pickup_claims: claimed.size,
    keeper_wakes: ts.wake_count,
    latency_ms: { p50: p50.round(3), p95: p95.round(3), p99: p99.round(3), max: lat_max.round(3) },
    final_bag_sizes: bag_sizes
  },
  failures_detail: $accept_failures
}
puts 'ACCEPTANCE_RESULT ' + JSON.generate(summary)

if $accept_failures.empty?
  puts 'DEVICE_RENEWAL ACCEPTANCE OK'
  exit 0
else
  warn "DEVICE_RENEWAL ACCEPTANCE FAILED (#{$accept_failures.size})"
  exit 1
end
