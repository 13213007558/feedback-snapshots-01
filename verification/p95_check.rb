# frozen_string_literal: true

# Sanity check that the retry-identity ledger doesn't tax ordinary jobs: run a
# fixed batch of plain jobs through claim + perform and compare p95 before and
# after seeding a busy failure ledger.
require_relative "lib/boot"

def percentile(values, pct)
  sorted = values.sort
  rank = ((pct / 100.0) * sorted.size).ceil - 1
  sorted[[rank, 0].max]
end

def measure(count)
  process = Verify::Runner.register_worker!("p95")
  latencies = []
  count.times do |i|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    Verify::ArtifactJob.perform_later("p95-#{i}")
    Verify::Runner.drain!(process, max_rounds: 4, settle: 0)
    latencies << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0
  end
  percentile(latencies, 95)
end

Verify::DB.connect!("old")
Verify::DB.load_schema!
Verify::DB.wipe!

baseline = measure(120)

# Seed a noisy ledger, as a long-lived store under a cutover would have.
500.times do |i|
  Verify::Fixture.failed_job!(
    active_job_id: "noise-#{i}", failed_execution_id: 10_000 + i,
    exception: RuntimeError.new("noise #{i}")
  )
end

with_ledger = measure(120)
ratio = with_ledger / baseline
puts "P95 baseline=#{baseline.round(2)}ms with_ledger=#{with_ledger.round(2)}ms ratio=#{ratio.round(3)}"
if ratio <= 1.25
  puts "P95_OK"
else
  puts "P95_REGRESSION"
  exit 2
end
