# frozen_string_literal: true

# Fault drill for the dual-register service.
#
# Scenario reproduced here:
#   * two SQLite stores (~32 MiB each) with unrelated bulk writes;
#   * a previous batch of fully confirmed receipts;
#   * old readers holding open snapshots on both stores;
#   * a crash after the records store committed its side of receipt R, while
#     the manifest store still only has the previous batch.
#
# After the simulated restart the drill verifies:
#   * recovery completes and both stores are re-served within 3 seconds;
#   * receipt R is reported as "incomplete" everywhere (never as confirmed),
#     and the manifest listing stays consistent with the associated records;
#   * every previously confirmed sidecar record is fully recovered;
#   * the old readers still see their original snapshots;
#   * healthy write latency stays below 60 ms at P99.

require "tmpdir"
require_relative "../lib/dual_register"

MIB = 1024 * 1024
SAMPLE_BYTES = 32 * MIB
BULK_ROW_BYTES = 1024
PREVIOUS_BATCH = 50
BENCHMARK_WRITES = 300
RECOVERY_BUDGET_S = 3.0
P99_BUDGET_MS = 60.0

$failures = []

def check(label)
  ok = yield
  puts format("%s %-72s", ok ? "PASS" : "FAIL", label)
  $failures << label unless ok
  ok
rescue => e
  puts format("FAIL %-72s (%s: %s)", label, e.class, e.message)
  $failures << label
  false
end

def seed_store(path)
  db = DualRegister::Database.new(path)
  db.execute("CREATE TABLE IF NOT EXISTS bulk_data (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
  rows = SAMPLE_BYTES * 3 / 4 / BULK_ROW_BYTES # page/encoding overhead lands the file near 32 MiB
  db.transaction(:immediate) do
    db.execute(<<~SQL, [rows])
      INSERT INTO bulk_data (payload)
      WITH RECURSIVE seq(x) AS (
        SELECT 1 UNION ALL SELECT x + 1 FROM seq WHERE x < ?
      )
      SELECT hex(randomblob(#{BULK_ROW_BYTES / 2})) FROM seq
    SQL
  end
  db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
  db
end

def percentile(sorted, p)
  sorted[((sorted.size * p) / 100.0).ceil - 1]
end

Dir.mktmpdir("dual-register-drill") do |dir|
  records_path = File.join(dir, "records.db")
  manifest_path = File.join(dir, "manifest.db")

  puts "== seeding two #{SAMPLE_BYTES / MIB} MiB stores with unrelated writes =="
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  records_db = seed_store(records_path)
  manifest_db = seed_store(manifest_path)
  puts format("   seeded in %.2fs (records: %.1f MiB, manifest: %.1f MiB)",
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0,
    File.size(records_path).to_f / MIB, File.size(manifest_path).to_f / MIB)

  puts "== previous batch: #{PREVIOUS_BATCH} jointly confirmed receipts =="
  healthy = DualRegister::Coordinator.new(records_db, manifest_db)
  PREVIOUS_BATCH.times do |i|
    healthy.confirm(format("B-%03d", i), "record-payload-#{i}", "manifest-payload-#{i}")
  end

  puts "== old readers pin their snapshots on both stores =="
  old_readers = [records_path, manifest_path].map do |path|
    reader = SQLite3::Database.new(path)
    reader.execute("PRAGMA busy_timeout=5000")
    reader.execute("BEGIN")
    reader.get_first_value("SELECT count(*) FROM bulk_data") # pin the snapshot
    reader
  end
  reader_sidecar_counts = old_readers.map do |r|
    r.get_first_value("SELECT count(*) FROM receipt_sidecar")
  end

  puts "== crash: records store committed receipt R, manifest store only has the previous batch =="
  faulty = DualRegister::Coordinator.new(records_db, manifest_db, fault_after: :records_confirm)
  begin
    faulty.confirm("R-CRASH", "record-payload-crash", "manifest-payload-crash")
    raise "expected SimulatedCrash"
  rescue DualRegister::SimulatedCrash => e
    puts "   #{e.message}"
  end
  records_db.close
  manifest_db.close

  puts "== restart: recover, then re-serve =="
  t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  service = DualRegister::Service.start(records_path, manifest_path)
  recovery_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t1
  report = service.recovery_report
  puts format("   recovery: %.3fs, confirmed: %d, reconciled to incomplete: %d, degraded: %d",
    report.duration_seconds, report.confirmed.size, report.incomplete.size, report.degraded.size)

  check("both 32 MiB stores re-served within #{RECOVERY_BUDGET_S}s") do
    recovery_elapsed < RECOVERY_BUDGET_S
  end

  check("crashed receipt has distinguishable joint status 'incomplete'") do
    service.receipt_status("R-CRASH") == DualRegister::STATUS_INCOMPLETE
  end

  check("crashed receipt stamped 'incomplete' in BOTH sidecars") do
    [records_path, manifest_path].all? do |path|
      db = SQLite3::Database.new(path)
      status = db.get_first_value("SELECT status FROM receipt_sidecar WHERE receipt_id = 'R-CRASH'")
      db.close
      status == DualRegister::STATUS_INCOMPLETE
    end
  end

  check("manifest listing excludes the unconfirmed receipt") do
    !service.confirmed_manifest.any? { |receipt_id, _| receipt_id == "R-CRASH" }
  end

  check("associated record not served for the unconfirmed receipt") do
    service.confirmed_record("R-CRASH").nil?
  end

  check("all #{PREVIOUS_BATCH} previously confirmed sidecars fully recovered") do
    report.confirmed.size == PREVIOUS_BATCH &&
      (0...PREVIOUS_BATCH).all? { |i| service.receipt_status(format("B-%03d", i)) == DualRegister::STATUS_CONFIRMED }
  end

  check("manifest listing and associated records come from the same confirmations") do
    listed = service.confirmed_manifest.map(&:first).sort
    expected = (0...PREVIOUS_BATCH).map { |i| format("B-%03d", i) }
    listed == expected &&
      expected.all? do |id|
        pair = service.confirmed_record(id)
        pair && pair["record"] == "record-payload-#{id.delete_prefix("B-").to_i}" &&
          pair["manifest"] == "manifest-payload-#{id.delete_prefix("B-").to_i}"
      end
  end

  check("old readers keep their original snapshots") do
    old_readers.each_with_index.all? do |reader, i|
      reader.get_first_value("SELECT count(*) FROM receipt_sidecar") == reader_sidecar_counts[i] &&
        reader.get_first_value("SELECT count(*) FROM receipt_sidecar WHERE receipt_id = 'R-CRASH'").zero?
    end
  end

  puts "== healthy write benchmark (#{BENCHMARK_WRITES} confirmations, concurrent reader) =="
  stop_reader = false
  reader_thread = Thread.new do
    r1 = SQLite3::Database.new(records_path)
    r2 = SQLite3::Database.new(manifest_path)
    r1.execute("PRAGMA busy_timeout=5000")
    r2.execute("PRAGMA busy_timeout=5000")
    until stop_reader
      r1.get_first_value("SELECT count(*) FROM receipt_sidecar")
      r2.get_first_value("SELECT count(*) FROM receipt_sidecar")
    end
    r1.close
    r2.close
  end

  latencies = []
  BENCHMARK_WRITES.times do |i|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    service.confirm(format("W-%04d", i), "record-#{i}", "manifest-#{i}")
    latencies << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0
  end
  stop_reader = true
  reader_thread.join

  latencies.sort!
  p50 = percentile(latencies, 50)
  p99 = percentile(latencies, 99)
  puts format("   write latency ms: p50=%.2f p99=%.2f max=%.2f", p50, p99, latencies.last)

  check("healthy write P99 below #{P99_BUDGET_MS} ms") do
    p99 < P99_BUDGET_MS
  end

  check("benchmark receipts jointly confirmed and listed") do
    service.receipt_status(format("W-%04d", BENCHMARK_WRITES - 1)) == DualRegister::STATUS_CONFIRMED &&
      service.confirmed_manifest.size == PREVIOUS_BATCH + BENCHMARK_WRITES
  end

  old_readers.each { |r| r.execute("ROLLBACK") rescue nil }
  old_readers.each(&:close)
  service.close
end

if $failures.empty?
  puts "DRILL OK"
else
  puts "DRILL FAILED (#{$failures.size} checks)"
  exit 1
end
