# frozen_string_literal: true

# Plain-ruby test harness (minitest is not installed in this environment).
# Run with: bash .feedback/ruby-env.sh dual_register/test/test_dual_register.rb

require "tmpdir"
require_relative "../lib/dual_register"

$failures = []
$count = 0

def test(name)
  $count += 1
  Dir.mktmpdir("dual-register-test") do |dir|
    @records_path = File.join(dir, "records.db")
    @manifest_path = File.join(dir, "manifest.db")
    yield
  end
  puts "ok - #{name}"
rescue => e
  $failures << name
  puts "not ok - #{name}"
  puts "  #{e.class}: #{e.message}"
  puts e.backtrace.grep(/dual_register/).first(3).map { |l| "    #{l}" }
end

def assert(cond, msg = "assertion failed")
  raise msg unless cond
end

def assert_equal(expected, actual, msg = nil)
  raise(msg || "expected #{expected.inspect}, got #{actual.inspect}") unless expected == actual
end

def assert_nil(actual, msg = nil)
  raise(msg || "expected nil, got #{actual.inspect}") unless actual.nil?
end

def crash_confirm(fault_after, receipt_id = "R-1")
  records = DualRegister::Database.new(@records_path)
  manifest = DualRegister::Database.new(@manifest_path)
  coordinator = DualRegister::Coordinator.new(records, manifest, fault_after: fault_after)
  begin
    coordinator.confirm(receipt_id, "rec-#{receipt_id}", "man-#{receipt_id}")
  rescue DualRegister::SimulatedCrash
    nil
  end
  records.close
  manifest.close
end

def start_service
  DualRegister::Service.start(@records_path, @manifest_path)
end

def sidecar_status(path, receipt_id)
  db = SQLite3::Database.new(path)
  status = db.get_first_value("SELECT status FROM receipt_sidecar WHERE receipt_id = ?", [receipt_id])
  db.close
  status
end

test "healthy confirm is jointly confirmed and listed" do
  service = start_service
  service.confirm("R-1", "rec", "man")
  assert_equal "confirmed", service.receipt_status("R-1")
  assert_equal [["R-1", "man"]], service.confirmed_manifest
  assert_equal({"record" => "rec", "manifest" => "man"}, service.confirmed_record("R-1"))
  service.close
end

test "unknown receipt has nil status" do
  service = start_service
  assert_nil service.receipt_status("nope")
  service.close
end

test "crash after records_prepare reconciles to incomplete in both stores" do
  crash_confirm(:records_prepare)
  service = start_service
  assert_equal "incomplete", service.receipt_status("R-1")
  assert_equal "incomplete", sidecar_status(@records_path, "R-1")
  assert_equal "incomplete", sidecar_status(@manifest_path, "R-1")
  assert_equal [], service.confirmed_manifest
  assert_nil service.confirmed_record("R-1")
  service.close
end

test "crash after records_confirm (records confirmed, manifest untouched) reconciles to incomplete" do
  crash_confirm(:records_confirm)
  service = start_service
  assert_equal "incomplete", service.receipt_status("R-1")
  assert_equal "incomplete", sidecar_status(@records_path, "R-1")
  assert_equal "incomplete", sidecar_status(@manifest_path, "R-1")
  assert_equal [], service.confirmed_manifest
  assert_nil service.confirmed_record("R-1")
  service.close
end

test "crash after manifest_prepare reconciles to incomplete" do
  crash_confirm(:manifest_prepare)
  service = start_service
  assert_equal "incomplete", service.receipt_status("R-1")
  assert_equal [], service.confirmed_manifest
  service.close
end

test "crash after manifest_confirm keeps the receipt confirmed" do
  crash_confirm(:manifest_confirm)
  service = start_service
  assert_equal "confirmed", service.receipt_status("R-1")
  assert_equal [["R-1", "man-R-1"]], service.confirmed_manifest
  service.close
end

test "recovery preserves previously confirmed sidecars in both stores" do
  service = start_service
  5.times { |i| service.confirm("B-#{i}", "rec-#{i}", "man-#{i}") }
  service.close

  crash_confirm(:records_confirm, "R-X")
  service = start_service
  report = service.recovery_report
  assert_equal 5, report.confirmed.size
  assert_equal ["R-X"], report.incomplete
  5.times do |i|
    assert_equal "confirmed", service.receipt_status("B-#{i}")
    assert_equal "confirmed", sidecar_status(@records_path, "B-#{i}")
    assert_equal "confirmed", sidecar_status(@manifest_path, "B-#{i}")
  end
  assert_equal "incomplete", service.receipt_status("R-X")
  service.close
end

test "recovery reports confirmed receipts missing a business row as degraded" do
  service = start_service
  service.confirm("R-1", "rec", "man")
  service.close

  db = SQLite3::Database.new(@manifest_path)
  db.execute("DELETE FROM business_entries WHERE receipt_id = 'R-1'")
  db.close

  service = start_service
  assert_equal ["R-1"], service.recovery_report.degraded
  assert_equal "confirmed", service.receipt_status("R-1")
  assert_equal "confirmed", sidecar_status(@records_path, "R-1")
  assert_equal "confirmed", sidecar_status(@manifest_path, "R-1")
  assert_nil service.confirmed_record("R-1")
  service.close
end

test "old readers keep their snapshot across recovery" do
  service = start_service
  service.confirm("B-0", "rec-0", "man-0")
  service.close

  reader = SQLite3::Database.new(@records_path)
  reader.execute("BEGIN")
  assert_equal 1, reader.get_first_value("SELECT count(*) FROM receipt_sidecar")

  crash_confirm(:records_confirm, "R-X")

  service = start_service
  assert_equal "incomplete", service.receipt_status("R-X")
  # the pinned reader still sees only the pre-crash row
  assert_equal 1, reader.get_first_value("SELECT count(*) FROM receipt_sidecar")
  assert_equal 0, reader.get_first_value("SELECT count(*) FROM receipt_sidecar WHERE receipt_id = 'R-X'")
  reader.execute("ROLLBACK")
  reader.close
  service.close
end

test "recovery does not checkpoint or remove the WAL" do
  crash_confirm(:records_confirm, "R-X")
  assert File.exist?("#{@records_path}-wal"), "expected a WAL file before recovery"

  reader = SQLite3::Database.new(@records_path)
  reader.execute("BEGIN")
  reader.get_first_value("SELECT count(*) FROM receipt_sidecar")

  service = start_service
  assert File.exist?("#{@records_path}-wal"), "recovery must not truncate the WAL while readers hold snapshots"
  reader.execute("ROLLBACK")
  reader.close
  service.close
end

test "joint status mapping" do
  assert_nil DualRegister::Service.joint_status(nil, nil)
  assert_equal "confirmed", DualRegister::Service.joint_status("confirmed", "confirmed")
  assert_equal "incomplete", DualRegister::Service.joint_status("confirmed", "incomplete")
  assert_equal "incomplete", DualRegister::Service.joint_status("incomplete", nil)
  assert_equal "pending", DualRegister::Service.joint_status("pending", nil)
  assert_equal "pending", DualRegister::Service.joint_status("confirmed", "pending")
end

puts "#{$count - $failures.size}/#{$count} tests passed"
exit($failures.empty? ? 0 : 1)
