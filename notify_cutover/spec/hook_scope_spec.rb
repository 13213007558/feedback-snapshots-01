# frozen_string_literal: true

# Standalone minitest coverage for the scope/identity guarantees that the T17
# drill relies on. Runs with the seeded minitest 6.x:
#   bash .feedback/ruby-env.sh notify_cutover/spec/hook_scope_spec.rb

require 'minitest/autorun'
require 'fileutils'
require 'tmpdir'
require_relative '../lib/service'

class HookScopeSpec < Minitest::Test
  def setup
    @root = Dir.mktmpdir('nc-spec-')
    @run_id = 'spec-run'
    @old = NotifyCutover::ShardStore.new('old', File.join(@root, 'old.sqlite3'),
                                         mode: :sqlite, run_id: @run_id)
    @new = NotifyCutover::ShardStore.new('new', File.join(@root, 'new.sqlite3'),
                                         mode: :sqlite, run_id: @run_id)
    @ledger = NotifyCutover::ReceiptLedger.new(File.join(@root, 'receipts.sqlite3'))
    @bus = NotifyCutover::NotificationBus.new(@ledger)
    @service = NotifyCutover::WriteService.new(run_id: @run_id,
                                               stores: { 'old' => @old, 'new' => @new }, bus: @bus)
  end

  def teardown
    [@ledger, @old, @new].each(&:close)
    FileUtils.rm_rf(@root)
  end

  def test_savepoint_rollback_drops_savepoint_commit_notification
    result = @service.savepoint_rollback_scenario('old', 'cred-sp-rb')
    assert @ledger.exists?(source: 'old', event_key: result[:sibling][:event_key])
    refute @ledger.exists?(source: 'old', event_key: result[:doomed][:event_key])
    assert_nil @old.row(result[:doomed][:event_key])
    assert @old.row(result[:sibling][:event_key])
    assert_equal 1, @ledger.count(@run_id)
  end

  def test_outer_rollback_suppresses_released_savepoint_commit_hook
    result = @service.outer_failure_after_release_scenario('old', 'cred-outer-rb')
    refute @ledger.exists?(source: 'old', event_key: result[:outer][:event_key])
    refute @ledger.exists?(source: 'old', event_key: result[:released_sp][:event_key])
    assert_nil @old.row(result[:outer][:event_key])
    assert_nil @old.row(result[:released_sp][:event_key])
    assert_equal 0, @ledger.count(@run_id)
  end

  def test_normal_commit_records_exactly_one_source_scoped_receipt
    result = @service.submit('new', 'cred-normal', phase: 'spec', kind: 'test')
    assert_equal 'created', result[:outcome]
    assert @ledger.exists?(source: 'new', event_key: result[:event_key])
    # Same credential retried converges on the same event and one receipt.
    replay = @service.submit('new', 'cred-normal', phase: 'spec', kind: 'test')
    assert_equal 'replayed', replay[:outcome]
    assert_equal result[:event_key], replay[:event_key]
    assert_equal 1, @ledger.count(@run_id)
    assert_equal 1, @old.db[:nc_outbox].where(run_id: @run_id).count +
                   @new.db[:nc_outbox].where(run_id: @run_id).count
  end

  def test_receipt_ledger_deduplicates_concurrent_deliveries
    event = { event_key: 'k1', run_id: @run_id, source: 'old', credential: 'c1',
              phase: 'spec', kind: 'test' }
    results = Array.new(16) do
      Thread.new { @bus.deliver(event, 'commit_hook') }
    end.map(&:value)
    assert_equal 1, results.count(true)
    assert_equal 1, @ledger.count(@run_id)
  end

  def test_scanner_recovers_hookless_orphan_without_duplicate_receipt
    orphan = @service.seed_orphan('old', 'cred-orphan')
    scanner = NotifyCutover::Scanner.new(stores: { 'old' => @old }, bus: @bus,
                                         ledger: @ledger, interval: 0.01)
    scanner.tick
    assert @ledger.exists?(source: 'old', event_key: orphan[:event_key])
    scanner.tick
    assert_equal 1, @ledger.receipts(@run_id).count { |r| r[:event_key] == orphan[:event_key] }
    scanner.stop
  end

  def test_cross_shard_interruption_rolls_back_authority_write
    incident = @service.cross_shard_interruption_incident(
      authority: 'old', target: 'new', credential: 'cred-incident',
      injector: NotifyCutover::FaultInjector)
    assert incident[:error]
    assert_equal 0, incident[:authority_rows_after]
    refute @ledger.exists?(source: 'old', event_key: incident[:event][:event_key])
  end

  def test_paused_bus_builds_backlog_and_resume_drains_fast
    @bus.pause!
    5.times { |i| @service.submit('old', "cred-backlog-#{i}", phase: 'backlog') }
    assert_equal 5, @old.count
    assert_equal 0, @ledger.count(@run_id)
    @bus.resume!
    scanner = NotifyCutover::Scanner.new(stores: { 'old' => @old }, bus: @bus,
                                         ledger: @ledger, interval: 0.01)
    scanner.start
    started = NotifyCutover.mono
    drained = scanner.drain!({ 'old' => @old.keys }, timeout: 5, poll: 0.005)
    elapsed_ms = (NotifyCutover.mono - started) * 1000
    scanner.stop
    assert drained
    assert_operator elapsed_ms, :<=, 2000
    assert_equal 5, @ledger.count(@run_id)
  end
end
