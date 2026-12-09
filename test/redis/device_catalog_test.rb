# frozen_string_literal: true

# Offline contract tests for Redis::DeviceCatalog.
#
# The full CutoverSynchronizer pipeline (real applier/sweep threads, queue and
# ledger/index) is exercised with in-memory doubles for the Redis command
# client and the keyspace-notification manager, so the suite needs no server.
# The end-to-end two-Redis drill lives in examples/device_catalog_cutover.rb
# and is runnable in the .feedback Linux laboratory.

require "minitest/autorun"
require "redis"

PREFIX = "dctest"
DC = Redis::DeviceCatalog

class FakePipeline
  def initialize(store)
    @store = store
    @results = []
  end

  def set(key, value)
    @store[key.to_s] = value
    @results << "OK"
  end

  def get(key)
    @results << @store[key.to_s]
  end

  def results
    @results
  end
end

class FakeCommand
  def initialize(store = {})
    @store = store
    @killed = 0
  end

  attr_reader :store, :killed

  def get(key)
    @store[key.to_s]
  end

  def set(key, value)
    @store[key.to_s] = value
    "OK"
  end

  def pipelined
    pipeline = FakePipeline.new(@store)
    yield pipeline
    pipeline.results
  end

  def scan_each(match:, count: 256, &block)
    regex = glob_to_regex(match)
    keys = @store.keys.select { |key| key.to_s.match?(regex) }
    return keys unless block

    keys.each { |key| block.call(key) }
  end

  def config(_action, _name, _flags)
    "OK"
  end

  def client(subcommand, *args)
    @killed += 1 if subcommand.to_s == "kill"
    "KILLED"
  end

  def ping
    "PONG"
  end

  def close
    nil
  end

  private

  def glob_to_regex(pattern)
    escaped = Regexp.escape(pattern.to_s).gsub("\\*", ".*")
    /\A#{escaped}\z/
  end
end

class FakeManager
  def initialize
    @handler = nil
    @reconnect_handler = nil
    @subscriptions = []
    @closed = false
  end

  attr_reader :subscriptions, :closed

  def subscribe(pattern, &block)
    @pattern = pattern
    @handler = block
    @subscriptions << pattern
  end

  def on_reconnect(&block)
    @reconnect_handler = block
  end

  def emit(key, event = "set")
    raise "no handler subscribed" unless @handler

    notification = Struct.new(:key, :event).new(key.to_s.b, event.to_s)
    @handler.call(notification)
  end

  def fire_reconnect
    @reconnect_handler&.call
  end

  def close(timeout: 2)
    @closed = true
  end
end

class DeviceCatalogTest < Minitest::Test
  def setup
    @old_store = {}
    @new_store = {}
    @old_command = FakeCommand.new(@old_store)
    @new_command = FakeCommand.new(@new_store)
    @old_manager = FakeManager.new
    @new_manager = FakeManager.new
    @old_source = DC::Source.new(
      name: "old", prefix: PREFIX, command: @old_command, manager: @old_manager
    )
    @new_source = DC::Source.new(
      name: "new", prefix: PREFIX, command: @new_command, manager: @new_manager
    )
    @syncer = DC::CutoverSynchronizer.new(prefix: PREFIX, authority: "old", reconcile_interval: nil)
    @syncer.start
    @syncer.add_source(@old_source)
  end

  def teardown
    @syncer.close
  end

  def commit(id, device, version, state: "online", payload: nil, written_at: Time.now.to_f, deleted: false)
    DC::Commit.new(
      id: id, device_id: device, version: version, state: state, payload: payload,
      written_at: written_at, deleted: deleted
    )
  end

  def seed(source_store, commit_record)
    source_store[DC::Commit.commit_key(PREFIX, commit_record.id)] = commit_record.to_json
    source_store[DC::Commit.device_key(PREFIX, commit_record.device_id)] = commit_record.to_json
  end

  def notify(manager, key, event = "set")
    manager.emit(key, event)
  end

  def commit_key(id)
    DC::Commit.commit_key(PREFIX, id)
  end

  def drain(timeout = 3)
    @syncer.barrier(timeout: timeout)
  end

  def test_commit_round_trip_and_key_classification
    record = commit("C1", "dev-1", 7, payload: { "zone" => "z" })
    parsed = DC::Commit.from_json(record.to_json)
    assert_equal "C1", parsed.id
    assert_equal "dev-1", parsed.device_id
    assert_equal 7, parsed.version
    assert_equal({ "zone" => "z" }, parsed.payload)
    assert_equal [:commit, "C1"], DC::Commit.parse_key(PREFIX, commit_key("C1"))
    assert_equal [:device, "dev-1"], DC::Commit.parse_key(PREFIX, DC::Commit.device_key(PREFIX, "dev-1"))
    assert_nil DC::Commit.parse_key(PREFIX, "#{PREFIX}:control:authority")
    assert_nil DC::Commit.parse_key("other", commit_key("C1"))
  end

  def test_live_notification_applies_each_commit_exactly_once
    commits = 5.times.map { |index| commit(format("C%04d", index + 1), "dev-#{index % 3}", index + 1) }
    commits.each do |record|
      seed(@old_store, record)
      notify(@old_manager, commit_key(record.id))
      change = @syncer.wait_for_commit(record.id, timeout: 2)
      refute_nil change, "commit #{record.id} never became queryable"
      assert_equal "applied_live", change.status
      assert_equal "old", change.source
      assert_equal "notify", change.via
    end

    drain
    assert_equal 5, @syncer.index.size
    report = @syncer.report
    assert_equal 5, report[:index_changes]
    assert_equal({ "applied_live" => 5 }, report[:commit_status])
    assert report[:live_latency_ms][:max] < 500, "live latency too high: #{report[:live_latency_ms]}"
    assert_equal 5, @syncer.index.changes.size
    ids = @syncer.index.changes.map(&:commit_id)
    assert_equal commits.map(&:id), ids
  end

  def test_mirrored_notifications_from_second_source_are_duplicates_not_changes
    first = commit("C0001", "dev-0", 1)
    seed(@old_store, first)
    notify(@old_manager, commit_key("C0001"))
    @syncer.wait_for_commit("C0001", timeout: 2)

    @syncer.add_source(@new_source)
    assert @syncer.overlap?

    seed(@new_store, first)
    notify(@new_manager, commit_key("C0001"))
    # A second event for the same commit on the old connection (redelivery /
    # repeated key+commit notifications from the two written keys).
    notify(@old_manager, DC::Commit.device_key(PREFIX, "dev-0"))
    drain

    assert_equal 1, @syncer.index.size, "mirror notifications must not add index changes"
    report = @syncer.report
    assert_equal 1, report[:index_changes]
    assert_equal 2, report[:outcome_counts]["duplicate"]
    assert_equal 2, report[:duplicate_notifications].length
    sources = report[:duplicate_notifications].map { |event| event[:source] }.sort
    assert_equal ["new", "old"], sources
    entry = @syncer.ledger.entry_for("C0001")
    assert_equal "applied_live", entry.status
    assert_equal 3, entry.observations.length # first apply + two duplicates
  end

  def test_reconciliation_recovers_lost_notifications_with_distinct_state
    lost = 4.times.map { |index| commit(format("G%02d", index + 1), "dev-g#{index + 1}", 100 + index) }
    lost.each { |record| seed(@old_store, record) }

    # No notifications are ever emitted for these records: the subscriber gap
    # swallowed them. The attach/reconnect sweep reconciles the dataset.
    count = @old_source.reconcile!.length
    assert_equal 8, count # 4 commit keys + 4 distinct device keys

    @syncer.reconcile_source("old", timeout: 3)
    lost.each do |record|
      change = @syncer.wait_for_commit(record.id, timeout: 2)
      refute_nil change, "lost commit #{record.id} was not recovered"
      assert_equal "gap_recovered", change.status
    end

    report = @syncer.report
    assert_equal 4, report[:lost_recovered].length
    assert_equal lost.map(&:id).sort, report[:lost_recovered].map { |entry| entry[:id] }.sort
    assert_equal 4, report[:commit_status]["gap_recovered"]

    # A second sweep re-finds the same commits: idempotent, not anomalies.
    @syncer.reconcile_source("old", timeout: 3)
    assert_equal 4, @syncer.index.size
    assert report_outcome("reconciled_known") >= 4
  end

  def test_handover_catches_up_new_authority_and_quarantines_old_only_writes
    old_commit = commit("C1", "dev-1", 1)
    seed(@old_store, old_commit)
    notify(@old_manager, commit_key("C1"))
    @syncer.wait_for_commit("C1", timeout: 2)

    @syncer.add_source(@new_source)

    new_only = [commit("H1", "dev-2", 2), commit("H2", "dev-2", 3), commit("H3", "dev-3", 4)]
    new_only.each { |record| seed(@new_store, record) }

    handover = @syncer.handover!("new", timeout: 3)
    assert_equal "old", handover.from
    assert_equal "new", handover.to
    assert_equal "new", @syncer.authority
    refute @syncer.overlap?

    new_only.each do |record|
      change = @syncer.wait_for_commit(record.id, timeout: 2)
      refute_nil change
      assert_equal "gap_recovered", change.status # caught by handover reconciliation
    end

    # The demoted old instance keeps accepting independent producers: an
    # unknown commit seen only there is recorded as non-authoritative.
    stray = commit("OLD-S1", "dev-9", 900)
    seed(@old_store, stray)
    notify(@old_manager, commit_key("OLD-S1"))
    drain

    assert_nil @syncer.index.change_for("OLD-S1")
    assert_includes @syncer.report[:non_authoritative], "OLD-S1"
    assert_equal 4, @syncer.index.size # C1 + H1..H3

    # New authority live change is applied normally.
    live_new = commit("N1", "dev-4", 5)
    seed(@new_store, live_new)
    notify(@new_manager, commit_key("N1"))
    change = @syncer.wait_for_commit("N1", timeout: 2)
    assert_equal "applied_live", change.status
    assert_equal "new", change.source

    # A post-handover mirror of a new commit arriving from old is a duplicate.
    mirror = commit("M1", "dev-5", 6)
    seed(@new_store, mirror)
    seed(@old_store, mirror)
    notify(@new_manager, commit_key("M1"))
    @syncer.wait_for_commit("M1", timeout: 2)
    notify(@old_manager, commit_key("M1"))
    drain
    assert_equal 6, @syncer.index.size
    mirror_dup = @syncer.report[:duplicate_notifications].any? do |event|
      event[:commit_id] == "M1" && event[:source] == "old"
    end
    assert mirror_dup
  end

  def test_rollback_handover_promotes_quarantined_commits
    @syncer.add_source(@new_source)
    @syncer.handover!("new", timeout: 3)

    stray = commit("S1", "dev-9", 901)
    seed(@old_store, stray)
    notify(@old_manager, commit_key("S1"))
    drain
    assert_nil @syncer.index.change_for("S1")
    assert_equal "non_authoritative", @syncer.ledger.entry_for("S1").status

    @syncer.handover!("old", timeout: 3)
    assert_equal "old", @syncer.authority

    change = @syncer.wait_for_commit("S1", timeout: 2)
    refute_nil change
    assert_equal "applied_on_handover", change.status
    assert_includes @syncer.report[:applied_on_handover], "S1"
  end

  def test_out_of_order_commit_still_logs_change_but_current_view_keeps_highest_version
    newer = commit("C2", "dev-1", 2)
    older = commit("C1", "dev-1", 1)
    seed(@old_store, newer)
    notify(@old_manager, commit_key("C2"))
    @syncer.wait_for_commit("C2", timeout: 2)

    seed(@old_store, older)
    notify(@old_manager, commit_key("C1"))
    drain

    # The queryable current state stays at the highest version...
    assert_equal "C2", @syncer.index.get("dev-1").id
    # ...while every distinct effective commit still has exactly one change.
    assert_equal 2, @syncer.index.size
    assert @syncer.index.change_for("C1")
    assert @syncer.index.change_for("C2")
    assert_equal "applied_live", @syncer.ledger.entry_for("C1").status
  end

  def test_wait_for_commit_times_out_for_unknown_id
    start = Time.now
    result = @syncer.wait_for_commit("MISSING", timeout: 0.05)
    assert_nil result
    assert_in_delta 0.05, Time.now - start, 0.5
  end

  def test_periodic_sweep_recovers_commits_without_notifications
    syncer = DC::CutoverSynchronizer.new(prefix: PREFIX, authority: "old", reconcile_interval: 0.05)
    syncer.start
    source = DC::Source.new(name: "old", prefix: PREFIX, command: FakeCommand.new, manager: FakeManager.new)
    syncer.add_source(source)

    record = commit("SW1", "dev-s", 1)
    source.command.store[commit_key("SW1")] = record.to_json
    source.command.store[DC::Commit.device_key(PREFIX, "dev-s")] = record.to_json

    change = syncer.wait_for_commit("SW1", timeout: 2)
    refute_nil change
    assert_equal "gap_recovered", change.status
    syncer.close
  end

  def test_close_shuts_down_threads_and_sources
    @syncer.close
    listener = @syncer.instance_variable_get(:@listener_thread)
    refute listener&.alive?
    assert @old_manager.closed
  end

  def test_writer_persists_commit_and_counts_failures
    command = FakeCommand.new
    writer = DC::CatalogWriter.new(command, prefix: PREFIX, tag: "drill")
    record = writer.write_commit(id: "W1", device_id: "dev-w", version: 1, state: "online")
    assert_equal 1, writer.write_count
    assert_equal 0, writer.failure_count
    assert_equal record.to_json, command.store[commit_key("W1")]
    assert_equal record.to_json, command.store[DC::Commit.device_key(PREFIX, "dev-w")]

    failing = Class.new(FakeCommand) do
      def pipelined
        raise Redis::BaseError, "connection refused"
      end
    end.new
    bad_writer = DC::CatalogWriter.new(failing, prefix: PREFIX)
    assert_raises(Redis::BaseError) { bad_writer.write_commit(id: "W2", device_id: "d", version: 1, state: "x") }
    assert_equal 1, bad_writer.failure_count
  end

  def test_handover_requires_attached_source
    assert_raises(ArgumentError) { @syncer.handover!("ghost", timeout: 1) }
  end

  private

  def report_outcome(status)
    @syncer.report[:outcome_counts][status.to_s] || 0
  end
end
