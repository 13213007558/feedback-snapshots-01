# frozen_string_literal: true
#
# Acceptance reconciliation for transaction callback attribution with
# savepoints (task FB-20261205-WORK-57282).
#
# Uses only the existing Sequel mock adapter. For each required scenario it
# reconciles, in ONE ordered stream:
#   * SQL boundaries actually sent (BEGIN / SAVEPOINT / ROLLBACK TO /
#     RELEASE / COMMIT / ROLLBACK, plus SQL executed inside hooks), and
#   * the callbacks that actually ran (not merely the length of the hook
#     arrays still stored on the transaction hash), with their order.
# It also verifies that after a top-level transaction finishes the
# connection-keyed transaction state is gone and that the next empty
# transaction reuses the same pooled connection without inheriting hooks.
#
# Run:
#   ruby -Ilib acceptance/transaction_hook_attribution.rb
# or with the feedback environment:
#   sh .feedback/ruby-env.sh ruby -Ilib acceptance/transaction_hook_attribution.rb
#
# Exits 0 only when every reconciliation check passes.

require_relative "../lib/sequel"

module HookAcceptance
  module_function

  # Build a mock database whose logger records every SQL statement in the
  # same ordered trace used for hook execution markers.
  def build_db
    events = []
    logger = Object.new
    record = lambda do |message|
      sql = message.sub(/\A\(\d+(?:\.\d+)?s\)\s*/, "")
      events << [:sql, sql]
    end
    logger.define_singleton_method(:info, &record)
    logger.define_singleton_method(:warn, &record)
    logger.define_singleton_method(:error, &record)

    db = Sequel.mock
    db.loggers = [logger]
    [db, events]
  end

  # A hook that records its real execution and optionally runs marker SQL,
  # so the hook's position relative to SQL boundaries is observable.
  def hook(events, fired, name, marker_sql = nil, db = nil)
    lambda do
      events << [:hook, name]
      fired << name
      db.run(marker_sql) if marker_sql && db
    end
  end

  def sql_stream(events)
    events.select { |kind, _| kind == :sql }.map { |_, sql| sql }
  end

  def hook_stream(events)
    events.select { |kind, _| kind == :hook }.map { |_, name| name }
  end

  # Compact view of the connection-keyed transaction hook ownership.
  def transaction_state(db)
    db.instance_variable_get(:@transactions).map do |conn, hash|
      {
        connection_id: conn.object_id,
        transaction_commit_hooks: (hash[:after_commit] || []).length,
        transaction_rollback_hooks: (hash[:after_rollback] || []).length,
        savepoint_frames: (hash[:savepoints] || []).map do |frame|
          {
            commit_hooks: (frame[:after_commit] || []).length,
            rollback_hooks: (frame[:after_rollback] || []).length
          }
        end
      }
    end
  end

  def same_connection?(db, expected_conn)
    db.synchronize { |conn| conn.equal?(expected_conn) }
  end

  class Report
    def initialize
      @checks = []
    end

    def check(name, actual, expected)
      ok = actual == expected
      @checks << [name, ok, actual, expected]
      label = ok ? "PASS" : "FAIL"
      puts format("  [%s] %s", label, name)
      unless ok
        puts "        expected: #{expected.inspect}"
        puts "        actual:   #{actual.inspect}"
      end
      ok
    end

    def all_passed?
      @checks.all? { |_, ok, _, _| ok }
    end

    def summary
      passed = @checks.count { |_, ok, _, _| ok }
      "#{passed}/#{@checks.size} checks passed"
    end
  end

  # Scenario 1: inner savepoint fails (rollback to savepoint), outer
  # transaction commits. The inner savepoint-scoped rollback cleanup runs at
  # the ROLLBACK TO boundary; the outer transaction-level commit hook keeps
  # waiting until the real COMMIT; the inner savepoint commit hook is
  # discarded with the rolled-back savepoint.
  def scenario_inner_failure_outer_success(report)
    puts "\n== Scenario 1: inner savepoint rollback, outer commit =="
    db, events = build_db
    fired = []
    conn = nil

    db.synchronize { |c| conn = c } # warm/pin the pooled connection identity

    db.transaction do
      db.after_commit(&hook(events, fired, :outer_commit_audit, "sql:outer_commit_audit", db))
      db.after_rollback(&hook(events, fired, :outer_rollback_audit, "sql:outer_rollback_audit", db))

      db.transaction(savepoint: true) do
        # Inner layer's own cleanup, explicitly scoped to its savepoint.
        db.after_rollback(savepoint: true, &hook(events, fired, :inner_savepoint_cleanup, "sql:inner_cleanup", db))
        # An inner commit action that must not survive the inner rollback.
        db.after_commit(savepoint: true, &hook(events, fired, :inner_savepoint_commit, "sql:inner_commit", db))
        raise Sequel::Rollback
      end
    end

    expected_sql = [
      "BEGIN",
      "SAVEPOINT autopoint_1",
      "ROLLBACK TO SAVEPOINT autopoint_1",
      "sql:inner_cleanup",
      "COMMIT",
      "sql:outer_commit_audit"
    ]
    expected_hooks = [:inner_savepoint_cleanup, :outer_commit_audit]

    report.check("SQL boundaries and hook SQL order", sql_stream(events), expected_sql)
    report.check("Actually executed hooks and order", hook_stream(events), expected_hooks)
    report.check("Fired hook log", fired, expected_hooks)
    report.check("No transaction state retained on the connection", transaction_state(db), [])

    reused = db.synchronize { |c| c }
    report.check("Pool returns the same mock connection", reused.equal?(conn), true)
    [db, events, fired, reused]
  end

  # Scenario 2: inner savepoint releases successfully, then the outer
  # transaction rolls back. Releasing the savepoint must not run its
  # after_commit; the outer rollback path runs the outer rollback hook. The
  # released savepoint's rollback-scoped hooks remain eligible for the
  # enclosing rollback path (Sequel's scoped migration semantics).
  def scenario_inner_release_outer_failure(report)
    puts "\n== Scenario 2: inner savepoint release, outer rollback =="
    db, events = build_db
    fired = []
    conn = db.synchronize { |c| c }

    returned_normally = true
    begin
      db.transaction do
        db.after_commit(&hook(events, fired, :outer_commit_audit, "sql:outer_commit_audit", db))
        db.after_rollback(&hook(events, fired, :outer_rollback_audit, "sql:outer_rollback_audit", db))

        db.transaction(savepoint: true) do
          db.after_commit(savepoint: true, &hook(events, fired, :inner_savepoint_commit, "sql:inner_commit", db))
          db.after_rollback(savepoint: true, &hook(events, fired, :inner_savepoint_rollback_cleanup, "sql:inner_rb_cleanup", db))
        end

        raise Sequel::Rollback
      end
    rescue Sequel::Rollback
      # Sequel normally contains Sequel::Rollback inside the transaction; a
      # rescue here only documents the possible :reraise style.
      returned_normally = false
    end

    expected_sql = [
      "BEGIN",
      "SAVEPOINT autopoint_1",
      "RELEASE SAVEPOINT autopoint_1",
      "ROLLBACK",
      "sql:outer_rollback_audit",
      "sql:inner_rb_cleanup"
    ]
    expected_hooks = [:outer_rollback_audit, :inner_savepoint_rollback_cleanup]

    report.check("Outer Rollback is contained by the transaction boundary", returned_normally, true)
    report.check("SQL boundaries and rollback-path hook SQL", sql_stream(events), expected_sql)
    report.check("Actually executed hooks on the real rollback path", hook_stream(events), expected_hooks)
    report.check("Fired hook log", fired, expected_hooks)
    report.check("Inner release never ran the inner after_commit", fired.include?(:inner_savepoint_commit), false)
    report.check("Outer commit hook never ran on outer rollback", fired.include?(:outer_commit_audit), false)
    report.check("No transaction state retained on the connection", transaction_state(db), [])

    reused = db.synchronize { |c| c }
    report.check("Pool returns the same mock connection", reused.equal?(conn), true)
    [db, events, fired, reused]
  end

  # Scenario 3: the next empty transaction on the same connection starts and
  # finishes independently; it emits only BEGIN/COMMIT and runs no leftover
  # callbacks from the previous transaction.
  def scenario_next_empty_transaction(report, db, events, fired, previous_conn)
    puts "\n== Scenario 3: next empty transaction on the same connection =="
    sql_before = sql_stream(events).length
    hooks_before = hook_stream(events).length
    fired_before = fired.dup

    db.transaction do
      # Empty body: no SQL or hook registration inside.
    end

    new_sql = sql_stream(events)[sql_before..]
    new_hooks = hook_stream(events)[hooks_before..]

    report.check("Empty transaction SQL boundaries", new_sql, ["BEGIN", "COMMIT"])
    report.check("No stale hooks execute in the empty transaction", new_hooks, [])
    report.check("Fired hook log unchanged by the empty transaction", fired, fired_before)
    report.check("No transaction state retained after empty transaction", transaction_state(db), [])

    current_conn = db.synchronize { |c| c }
    report.check("Empty transaction used the same pooled connection", current_conn.equal?(previous_conn), true)
  end

  # Additional isolation run: all three macro flows back-to-back on one fresh
  # database/connection, proving no callback crosses transaction boundaries.
  def scenario_sequential_isolation(report)
    puts "\n== Extra: three macro flows back-to-back on one connection =="
    db, events = build_db
    fired = []
    conn = db.synchronize { |c| c }

    db.transaction do
      db.after_commit(&hook(events, fired, :a_outer_commit, "sql:a_oc", db))
      db.transaction(savepoint: true) do
        db.after_rollback(savepoint: true, &hook(events, fired, :a_inner_rb, "sql:a_ir", db))
        raise Sequel::Rollback
      end
    end

    begin
      db.transaction do
        db.after_rollback(&hook(events, fired, :b_outer_rb, "sql:b_or", db))
        db.transaction(savepoint: true) do
          db.after_commit(savepoint: true, &hook(events, fired, :b_inner_commit, "sql:b_ic", db))
        end
        raise Sequel::Rollback
      end
    rescue Sequel::Rollback
    end

    db.transaction { }

    report.check("Sequential exact fired order", fired, [:a_inner_rb, :a_outer_commit, :b_outer_rb])
    report.check("Sequential SQL tail", sql_stream(events)[-4..], ["ROLLBACK", "sql:b_or", "BEGIN", "COMMIT"])
    report.check("Sequential state clean", transaction_state(db), [])
    report.check("Sequential same connection", db.synchronize { |c| c }.equal?(conn), true)
  end

  def run
    puts "Sequel #{Sequel.version} mock-adapter transaction hook reconciliation"
    report = Report.new

    db1, events1, fired1, conn1 = scenario_inner_failure_outer_success(report)
    scenario_next_empty_transaction(report, db1, events1, fired1, conn1)

    db2, events2, fired2, conn2 = scenario_inner_release_outer_failure(report)
    scenario_next_empty_transaction(report, db2, events2, fired2, conn2)

    scenario_sequential_isolation(report)

    puts "\n#{report.summary}"
    if report.all_passed?
      puts "ACCEPTANCE PASSED"
      0
    else
      puts "ACCEPTANCE FAILED"
      1
    end
  end
end

exit(HookAcceptance.run) if __FILE__ == $PROGRAM_NAME
