# frozen_string_literal: true

require_relative "spec_helper"

describe "Database transaction callback attribution with savepoints" do
  before do
    trace = []
    @trace = trace
    @fired = []
    logger = Object.new
    record = lambda do |message|
      trace << [:sql, message.sub(/\A\(\d+(?:\.\d+)?s\)\s*/, "")]
    end
    logger.define_singleton_method(:info, &record)
    logger.define_singleton_method(:warn, &record)
    logger.define_singleton_method(:error, &record)
    @db = Sequel.mock
    @db.loggers = [logger]
    @connection = @db.synchronize { |conn| conn }
  end

  def record_hook(name, marker_sql = nil)
    db = @db
    trace = @trace
    fired = @fired
    lambda do
      trace << [:hook, name]
      fired << name
      db.run(marker_sql) if marker_sql
    end
  end

  def sql_events
    @trace.select { |kind, _| kind == :sql }.map { |_, sql| sql }
  end

  def hook_events
    @trace.select { |kind, _| kind == :hook }.map { |_, name| name }
  end

  def transaction_entries
    @db.instance_variable_get(:@transactions)
  end

  def same_connection?
    @db.synchronize { |conn| conn.equal?(@connection) }
  end

  it "runs the inner rollback cleanup at the savepoint boundary and keeps outer commit hooks waiting for COMMIT" do
    @db.transaction do
      @db.after_commit(&record_hook(:outer_commit, "outer_commit_hook_sql"))
      @db.after_rollback(&record_hook(:outer_rollback, "outer_rollback_hook_sql"))

      @db.transaction(:savepoint => true) do
        @db.after_rollback(:savepoint => true, &record_hook(:inner_cleanup, "inner_cleanup_sql"))
        @db.after_commit(:savepoint => true, &record_hook(:inner_commit, "inner_commit_sql"))
        raise Sequel::Rollback
      end
    end

    sql_events.must_equal [
      "BEGIN",
      "SAVEPOINT autopoint_1",
      "ROLLBACK TO SAVEPOINT autopoint_1",
      "inner_cleanup_sql",
      "COMMIT",
      "outer_commit_hook_sql"
    ]
    hook_events.must_equal [:inner_cleanup, :outer_commit]
    @fired.must_equal [:inner_cleanup, :outer_commit]
    transaction_entries.must_equal({})
    same_connection?.must_equal true
  end

  it "does not run a released savepoint after_commit early and follows the real outer rollback path" do
    @db.transaction do
      @db.after_commit(&record_hook(:outer_commit, "outer_commit_hook_sql"))
      @db.after_rollback(&record_hook(:outer_rollback, "outer_rollback_hook_sql"))

      @db.transaction(:savepoint => true) do
        @db.after_commit(:savepoint => true, &record_hook(:inner_commit, "inner_commit_sql"))
        @db.after_rollback(:savepoint => true, &record_hook(:inner_rollback_cleanup, "inner_rb_cleanup_sql"))
      end

      raise Sequel::Rollback
    end

    sql_events.must_equal [
      "BEGIN",
      "SAVEPOINT autopoint_1",
      "RELEASE SAVEPOINT autopoint_1",
      "ROLLBACK",
      "outer_rollback_hook_sql",
      "inner_rb_cleanup_sql"
    ]
    hook_events.must_equal [:outer_rollback, :inner_rollback_cleanup]
    @fired.must_include :outer_rollback
    @fired.wont_include :inner_commit
    @fired.wont_include :outer_commit
    transaction_entries.must_equal({})
    same_connection?.must_equal true
  end

  it "starts the next empty transaction on the same connection without inheriting previous callbacks" do
    @db.transaction do
      @db.after_commit(&record_hook(:old_outer_commit, "old_commit_sql"))
      @db.transaction(:savepoint => true) do
        @db.after_rollback(:savepoint => true, &record_hook(:old_inner_cleanup, "old_inner_cleanup_sql"))
        raise Sequel::Rollback
      end
    end

    first_sql_count = sql_events.length
    first_hook_count = hook_events.length
    fired_before_empty = @fired.dup

    @db.transaction { }

    sql_events[first_sql_count..].must_equal ["BEGIN", "COMMIT"]
    hook_events[first_hook_count..].must_equal []
    @fired.must_equal fired_before_empty
    transaction_entries.must_equal({})
    same_connection?.must_equal true
  end

  it "keeps plain after_commit/after_rollback registration at the whole-transaction scope inside a savepoint" do
    @db.transaction do
      @db.after_commit(&record_hook(:outer_plain_commit, "outer_plain_commit_sql"))

      @db.transaction(:savepoint => true) do
        # Plain registration (no :savepoint option) is explicitly
        # whole-transaction scoped and must not fire at the inner rollback.
        @db.after_rollback(&record_hook(:inner_plain_rollback, "inner_plain_rollback_sql"))
        @db.after_commit(&record_hook(:inner_plain_commit, "inner_plain_commit_sql"))
        raise Sequel::Rollback
      end
    end

    sql_events.must_equal [
      "BEGIN",
      "SAVEPOINT autopoint_1",
      "ROLLBACK TO SAVEPOINT autopoint_1",
      "COMMIT",
      "outer_plain_commit_sql",
      "inner_plain_commit_sql"
    ]
    hook_events.must_equal [:outer_plain_commit, :inner_plain_commit]
    @fired.wont_include :inner_plain_rollback
    transaction_entries.must_equal({})
  end

  it "discards savepoint commit hooks when their own savepoint rolls back even with an outer commit" do
    @db.transaction do
      @db.after_commit(&record_hook(:outer_commit, "outer_commit_sql"))
      @db.transaction(:savepoint => true, :rollback => :always) do
        @db.after_commit(:savepoint => true, &record_hook(:discarded_inner_commit, "discarded_inner_commit_sql"))
        @db.after_rollback(:savepoint => true, &record_hook(:inner_cleanup, "inner_cleanup_sql"))
      end
    end

    sql_events.must_equal [
      "BEGIN",
      "SAVEPOINT autopoint_1",
      "ROLLBACK TO SAVEPOINT autopoint_1",
      "inner_cleanup_sql",
      "COMMIT",
      "outer_commit_sql"
    ]
    hook_events.must_equal [:inner_cleanup, :outer_commit]
    @fired.wont_include :discarded_inner_commit
    transaction_entries.must_equal({})
  end
end
