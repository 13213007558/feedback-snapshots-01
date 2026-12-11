require "helper"
require "tmpdir"

class IntegrationStatementTestCase < SQLite3::TestCase
  def setup
    @db = SQLite3::Database.new(":memory:")
    @db.transaction do
      @db.execute "create table foo ( a integer primary key, b text )"
      @db.execute "insert into foo ( b ) values ( 'foo' )"
      @db.execute "insert into foo ( b ) values ( 'bar' )"
      @db.execute "insert into foo ( b ) values ( 'baz' )"
    end
    @stmt = @db.prepare("select * from foo where a in ( ?, :named )")
  end

  def teardown
    @stmt.close
    @db.close
  end

  def test_remainder_empty
    assert_equal "", @stmt.remainder
  end

  def test_remainder_nonempty
    called = false
    @db.prepare("select * from foo;\n blah") do |stmt|
      called = true
      assert_equal "\n blah", stmt.remainder
    end
    assert called
  end

  def test_bind_params_empty
    assert_nothing_raised { @stmt.bind_params }
    assert_empty @stmt.execute!
  end

  def test_bind_params_array
    @stmt.bind_params 1, 2
    assert_equal 2, @stmt.execute!.length
  end

  def test_bind_params_hash
    @stmt.bind_params ":named" => 2
    assert_equal 1, @stmt.execute!.length
  end

  def test_bind_params_hash_without_colon
    @stmt.bind_params "named" => 2
    assert_equal 1, @stmt.execute!.length
  end

  def test_bind_params_hash_as_symbol
    @stmt.bind_params named: 2
    assert_equal 1, @stmt.execute!.length
  end

  def test_bind_params_mixed
    @stmt.bind_params(1, ":named" => 2)
    assert_equal 2, @stmt.execute!.length
  end

  def test_bind_param_by_index
    @stmt.bind_params(1, 2)
    assert_equal 2, @stmt.execute!.length
  end

  def test_bind_param_by_name_bad
    assert_raise(SQLite3::Exception) { @stmt.bind_param("@named", 2) }
  end

  def test_bind_param_by_name_good
    @stmt.bind_param(":named", 2)
    assert_equal 1, @stmt.execute!.length
  end

  def test_bind_param_with_various_types
    @db.transaction do
      @db.execute "create table all_types ( a integer primary key, b float, c string, d integer )"
      @db.execute "insert into all_types ( b, c, d ) values ( 1.5, 'hello', 68719476735 )"
    end

    assert_equal 1, @db.execute("select * from all_types where b = ?", 1.5).length
    assert_equal 1, @db.execute("select * from all_types where c = ?", "hello").length
    assert_equal 1, @db.execute("select * from all_types where d = ?", 68719476735).length
  end

  def test_execute_no_bind_no_block
    assert_instance_of SQLite3::ResultSet, @stmt.execute
  end

  def test_execute_with_bind_no_block
    assert_instance_of SQLite3::ResultSet, @stmt.execute(1, 2)
  end

  def test_execute_no_bind_with_block
    called = false
    @stmt.execute { |row| called = true }
    assert called
  end

  def test_execute_with_bind_with_block
    called = 0
    @stmt.execute(1, 2) { |row| called += 1 }
    assert_equal 1, called
  end

  def test_reexecute
    r = @stmt.execute(1, 2)
    assert_equal 2, r.to_a.length
    assert_nothing_raised { r = @stmt.execute(1, 2) }
    assert_equal 2, r.to_a.length
  end

  def test_execute_bang_no_bind_no_block
    assert_empty @stmt.execute!
  end

  def test_execute_bang_with_bind_no_block
    assert_equal 2, @stmt.execute!(1, 2).length
  end

  def test_execute_bang_no_bind_with_block
    called = 0
    @stmt.execute! { |row| called += 1 }
    assert_equal 0, called
  end

  def test_execute_bang_with_bind_with_block
    called = 0
    @stmt.execute!(1, 2) { |row| called += 1 }
    assert_equal 2, called
  end

  def test_columns
    c1 = @stmt.columns
    c2 = @stmt.columns
    assert_same c1, c2
    assert_equal 2, c1.length
  end

  def test_columns_computed
    called = false
    @db.prepare("select count(*) from foo") do |stmt|
      called = true
      assert_equal ["count(*)"], stmt.columns
    end
    assert called
  end

  def test_types
    t1 = @stmt.types
    t2 = @stmt.types
    assert_same t1, t2
    assert_equal 2, t1.length
  end

  def test_types_computed
    called = false
    @db.prepare("select count(*) from foo") do |stmt|
      called = true
      assert_equal [nil], stmt.types
    end
    assert called
  end

  def test_close
    stmt = @db.prepare("select * from foo")
    refute_predicate stmt, :closed?
    stmt.close
    assert_predicate stmt, :closed?
    assert_raise(SQLite3::Exception) { stmt.execute }
    assert_raise(SQLite3::Exception) { stmt.execute! }
    assert_raise(SQLite3::Exception) { stmt.close }
    assert_raise(SQLite3::Exception) { stmt.bind_params 5 }
    assert_raise(SQLite3::Exception) { stmt.bind_param 1, 5 }
    assert_raise(SQLite3::Exception) { stmt.columns }
    assert_raise(SQLite3::Exception) { stmt.types }
  end

  def test_committing_tx_with_statement_active
    called = false
    @db.prepare("select count(*) from foo") do |stmt|
      called = true
      count = stmt.execute!.first.first.to_i
      @db.transaction do
        @db.execute "insert into foo ( b ) values ( 'hello' )"
      end
      new_count = stmt.execute!.first.first.to_i
      assert_equal new_count, count + 1
    end
    assert called
  end

  def test_long_running_statements_get_interrupted_when_statement_timeout_set
    @db.statement_timeout = 100
    started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raises(SQLite3::InterruptException) do
      @db.execute <<~SQL
        WITH RECURSIVE r(i) AS (
          VALUES(0)
          UNION ALL
          SELECT i FROM r
          LIMIT 10000000
        )
        SELECT i FROM r ORDER BY i LIMIT 1;
      SQL
    end
    elapsed_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at) * 1000
    assert_operator elapsed_ms, :>=, 100, "interrupted before the timeout elapsed"
    assert_operator elapsed_ms, :<, 200, "interrupted too long after the timeout"

    assert_equal 3, @db.execute("select count(*) from foo").first.first
  ensure
    @db.statement_timeout = 0
  end

  def test_statements_that_finish_within_statement_timeout_are_not_interrupted
    @db.statement_timeout = 1_000
    result = @db.execute <<~SQL
      WITH RECURSIVE r(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM r LIMIT 100000)
      SELECT count(i) FROM r;
    SQL
    assert_equal 100_000, result.first.first
  ensure
    @db.statement_timeout = 0
  end

  def test_statement_timeout_applies_to_each_execution_of_a_prepared_statement
    @db.statement_timeout = 200
    @db.prepare(<<~SQL) do |stmt|
      WITH RECURSIVE r(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM r LIMIT ?)
      SELECT count(i) FROM r;
    SQL
      assert_equal [[1_000]], stmt.execute(1_000).to_a
      sleep 0.3
      assert_equal [[1_000]], stmt.execute(1_000).to_a
      assert_raises(SQLite3::InterruptException) { stmt.execute(10_000_000).to_a }
    end
  ensure
    @db.statement_timeout = 0
  end

  def test_statement_timeout_applies_to_each_call_to_execute_batch2
    @db.statement_timeout = 200
    sql = <<~SQL
      WITH RECURSIVE r(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM r LIMIT 1000)
      SELECT count(i) FROM r;
    SQL
    assert_equal [["1000"]], @db.execute_batch2(sql)
    sleep 0.3
    assert_equal [["1000"]], @db.execute_batch2(sql)
    assert_raises(SQLite3::InterruptException) { @db.execute_batch2(sql.sub("1000", "10000000")) }
  ensure
    @db.statement_timeout = 0
  end

  def test_statement_timeout_applies_to_each_preparation_of_a_statement
    Dir.mktmpdir do |dir|
      writer = SQLite3::Database.new("#{dir}/test.db")
      writer.transaction do
        1_500.times { |i| writer.execute("create table t#{i} (x)") }
      end

      reader = SQLite3::Database.new("#{dir}/test.db")
      reader.statement_timeout = 200
      reader.execute <<~SQL
        WITH RECURSIVE r(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM r LIMIT 1000)
        SELECT count(i) FROM r;
      SQL

      writer.execute("create table new_table (x)")
      sleep 0.3
      reader.prepare("select * from new_table").close
    ensure
      writer&.close
      reader&.close
    end
  end

  def test_statement_timeout_of_zero_disables_the_timeout
    @db.statement_timeout = 100
    @db.statement_timeout = 0
    result = @db.execute <<~SQL
      WITH RECURSIVE r(i) AS (
        VALUES(0)
        UNION ALL
        SELECT i FROM r
        LIMIT 10000000
      )
      SELECT i FROM r ORDER BY i LIMIT 1;
    SQL
    assert_equal [[0]], result
  end

  def test_columns_track_a_schema_change_that_reprepares_the_statement
    @db.execute("CREATE TABLE things (id INTEGER, old_name TEXT)")
    @db.execute("INSERT INTO things VALUES (1, 'v1')")
    stmt = @db.prepare("SELECT * FROM things")

    assert_equal ["id", "old_name"], stmt.columns
    assert_equal [1, "v1"], stmt.execute!.first

    @db.execute("ALTER TABLE things RENAME COLUMN old_name TO new_name")
    @db.execute("UPDATE things SET new_name = 'v2'")

    assert_equal [1, "v2"], stmt.execute!.first
    assert_equal ["id", "new_name"], stmt.columns
    assert_equal ["integer", "text"], stmt.types
    assert_equal 2, stmt.column_count
  ensure
    stmt&.close
  end

  def test_types_track_a_schema_change_that_reprepares_the_statement
    @db.execute("CREATE TABLE things (id INTEGER)")
    stmt = @db.prepare("SELECT * FROM things")

    assert_equal ["integer"], stmt.types

    @db.execute("ALTER TABLE things ADD COLUMN name TEXT")
    stmt.execute! # the first step reprepares the statement for the new schema

    assert_equal ["integer", "text"], stmt.types
  ensure
    stmt&.close
  end

  def test_column_metadata_is_unchanged_without_a_reprepare
    @db.execute("CREATE TABLE things (id INTEGER, name TEXT)")
    stmt = @db.prepare("SELECT * FROM things")
    columns = stmt.columns
    types = stmt.types

    stmt.execute!
    @db.execute("INSERT INTO things VALUES (1, 'one')")

    assert_same columns, stmt.columns
    assert_same types, stmt.types
  ensure
    stmt&.close
  end

  def test_a_hash_result_set_labels_rows_with_the_columns_of_their_generation
    db = SQLite3::Database.new(":memory:", results_as_hash: true)
    db.execute("CREATE TABLE things (id INTEGER, old_name TEXT)")
    db.execute("INSERT INTO things VALUES (1, 'v1')")
    stmt = db.prepare("SELECT * FROM things")

    assert_equal({"id" => 1, "old_name" => "v1"}, stmt.execute.next)

    db.execute("ALTER TABLE things RENAME COLUMN old_name TO new_name")
    db.execute("UPDATE things SET new_name = 'v2'")

    assert_equal({"id" => 1, "new_name" => "v2"}, stmt.execute.next)
    assert_equal ["id", "new_name"], stmt.columns
  ensure
    stmt&.close
    db&.close
  end

  def test_a_held_statement_labels_new_rows_with_the_committed_generation
    Dir.mktmpdir do |dir|
      path = File.join(dir, "generations.db")
      writer = SQLite3::Database.new(path)
      writer.execute("PRAGMA journal_mode=WAL")
      writer.execute("CREATE TABLE things (id INTEGER, old_name TEXT)")
      writer.execute("INSERT INTO things VALUES (1, 'v1')")

      reader = SQLite3::Database.new(path, results_as_hash: true)
      stmt = reader.prepare("SELECT * FROM things")
      assert_equal ["id", "old_name"], stmt.columns
      assert_equal({"id" => 1, "old_name" => "v1"}, stmt.execute.next)

      writer.transaction do
        writer.execute("ALTER TABLE things RENAME COLUMN old_name TO new_name")
        writer.execute("UPDATE things SET new_name = 'v2'")
      end

      assert_equal({"id" => 1, "new_name" => "v2"}, stmt.execute.next)
      assert_equal ["id", "new_name"], stmt.columns
    ensure
      stmt&.close
      reader&.close
      writer&.close
    end
  end

  def test_an_old_read_transaction_keeps_its_generation
    Dir.mktmpdir do |dir|
      path = File.join(dir, "snapshot.db")
      writer = SQLite3::Database.new(path)
      writer.execute("PRAGMA journal_mode=WAL")
      writer.execute("CREATE TABLE things (id INTEGER, old_name TEXT)")
      3.times { |i| writer.execute("INSERT INTO things VALUES (?, ?)", [i, "v#{i}"]) }

      reader = SQLite3::Database.new(path)
      reader.execute("BEGIN")
      reader.get_first_value("SELECT count(*) FROM things") # start the read snapshot
      stmt = reader.prepare("SELECT * FROM things")
      assert_equal ["id", "old_name"], stmt.columns

      writer.transaction do
        writer.execute("ALTER TABLE things RENAME COLUMN old_name TO new_name")
        writer.execute("UPDATE things SET new_name = new_name || '!'")
      end

      rows = []
      stmt.execute.each { |row| rows << row }
      assert_equal [[0, "v0"], [1, "v1"], [2, "v2"]], rows
      assert_equal ["id", "old_name"], stmt.columns

      reader.execute("COMMIT")
      stmt.execute!
      assert_equal ["id", "new_name"], stmt.columns
      assert_equal ["id", "new_name"], reader.execute2("SELECT * FROM things").first
    ensure
      stmt&.close
      reader&.close
      writer&.close
    end
  end

  def test_a_reopened_connection_reads_only_the_committed_generation_after_an_abrupt_exit
    Dir.mktmpdir do |dir|
      path = File.join(dir, "recovery.db")
      writer = SQLite3::Database.new(path)
      writer.execute("PRAGMA journal_mode=WAL")
      writer.execute("CREATE TABLE things (id INTEGER, name TEXT)")
      writer.execute("INSERT INTO things VALUES (1, 'base')")
      writer.transaction { writer.execute("INSERT INTO things VALUES (2, 'confirmed')") }
      writer.close

      # A separate process, so that no sqlite connection is inherited across fork. It leaves an
      # uncommitted transaction with an ALTER TABLE and an INSERT, then dies without closing.
      script = <<~RUBY
        require "sqlite3"
        db = SQLite3::Database.new(ARGV[0])
        db.execute("BEGIN IMMEDIATE")
        db.execute("ALTER TABLE things ADD COLUMN extra TEXT")
        db.execute("INSERT INTO things VALUES (3, 'half', 'x')")
        $stdout.write("ok")
        $stdout.flush
        Process.kill(:KILL, Process.pid)
      RUBY

      child = IO.popen(
        [RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), "-e", script, path],
        "r"
      )
      child_result = child.read
      child.close

      assert_equal("ok", child_result, "child could not finish the uncommitted DDL transaction")
      refute_predicate($?, :success?, "child should have died without closing the database")

      reopened = SQLite3::Database.new(path, results_as_hash: true)
      assert_equal ["id", "name"], reopened.execute("PRAGMA table_info(things)").map { |row| row["name"] }
      assert_equal(
        [{"id" => 1, "name" => "base"}, {"id" => 2, "name" => "confirmed"}],
        reopened.execute("SELECT * FROM things")
      )
      assert_equal [["id", "name"]], reopened.execute2("SELECT * FROM things").first(1)
    ensure
      reopened&.close
      writer&.close
    end
  end

  def test_short_query_throughput_keeps_at_least_85_percent_of_the_baseline
    skip_if_timing_unreliable

    @db.execute("CREATE TABLE things (id INTEGER, name TEXT)")
    100.times { |i| @db.execute("INSERT INTO things VALUES (?, ?)", [i, "name#{i}"]) }

    sample = 2_000
    baseline = measure_seconds(sample) { @db.get_first_value("SELECT name FROM things WHERE id = ?", [1]) }

    stmt = @db.prepare("SELECT name FROM things WHERE id = ?")
    stmt.bind_params([1])
    with_metadata = measure_seconds(sample) do
      stmt.execute!.first
      stmt.columns
      stmt.types
    end

    assert_operator(with_metadata, :<=, baseline / 0.85,
      "metadata checks should keep at least 85% of the baseline throughput")
  ensure
    stmt&.close
  end

  private

  def measure_seconds(count)
    yield # warm up
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    count.times { yield }
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end

  public
end
