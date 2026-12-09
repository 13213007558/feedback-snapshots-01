require "sqlite3"
require "tmpdir"
Dir.mktmpdir do |dir|
  path = File.join(dir, "baseline.db")
  db = SQLite3::Database.new(path)
  raise "WAL unavailable" unless db.get_first_value("PRAGMA journal_mode=WAL") == "wal"
  db.execute_batch("CREATE TABLE t (n INTEGER); INSERT INTO t VALUES (1)")
  db.close
  db = SQLite3::Database.new(path)
  raise "readback mismatch" unless db.get_first_value("SELECT n FROM t") == 1
  db.close
end
puts "baseline OK"
