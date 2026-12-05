# frozen_string_literal: true
require_relative "spec_helper"
require 'fileutils'
require 'json'
require 'open3'
require 'tmpdir'

Sequel.extension :migration

describe "SQLite migration DDL replay" do
  COMPLETE_MIGRATIONS = {
    "001_create_artists.rb" => <<-'MIGRATION'.freeze,
      # frozen_string_literal: true
      Sequel.migration do
        up do
          create_table(:artists) do
            primary_key :id
            String :name, :null=>false
            String :slug, :null=>false, :unique=>true
            foreign_key :manager_id, :artists, :key=>:id, :null=>true, :on_delete=>:set_null
            constraint(:artist_name_nonempty, Sequel.lit("length(name) > 0"))
            constraint(:manager_not_self, Sequel.lit("manager_id IS NULL OR manager_id <> id"))
          end
          self[:artists].insert(:id=>1, :name=>'Root', :slug=>'root')
        end
        down do
          drop_table(:artists)
        end
      end
    MIGRATION
    "002_create_albums.rb" => <<-'MIGRATION'.freeze,
      # frozen_string_literal: true
      Sequel.migration do
        up do
          create_table(:albums) do
            primary_key :id
            foreign_key :artist_id, :artists, :key=>:id, :null=>false, :on_delete=>:cascade
            String :title, :null=>false
            Integer :position, :null=>false
            constraint(:album_position_nonneg, Sequel.lit("position >= 0"))
            constraint(:album_title_present, Sequel.lit("length(title) > 0"))
          end
          alter_table(:albums) {add_index :artist_id}
          self[:albums].insert(:id=>1, :artist_id=>1, :title=>'Root LP', :position=>0)
        end
        down do
          drop_table(:albums)
        end
      end
    MIGRATION
  }.freeze

  FAILING_MIGRATIONS = {
    "001_create_artists.rb" => <<-'MIGRATION'.freeze,
      # frozen_string_literal: true
      Sequel.migration do
        up do
          create_table(:artists) do
            primary_key :id
            String :name, :null=>false
          end
          self[:artists].insert(:id=>1, :name=>'Root')
        end
        down do
          drop_table(:artists)
        end
      end
    MIGRATION
    "002_create_albums.rb" => <<-'MIGRATION'.freeze,
      # frozen_string_literal: true
      Sequel.migration do
        up do
          create_table(:albums) do
            primary_key :id
            foreign_key :artist_id, :artists, :key=>:id, :null=>false
            String :title, :null=>false
            Integer :position, :null=>false
            constraint(:album_position_nonneg, Sequel.lit("position >= 0"))
          end
        end
        down do
          drop_table(:albums)
        end
      end
    MIGRATION
    "003_create_tracks_and_bad_album.rb" => <<-'MIGRATION'.freeze,
      # frozen_string_literal: true
      Sequel.migration do
        up do
          create_table(:tracks) do
            primary_key :id
            foreign_key :album_id, :albums, :key=>:id, :null=>false
            String :title, :null=>false
          end
          self[:tracks].insert(:id=>1, :album_id=>1, :title=>'Probe')
          self[:albums].insert(:id=>1, :artist_id=>1, :title=>'Bad', :position=>-1)
        end
        down do
          drop_table(:tracks)
          self[:albums].where(:id=>1).delete
        end
      end
    MIGRATION
  }.freeze

  def sqlite3
    @sqlite3 ||= begin
      path = ENV['PATH'].split(File::PATH_SEPARATOR).map{|directory| File.join(directory, 'sqlite3')}.find{|candidate| File.executable?(candidate)}
      skip "sqlite3 executable not available" unless path
      path
    end
  end

  def sqlite3_run!(database, sql, json=false)
    args = ["-batch", "-bail"]
    args << "-json" if json
    Open3.capture3(sqlite3, *args, database, :stdin_data=>sql)
  end

  def sqlite3_json!(database, sql)
    out, err, status = sqlite3_run!(database, sql, true)
    raise "sqlite3 reflection failed: #{err}" unless status.success?
    out.empty? ? [] : JSON.parse(out)
  end

  def write_migrations(directory, migrations)
    migrations.each do |name, source|
      File.write(File.join(directory, name), source)
    end
  end

  def generate_sql(migrations)
    # Stub schema introspection so the mock follows SQLite's CREATE TABLE
    # IF NOT EXISTS bootstrap path instead of its mock-only ALTER TABLE path.
    db = Sequel.mock(:host=>'sqlite', :columns=>[:version])
    directory = Dir.mktmpdir("sequel-migration-sql")
    write_migrations(directory, migrations)
    # SQLite DDL is transactional, but Sequel's SQLite adapter does not declare
    # supports_transactional_ddl?, so force transaction use for this replay.
    Sequel::Migrator.run(db, directory, :use_transactions=>true)
    [db.sqls, directory, db]
  rescue
    FileUtils.remove_entry(directory) if directory
    raise
  end

  def replay!(database, sql)
    out, err, status = sqlite3_run!(database, sql.map{|statement| "#{statement};"}.join("\n"))
    assert status.success?, "sqlite3 replay failed: #{err}"
    out
  end

  def reflect_table_info(database, table)
    sqlite3_json!(database, "PRAGMA table_info('#{table}');").each_with_object({}) do |row, h|
      h[row["name"]] = row
    end
  end

  def reflect_foreign_keys(database, table)
    sqlite3_json!(database, "PRAGMA foreign_key_list('#{table}');")
  end

  def reflect_tables(database)
    sqlite3_json!(database, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;").map{|row| row["name"]}
  end

  def reflect_indexes(database, table)
    sqlite3_json!(database, "PRAGMA index_list('#{table}');").map{|row| row["name"]}
  end

  def assert_album_schema!(database, on_delete, indexed)
    columns = reflect_table_info(database, "albums")
    columns.keys.must_equal %w[id artist_id title position]
    columns["artist_id"]["notnull"].must_equal 1
    columns["title"]["notnull"].must_equal 1
    columns["position"]["notnull"].must_equal 1

    fks = reflect_foreign_keys(database, "albums")
    fks.length.must_equal 1
    fks.first["table"].must_equal "artists"
    fks.first["from"].must_equal "artist_id"
    fks.first["to"].must_equal "id"
    fks.first["on_delete"].must_equal on_delete

    if indexed
      reflect_indexes(database, "albums").must_include "albums_artist_id_index"
    end
  end

  describe "complete migration" do
    it "replays captured DDL and reflects columns, foreign keys, and constraints on a new connection" do
      sql, directory, db = generate_sql(COMPLETE_MIGRATIONS)
      db.adapter_scheme.must_equal :mock
      db.database_type.must_equal :sqlite
      sql.count{|statement| statement == "BEGIN"}.must_equal 2
      sql.count{|statement| statement == "COMMIT"}.must_equal 2
      generated = sql.join("\n")
      generated.must_include "CONSTRAINT `album_position_nonneg` CHECK (position >= 0)"
      generated.must_include "REFERENCES `artists`(`id`) ON DELETE CASCADE"
      generated.must_include "CREATE INDEX `albums_artist_id_index`"

      db_file = File.join(directory, "complete.db")
      replay!(db_file, sql)

      reflect_tables(db_file).must_equal %w[albums artists schema_info]
      assert_album_schema!(db_file, "CASCADE", true)

      replay!(db_file, ["INSERT INTO albums(id, artist_id, title, position) VALUES (2, 1, 'Second', 1)"])
      sqlite3_json!(db_file, "SELECT count(*) AS count FROM albums;").first["count"].must_equal 2

      _, err, status = sqlite3_run!(db_file, "PRAGMA foreign_keys=ON; INSERT INTO albums(id, artist_id, title, position) VALUES (4, 99, 'Orphan', 2);")
      refute status.success?, "FOREIGN KEY constraint should reject an unknown artist"
      err.must_match(/FOREIGN KEY constraint failed/)
      sqlite3_json!(db_file, "SELECT count(*) AS count FROM albums;").first["count"].must_equal 2

      _, err, status = sqlite3_run!(db_file, "INSERT INTO albums(id, artist_id, title, position) VALUES (3, 1, 'Bad', -1);")
      refute status.success?, "CHECK constraint should reject a negative position"
      err.must_match(/CHECK constraint failed: album_position_nonneg/)
    ensure
      FileUtils.remove_entry(directory) if directory
    end
  end

  describe "transactional replay with a controlled mid-migration failure" do
    it "rolls back partial DDL and reflects the intact committed schema from a new connection" do
      sql, directory, db = generate_sql(FAILING_MIGRATIONS)
      db.adapter_scheme.must_equal :mock
      db.database_type.must_equal :sqlite
      sql.count{|statement| statement == "BEGIN"}.must_equal 3
      sql.count{|statement| statement == "COMMIT"}.must_equal 3
      generated = sql.join("\n")
      generated.must_include "CREATE TABLE `tracks`"
      generated.must_include "INSERT INTO `tracks` (`id`, `album_id`, `title`) VALUES (1, 1, 'Probe')"
      generated.must_include "INSERT INTO `albums` (`id`, `artist_id`, `title`, `position`) VALUES (1, 1, 'Bad', -1)"

      # The mock has no constraint engine, so it emits the failing migration's
      # COMMIT unconditionally.  Only real replay shows the transaction abort.
      db_file = File.join(directory, "failed.db")
      _, err, status = sqlite3_run!(db_file, sql.map{|statement| "#{statement};"}.join("\n"))
      refute status.success?, "controlled failure should abort the real replay"
      err.must_match(/CHECK constraint failed: album_position_nonneg/)

      tables = reflect_tables(db_file)
      tables.must_equal %w[albums artists schema_info]
      sqlite3_json!(db_file, "SELECT version FROM schema_info;").first["version"].must_equal 2
      sqlite3_json!(db_file, "SELECT count(*) AS count FROM albums;").first["count"].must_equal 0
      assert_album_schema!(db_file, "NO ACTION", false)

      replay!(db_file, ["INSERT INTO albums(id, artist_id, title, position) VALUES (3, 1, 'Good', 2)"])
      sqlite3_json!(db_file, "SELECT count(*) AS count FROM albums;").first["count"].must_equal 1
      sqlite3_json!(db_file, "SELECT version FROM schema_info;").first["version"].must_equal 2
    ensure
      FileUtils.remove_entry(directory) if directory
    end
  end

  describe "execution receipt protection" do
    it "rejects generated SQL as proof of execution" do
      sql, directory, db = generate_sql(COMPLETE_MIGRATIONS)
      db.adapter_scheme.must_equal :mock
      db.database_type.must_equal :sqlite
      sql.count{|statement| statement == "BEGIN"}.must_equal 2
      sql.count{|statement| statement == "COMMIT"}.must_equal 2
      generated = sql.join("\n")
      generated.must_include "CREATE TABLE `albums`"

      empty_db = File.join(directory, "empty.db")
      sqlite3_run!(empty_db, "")
      refute reflect_tables(empty_db).include?("albums"),
        "generated SQL alone must not satisfy the reflected table check"
      refute reflect_foreign_keys(empty_db, "albums").any?,
        "generated SQL alone must not satisfy foreign key reflection"
    ensure
      FileUtils.remove_entry(directory) if directory
    end
  end
end
