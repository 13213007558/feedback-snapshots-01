# frozen_string_literal: true
SEQUEL_ADAPTER_TEST = :sqlite

require "tmpdir"
require "fileutils"
require "rbconfig"
require_relative 'spec_helper'

Sequel.extension :migration

describe "SQLite migration crash atomicity" do
  before do
    @dir = Dir.mktmpdir("sequel-migration-atomicity-")
    @db_path = File.join(@dir, "atomicity.db")
  end

  after do
    FileUtils.remove_entry_secure(@dir) if @dir && File.directory?(@dir)
  end

  def write_migration(version, contents)
    File.write(File.join(@dir, "#{version}_migration.rb"), contents)
  end

  def run_migrator_in_child
    ruby = File.join(RbConfig::CONFIG["bindir"], RbConfig::CONFIG["ruby_install_name"])
    lib = File.expand_path("../../lib", __dir__)
    script = <<~RUBY
      $LOAD_PATH.unshift(#{lib.inspect})
      require "fileutils"
      require "sequel"
      Sequel.extension :migration
      db = Sequel.sqlite(#{@db_path.inspect}, :journal_mode=>:wal)
      Sequel::Migrator.run(db, #{@dir.inspect})
      db.disconnect
    RUBY
    system(ruby, "-e", script)
  end

  it "keeps schema version, schema and data in the same generation after a hard crash" do
    write_migration("001", <<~RUBY)
      Sequel.migration do
        up   { create_table(:items){ primary_key :id; Integer :n } }
        down { drop_table(:items) }
      end
    RUBY

    # The failing migration performs DDL and data writes, then terminates
    # abnormally without going through Ruby rescue/ensure or an explicit
    # rollback, mirroring a kill -9 during an un-checkpointed WAL window.
    write_migration("002", <<~'RUBY')
      Sequel.migration do
        up do
          alter_table(:items){ add_column :tag, String }
          self[:items].multi_insert([{:n=>1, :tag=>"a"}, {:n=>2, :tag=>"b"}])
          exit!(42)
        end
        down { alter_table(:items){ drop_column :tag } }
      end
    RUBY

    run_migrator_in_child.must_equal false

    db = Sequel.sqlite(@db_path, :journal_mode=>:wal)
    db[:schema_info].get(:version).must_equal 1
    db[:items].columns.wont_include :tag
    db[:items].count.must_equal 0

    # The failed group must not consume the new version number: reopening
    # the migrator resumes from the real persisted generation.
    migrator = Sequel::IntegerMigrator.new(db, @dir)
    migrator.current.must_equal 1
    migrator.target.must_equal 2
    migrator.is_current?.must_equal false
    db.disconnect
  end

  it "preserves unrelated confirmed writes while rolling back the failed migration" do
    write_migration("001", <<~RUBY)
      Sequel.migration do
        up do
          create_table(:items){ primary_key :id; Integer :n }
          create_table(:side){ primary_key :id; Integer :payload }
        end
        down { drop_table(:items, :side) }
      end
    RUBY

    boot = Sequel.sqlite(@db_path, :journal_mode=>:wal)
    Sequel::Migrator.run(boot, @dir, :target=>1)
    boot[:side].multi_insert([{:payload=>100}, {:payload=>200}])
    boot.disconnect

    write_migration("002", <<~'RUBY')
      Sequel.migration do
        up do
          alter_table(:items){ add_column :tag, String }
          exit!(42)
        end
        down { alter_table(:items){ drop_column :tag } }
      end
    RUBY

    run_migrator_in_child.must_equal false

    db = Sequel.sqlite(@db_path, :journal_mode=>:wal)
    db[:schema_info].get(:version).must_equal 1
    db[:items].columns.wont_include :tag
    db[:side].select_order_map(:payload).must_equal [100, 200]

    # Once the migration is repaired, the next run advances from generation 1.
    write_migration("002", <<~RUBY)
      Sequel.migration do
        up   { alter_table(:items){ add_column :tag, String } }
        down { alter_table(:items){ drop_column :tag } }
      end
    RUBY
    Sequel::Migrator.run(db, @dir)
    db[:schema_info].get(:version).must_equal 2
    db[:items].columns.must_include :tag
    db[:side].select_order_map(:payload).must_equal [100, 200]
    Sequel::IntegerMigrator.new(db, @dir).is_current?.must_equal true
    db.disconnect
  end

  it "makes timestamp migrations crash-atomic as well" do
    write_migration("20260101000001_base", <<~RUBY)
      Sequel.migration do
        up   { create_table(:ts_items){ primary_key :id } }
        down { drop_table(:ts_items) }
      end
    RUBY
    write_migration("20260101000002_crash", <<~'RUBY')
      Sequel.migration do
        up do
          alter_table(:ts_items){ add_column :x, Integer }
          exit!(42)
        end
        down { alter_table(:ts_items){ drop_column :x } }
      end
    RUBY

    run_migrator_in_child.must_equal false

    db = Sequel.sqlite(@db_path, :journal_mode=>:wal)
    db[:schema_migrations].select_order_map(:filename).
      must_equal ["20260101000001_base_migration.rb"]
    db[:ts_items].columns.wont_include :x
    db.disconnect
  end
end if DB.adapter_scheme == :sqlite
