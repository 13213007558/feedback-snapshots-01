# frozen_string_literal: true
require_relative "spec_helper"

describe "schema_caching extension" do
  before do
    @db = Sequel.mock.extension(:schema_caching)
    @schemas = {'"table"'=>[[:column, {:db_type=>"integer", :default=>"nextval('table_id_seq'::regclass)", :allow_null=>false, :primary_key=>true, :type=>:integer, :ruby_default=>nil}]]}
    @filename = "spec/files/test_schema_#$$.dump" 
    @db.instance_variable_set(:@schemas, @schemas)
  end
  after do
    File.delete(@filename) if File.exist?(@filename)
  end

  it "Database#dump_schema_cache should dump cached schema to the given file" do
    File.exist?(@filename).must_equal false
    @db.dump_schema_cache(@filename)
    File.exist?(@filename).must_equal true
    File.size(@filename).must_be :>,  0
  end

  it "Database#dump_schema_cache should dump schema sorted by table name" do
    @schemas['"foo"'] = [[:column, {:db_type=>"integer", :default=>"nextval('table_id_seq'::regclass)", :allow_null=>false, :primary_key=>true, :type=>:integer, :ruby_default=>nil}]]
    @db.dump_schema_cache(@filename)
    @db.instance_variable_get(:@schemas).keys.must_equal ['"table"', '"foo"']
    @db.load_schema_cache(@filename)
    @db.instance_variable_get(:@schemas).keys.must_equal ['"foo"', '"table"']
  end

  it "Database#dump_schema_cache/load_schema_cache should work with :callable_default values set in schema_post_process" do
    @schemas['"table"'][0][1][:callable_default] = lambda{1}
    @schemas['"table"'][0][1][:default] = 'call_1'
    @db.dump_schema_cache(@filename)
    db = Sequel.mock(:host=>'postgres').extension(:schema_caching)
    def db.schema_post_process(_)
      super.each{|_, c| c[:callable_default] = lambda{1} if c[:default] == 'call_1'}
    end
    db.singleton_class.send(:private, :schema_post_process)
    db.load_schema_cache(@filename)
    db.schema(:table)[0][1][:callable_default].call.must_equal 1
  end

  it "Database#load_schema_cache should load cached schema from the given file dumped by #dump_schema_cache" do
    @db.dump_schema_cache(@filename)
    db = Sequel::Database.new.extension(:schema_caching)
    db.load_schema_cache(@filename)
    @db.instance_variable_get(:@schemas).must_equal @schemas
  end

  it "Database#load_schema_cache should have frozen string values in the schema caches" do
    @db.dump_schema_cache(@filename)
    db = Sequel.mock(:host=>'postgres').extension(:schema_caching)
    db.load_schema_cache(@filename)
    h = db.schema(:table)[0][1]
    h[:db_type].must_equal 'integer'
    h[:db_type].frozen?.must_equal true
    h[:default].must_equal "nextval('table_id_seq'::regclass)"
    h[:default].frozen?.must_equal true
  end

  it "Database#dump_schema_cache? should dump cached schema to the given file unless the file exists" do
    @db.dump_schema_cache?(@filename)
    File.size(@filename).wont_equal 0
    File.open(@filename, 'wb'){|f|}
    File.size(@filename).must_equal 0
    @db.dump_schema_cache?(@filename)
    File.size(@filename).must_equal 0
  end

  it "Database#public_schema should return the projected schema for a table without changing the internal cache" do
    db = Sequel.mock(:host=>:postgres).extension(:schema_caching)
    db.instance_variable_set(:@schemas, @schemas)
    original = Marshal.load(Marshal.dump(@schemas))

    cols = db.public_schema(:table)
    cols.must_equal [
      [:column, {:allow_null=>false, :primary_key=>true, :type=>:integer}]
    ]

    cols = db.public_schema(:table, :fields=>[:type])
    cols.must_equal [[:column, {:type=>:integer}]]

    db.instance_variable_get(:@schemas).must_equal original
  end

  it "Database#public_schema should use the database schema when the internal cache has no entry" do
    db = Sequel.mock(:host=>:postgres).extension(:schema_caching)
    db.singleton_class.send(:define_method, :supports_schema_parsing?){true}
    db.singleton_class.send(:define_method, :schema_parse_table){|*| [[:column, {:db_type=>'internal_type', :default=>'internal_default', :allow_null=>false, :primary_key=>false, :type=>:integer}]]}
    db.singleton_class.send(:define_method, :schema_post_process){|*|}
    db.singleton_class.send(:define_method, :cache_schema=){|*|}

    cols = db.public_schema(:table)
    cols.must_equal [[:column, {:allow_null=>false, :primary_key=>false, :type=>:integer}]]
    db.instance_variable_get(:@schemas).keys.must_equal ['"table"']
    db.instance_variable_get(:@schemas)['"table"'][0][1][:default].must_equal 'internal_default'
  end

  it "Database#dump_public_schema_cache should only export the explicit public field set" do
    @schemas.clear
    @schemas['"service_a"'] = [
      [:id, {:db_type=>"bigint internal_service_a", :default=>"nextval('service_a_id_seq'::regclass)", :ruby_default=>nil, :allow_null=>false, :primary_key=>true, :auto_increment=>true, :type=>:integer}],
      [:token, {:db_type=>"internal_service_a.token_type", :default=>"'internal-service-a'", :ruby_default=>'internal-service-a', :allow_null=>false, :primary_key=>false, :max_length=>32, :type=>:string}]
    ]
    @schemas['"service_b"'] = [
      [:id, {:db_type=>"integer", :default=>"internal_service_b.next_id()", :ruby_default=>nil, :allow_null=>false, :primary_key=>true, :auto_increment=>false, :type=>:integer}],
      [:token, {:db_type=>"internal_service_b.token_type", :default=>"'internal-service-b'", :ruby_default=>'internal-service-b', :allow_null=>true, :primary_key=>false, :max_length=>64, :type=>:string}]
    ]

    @db.dump_public_schema_cache(@filename)

    artifact = Marshal.load(File.binread(@filename))
    artifact.must_be_instance_of Sequel::SchemaCaching::PublicSchemaCache
    artifact.public?.must_equal true
    artifact.schema_cache_version.must_equal 1
    artifact.schema_cache_fields.must_equal Sequel::SchemaCaching::PUBLIC_SCHEMA_CACHE_FIELDS

    artifact.keys.sort.must_equal ['"service_a"', '"service_b"']
    artifact.must_equal(
      '"service_a"'=>artifact['"service_a"'],
      '"service_b"'=>artifact['"service_b"']
    )
    artifact['"service_a"'].map(&:first).must_equal [:id, :token]
    artifact['"service_b"'].map(&:first).must_equal [:id, :token]

    artifact['"service_a"'][0][1].must_equal(:allow_null=>false, :auto_increment=>true, :primary_key=>true, :type=>:integer)
    artifact['"service_a"'][1][1].must_equal(:allow_null=>false, :primary_key=>false, :max_length=>32, :type=>:string)
    artifact['"service_b"'][0][1].must_equal(:allow_null=>false, :auto_increment=>false, :primary_key=>true, :type=>:integer)
    artifact['"service_b"'][1][1].must_equal(:allow_null=>true, :primary_key=>false, :max_length=>64, :type=>:string)

    data = File.binread(@filename)
    ["internal_service_a", "internal_service_b", "internal-service-a", "internal-service-b", "nextval"].each do |value|
      data.wont_include value
    end
  end

  it "Database#dump_public_schema_cache should not change the internal schema cache" do
    original = Marshal.load(Marshal.dump(@schemas))
    @db.dump_public_schema_cache(@filename)
    @db.instance_variable_get(:@schemas).must_equal original
  end

  it "Database#dump_public_schema_cache should allow an explicit field set" do
    @db.dump_public_schema_cache(@filename, :fields=>[:type, :primary_key])
    artifact = Marshal.load(File.binread(@filename))
    artifact.schema_cache_fields.must_equal [:type, :primary_key]
    artifact['"table"'][0][1].must_equal(:primary_key=>true, :type=>:integer)
  end

  it "Database#dump_public_schema_cache should reject fields outside the public field set" do
    [:default, :db_type, :ruby_default, :comment, :oid].each do |field|
      e = proc{@db.dump_public_schema_cache(@filename, :fields=>[field])}.must_raise Sequel::Error
      e.message.must_include "non-public schema cache"
      File.exist?(@filename).must_equal false
    end
  end

  it "Database#dump_public_schema_cache? should dump public schema cache unless the file exists" do
    @db.dump_public_schema_cache?(@filename)
    File.size(@filename).wont_equal 0
    File.open(@filename, 'wb'){|f|}
    File.size(@filename).must_equal 0
    @db.dump_public_schema_cache?(@filename)
    File.size(@filename).must_equal 0
  end

  it "Database#load_schema_cache should reject a public schema cache artifact" do
    @db.dump_public_schema_cache(@filename)
    original = Marshal.load(Marshal.dump(@db.instance_variable_get(:@schemas)))

    e = proc{@db.load_schema_cache(@filename)}.must_raise Sequel::Error
    e.message.must_include "public schema cache"
    @db.instance_variable_get(:@schemas).must_equal original
  end

  it "Database#load_schema_cache? should reject a public schema cache artifact" do
    @db.dump_public_schema_cache(@filename)
    original = Marshal.load(Marshal.dump(@db.instance_variable_get(:@schemas)))

    e = proc{@db.load_schema_cache?(@filename)}.must_raise Sequel::Error
    e.message.must_include "public schema cache"
    @db.instance_variable_get(:@schemas).must_equal original
  end

  it "Database#load_public_schema_cache should return the public projection without changing the internal schema cache" do
    @db.dump_public_schema_cache(@filename)
    original = Marshal.load(Marshal.dump(@db.instance_variable_get(:@schemas)))

    public_schema = @db.load_public_schema_cache(@filename)
    public_schema.keys.must_equal ['"table"']
    public_schema['"table"'][0][1].must_equal(
      :allow_null=>false,
      :primary_key=>true,
      :type=>:integer
    )
    @db.instance_variable_get(:@schemas).must_equal original
  end

  it "Database#load_public_schema_cache should reject a complete internal schema cache" do
    @db.dump_schema_cache(@filename)
    e = proc{@db.load_public_schema_cache(@filename)}.must_raise Sequel::Error
    e.message.must_include "not a public schema cache"
  end

  it "should keep the internal schema cache usable for queries after exporting a public artifact" do
    @db.dump_schema_cache(@filename)
    @db.dump_public_schema_cache("#{@filename}.public")

    original = Marshal.load(Marshal.dump(@db.instance_variable_get(:@schemas)))
    @db.load_public_schema_cache("#{@filename}.public")

    @db.instance_variable_get(:@schemas).must_equal original

    full = @db.load_schema_cache(@filename)
    @db.instance_variable_get(:@schemas).must_equal original

    # A later full schema fetch from the database is independent of the
    # public artifact, and has complete defaults and types.
    @db.instance_variable_get(:@schemas)['"table"'][0][1][:default].must_equal "nextval('table_id_seq'::regclass)"
    @db.instance_variable_get(:@schemas)['"table"'][0][1][:db_type].must_equal "integer"
  ensure
    File.delete("#{@filename}.public") if File.exist?("#{@filename}.public")
  end

  it "Database#load_public_schema_cache should reject an unsupported public schema cache version" do
    File.open(@filename, 'wb') do |f|
      public_cache = Sequel::SchemaCaching::PublicSchemaCache.new
      public_cache.schema_cache_version = 99
      public_cache.schema_cache_fields = []
      public_cache['"table"'] = []
      f.write(Marshal.dump(public_cache))
    end
    e = proc{@db.load_public_schema_cache(@filename)}.must_raise Sequel::Error
    e.message.must_include "unsupported public schema cache format"
  end

  it "Database#load_public_schema_cache? should load a public schema cache only if the file exists" do
    File.exist?(@filename).must_equal false
    @db.load_public_schema_cache?(@filename).must_be_nil
    @db.dump_public_schema_cache(@filename)
    @db.load_public_schema_cache?(@filename).keys.must_equal ['"table"']
  end

  it "Database#load_schema_cache? should load cached schema from the given file if it exists" do
    db = Sequel::Database.new.extension(:schema_caching)
    File.exist?(@filename).must_equal false
    db.load_schema_cache?(@filename)
    db.instance_variable_get(:@schemas).must_equal({})
  end

  it "Database#load_schema_cache? should load cached schema from the given file if it exists" do
    db = Sequel::Database.new.extension(:schema_caching)
    File.exist?(@filename).must_equal false
    db.load_schema_cache?(@filename)
    db.instance_variable_get(:@schemas).must_equal({})
    @db.dump_schema_cache(@filename)
    db.load_schema_cache?(@filename)
    @db.instance_variable_get(:@schemas).must_equal @schemas
  end
end
