# frozen-string-literal: true
#
# The schema_caching extension adds a few methods to Sequel::Database
# that make it easy to dump the parsed schema information to a file,
# and load it from that file.  Loading the schema information from a
# dumped file is faster than parsing it from the database, so this
# can save bootup time for applications with large numbers of models.
#
# Basic usage in application code:
#
#   DB = Sequel.connect('...')
#   DB.extension :schema_caching
#   DB.load_schema_cache('/path/to/schema.dump')
#
#   # load model files
#
# Then, whenever the database schema is modified, write a new cached
# file.  You can do that with <tt>bin/sequel</tt>'s -S option:
#
#   bin/sequel -S /path/to/schema.dump postgres://...
#
# Alternatively, if you don't want to dump the schema information for
# all tables, and you don't worry about race conditions, you can
# choose to use the following in your application code:
#
#   DB = Sequel.connect('...')
#   DB.extension :schema_caching
#   DB.load_schema_cache?('/path/to/schema.dump')
#
#   # load model files
#
#   DB.dump_schema_cache?('/path/to/schema.dump')
#
# With this method, you just have to delete the schema dump file if
# the schema is modified, and the application will recreate it for you
# using just the tables that your models use.
#
# Note that it is up to the application to ensure that the dumped
# cached schema reflects the current state of the database.  Sequel
# does no checking to ensure this, as checking would take time and the
# purpose of this code is to take a shortcut.
#
# The cached schema is dumped in Marshal format, since it is the fastest
# and it handles all ruby objects used in the schema hash.  Because of this,
# you should not attempt to load the schema from a untrusted file.
#
# The schema cache contains the complete internal schema information,
# including database-specific default expressions and type names.  Do not
# give the file produced by dump_schema_cache to another party.  For a
# schema snapshot that can be handed off, use dump_public_schema_cache:
#
#   DB.dump_public_schema_cache('/path/to/public_schema.dump')
#
# This exports only an explicit set of structural column fields
# (PUBLIC_SCHEMA_CACHE_FIELDS).  It does not include column defaults,
# database type names, comments, OIDs, or other adapter-specific values.
# The field set can be specified explicitly:
#
#   DB.dump_public_schema_cache('/path/to/public_schema.dump',
#     :fields=>[:type, :allow_null, :primary_key])
#
# A public schema cache is still in Marshal format and keeps the table and
# column names, but it is not a complete schema cache.  It is marked as a
# public cache, and load_schema_cache will refuse to install it into the
# internal cache.  Use load_public_schema_cache to read a public cache
# without changing the internal schema cache used by the application.
#
# The same field projection is available for a single table's schema
# without writing a file:
#
#   DB.public_schema(:table, :fields=>[:type, :allow_null])
#
# Related module: Sequel::SchemaCaching

#
module Sequel
  module SchemaCaching
    # The column fields included in a public schema cache by default.
    # These are structural fields that describe the column without
    # exposing database-specific defaults or type names.
    PUBLIC_SCHEMA_CACHE_FIELDS = [
      :allow_null,
      :auto_increment,
      :generated,
      :max_length,
      :primary_key,
      :type
    ].freeze

    # The version of the public schema cache format.
    PUBLIC_SCHEMA_CACHE_VERSION = 1

    # A hash used for public schema cache artifacts.  The keys are the same
    # quoted table names as an internal schema cache, and the hash compares
    # equal to a plain hash with the same table entries.  The class is used
    # to distinguish a public artifact from a complete internal cache, and
    # records the field scope used for the projection.
    class PublicSchemaCache < Hash
      # The version of the public schema cache format.
      attr_accessor :schema_cache_version

      # The column fields included in the public schema cache.
      attr_accessor :schema_cache_fields

      # Whether this is a public schema cache artifact.
      def public?
        true
      end
    end

    # Dump the cached schema to the filename given in Marshal format.
    #
    # By default, this writes the complete internal schema cache.  To
    # write a public projection instead, pass :public=>true (or specify
    # :fields explicitly), which includes only the fields given in
    # :fields, defaulting to PUBLIC_SCHEMA_CACHE_FIELDS.
    def dump_schema_cache(file, opts=OPTS)
      opts = public_schema_cache_opts(opts)

      sch = if opts[:public] || opts.key?(:fields)
        public_schema_cache(opts)
      else
        dumpable_schema_cache
      end

      File.open(file, 'wb'){|f| f.write(Marshal.dump(sch))}
      nil
    end

    # Dump the cached schema to the filename given unless the file
    # already exists.
    def dump_schema_cache?(file, opts=OPTS)
      dump_schema_cache(file, opts) unless File.exist?(file)
    end

    # Dump a public projection of the cached schema to the filename given
    # in Marshal format.  Only the column fields given in :fields are
    # included, defaulting to PUBLIC_SCHEMA_CACHE_FIELDS.
    def dump_public_schema_cache(file, opts=OPTS)
      dump_schema_cache(file, opts.merge(:public=>true))
    end

    # Dump a public projection of the cached schema to the filename given
    # unless the file already exists.
    def dump_public_schema_cache?(file, opts=OPTS)
      dump_schema_cache?(file, opts.merge(:public=>true))
    end

    # Return a public projection of the cached schema.  Only the column
    # fields given in +fields+ are included.  For a single table, use
    # the :table option:
    #
    #   DB.public_schema_cache(:table=>:artists, :fields=>[:type])
    def public_schema_cache(opts=OPTS)
      fields = public_schema_fields(opts.fetch(:fields, PUBLIC_SCHEMA_CACHE_FIELDS))
      tables = opts[:table]

      sch = PublicSchemaCache.new
      sch.schema_cache_version = PUBLIC_SCHEMA_CACHE_VERSION
      sch.schema_cache_fields = fields.dup.freeze

      source_schemas = if tables
        tables = Array(tables)
        table_keys = tables.map{|t| schema_cache_table_key(t)}
        table_keys.each_with_object({}) do |key, result|
          result[key] = @schemas[key] if @schemas[key]
        end
      else
        @schemas.sort
      end

      source_schemas.each do |k,v|
        sch[k] = v.map do |c, h|
          h = Hash[h]
          column = {}
          fields.each{|f| column[f] = h[f] if h.key?(f)}
          [c, column]
        end
      end

      sch
    end

    # Return a public projection of the schema for the given table without
    # changing the internal schema cache.  Only the column fields given in
    # :fields are included, defaulting to PUBLIC_SCHEMA_CACHE_FIELDS.
    #
    # This uses the complete internal cache when it is populated.  Otherwise,
    # it queries the database for the table schema and projects the result.
    def public_schema(table, opts=OPTS)
      fields = public_schema_fields(opts.fetch(:fields, PUBLIC_SCHEMA_CACHE_FIELDS))
      cols = public_schema_cache(opts.merge(:table=>table)).values.first

      unless cols
        cols = schema(table)
      end

      cols.map do |c, h|
        h = Hash[h]
        column = {}
        fields.each{|f| column[f] = h[f] if h.key?(f)}
        [c, column]
      end
    end

    # Replace the schema cache with the data from the given file, which
    # should be in Marshal format.  Raises an error if the file is a
    # public schema cache, as such a file does not contain the complete
    # schema information required for the internal schema cache.
    def load_schema_cache(file)
      @schemas = load_schema_cache_file(file)
      @schemas.each_value{|v| schema_post_process(v)}
      nil
    end

    # Replace the schema cache with the data from the given file if the
    # file exists.
    def load_schema_cache?(file)
      load_schema_cache(file) if File.exist?(file)
    end

    # Return the schema projection from a public schema cache file.  This
    # does not change the internal schema cache used by the application.
    def load_public_schema_cache(file)
      public_schema_cache_contents(unmarshal_schema_cache_file(file))
    end

    # Return the schema projection from a public schema cache file if the
    # file exists.
    def load_public_schema_cache?(file)
      load_public_schema_cache(file) if File.exist?(file)
    end

    private

    # Return the deserialized schema cache file, raising an error for
    # public schema cache files.
    def load_schema_cache_file(file)
      sch = unmarshal_schema_cache_file(file)
      if public_schema_cache_artifact?(sch)
        raise Error, "cannot load public schema cache into the internal schema cache; use load_public_schema_cache"
      end
      sch
    end

    # Return the deserialized schema cache file.
    def unmarshal_schema_cache_file(file)
      Marshal.load(File.read(file))
    end

    # Whether the deserialized data is a public schema cache artifact.
    def public_schema_cache_artifact?(sch)
      sch.is_a?(PublicSchemaCache)
    end

    # Return the key used for the table in the schema cache.
    def schema_cache_table_key(table)
      schema, table = schema_and_table(table)
      if schema
        "#{quote_identifier(schema)}.#{quote_identifier(table)}"
      else
        quote_identifier(table)
      end
    end

    # Validate and return the options for a public schema cache dump.
    # :fields may only select fields from PUBLIC_SCHEMA_CACHE_FIELDS.
    def public_schema_cache_opts(opts)
      opts = opts.dup

      if opts[:public] || opts.key?(:fields)
        opts[:fields] = public_schema_fields(opts.fetch(:fields, PUBLIC_SCHEMA_CACHE_FIELDS))
      end

      opts
    end

    # Validate and return the fields for a public schema cache projection.
    def public_schema_fields(fields)
      fields = Array(fields).map(&:to_sym)
      invalid = fields - PUBLIC_SCHEMA_CACHE_FIELDS
      unless invalid.empty?
        raise Error, "cannot include non-public schema cache fields: #{invalid.map(&:inspect).join(', ')}"
      end
      fields
    end

    # Return the schema projection from the deserialized public schema
    # cache artifact.
    def public_schema_cache_contents(sch)
      unless public_schema_cache_artifact?(sch)
        raise Error, "not a public schema cache file"
      end

      unless sch.schema_cache_version == PUBLIC_SCHEMA_CACHE_VERSION
        raise Error, "unsupported public schema cache format"
      end

      public_schema = PublicSchemaCache.new
      sch.each{|k, v| public_schema[k] = v}
      public_schema.schema_cache_version = sch.schema_cache_version
      public_schema.schema_cache_fields = sch.schema_cache_fields
      public_schema
    end

    # A dumpable version of the schema cache.
    def dumpable_schema_cache
      sch = {}

      @schemas.sort.each do |k,v|
        sch[k] = v.map do |c, h|
          h = Hash[h]
          h.delete(:callable_default)
          [c, h]
        end
      end

      sch
    end
  end

  Database.register_extension(:schema_caching, SchemaCaching)
end
