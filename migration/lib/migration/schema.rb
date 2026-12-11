# frozen_string_literal: true

require 'que'
require_relative 'store'

module Migration
  # Provisions one store. We reuse the shipped Que gem to build the canonical
  # v1..v7 schema (tables, triggers, constraints) and then apply the v8 SQL that
  # adds dual-package idempotency support. This keeps the exercise faithful to a
  # real upgrade instead of hand-rolling the base schema.
  module Schema
    module_function

    V8_UP = File.expand_path('../../sql/8.up.sql', __dir__)
    V8_DOWN = File.expand_path('../../sql/8.down.sql', __dir__)

    def provision!(store, target_version: 8)
      # Route both our DDL and Que's migration engine through Que's pooled
      # connection for this thread. Using a separate raw connection here would
      # leave Que holding a stale connection whose transaction snapshot predates
      # the DROP, so the recreate would then fail with "relation already exists".
      Que.connection_proc = proc do |&block|
        block.call(store.connect)
      end

      Que.pool.checkout do |conn|
        conn.execute(
          <<~SQL
            DROP TABLE IF EXISTS public.que_job_cancellations CASCADE;
            DROP TABLE IF EXISTS public.que_job_runs CASCADE;
            DROP TABLE IF EXISTS public.que_job_ledger CASCADE;
            DROP TABLE IF EXISTS public.que_jobs CASCADE;
            -- que_values and que_lockers are standalone tables: they are not
            -- removed by dropping que_jobs, so drop them explicitly.
            DROP TABLE IF EXISTS public.que_values CASCADE;
            DROP TABLE IF EXISTS public.que_lockers CASCADE;
            DROP FUNCTION IF EXISTS public.que_state_notify CASCADE;
            DROP FUNCTION IF EXISTS public.que_job_notify CASCADE;
            DROP FUNCTION IF EXISTS public.que_validate_tags CASCADE;
          SQL
        )
      end

      Que::Migrations.migrate!(version: [target_version, 7].min)

      if target_version >= 8
        store.exec_script(File.read(V8_UP))
      end

      verify!(store)
    end

    def rollback_v8!(store)
      store.exec_script(File.read(V8_DOWN))
      verify!(store, expected: 7)
    end

    def verify!(store, expected: 8)
      version = store.schema_version
      raise "schema version mismatch on #{store.name}: expected #{expected}, got #{version.inspect}" unless version == expected

      tables = store.exec("SELECT relname FROM pg_class WHERE relkind IN ('r','p') AND relnamespace = 'public'::regnamespace ORDER BY relname").map { |r| r['relname'] }
      missing = %w[que_jobs que_values que_lockers].reject { |t| tables.include?(t) }
      raise "missing base tables on #{store.name}: #{missing.inspect}" unless missing.empty?

      if expected >= 8
        extras = %w[que_job_ledger que_job_runs que_job_cancellations].reject { |t| tables.include?(t) }
        raise "missing v8 tables on #{store.name}: #{extras.inspect}" unless extras.empty?
      end

      { store: store.name, version: version, tables: tables }
    end
  end
end
