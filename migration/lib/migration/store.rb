# frozen_string_literal: true

require 'pg'
require 'json'

module Migration
  # A thin wrapper around one PostgreSQL instance that holds the Que schema.
  # Two instances exist during the packaging migration ("old" and "new"). Each
  # connection is used by a single thread and is reconnect-safe.
  class Store
    STATEMENT_TIMEOUT_MS = 5_000

    attr_reader :name, :config

    def self.from_env(name)
      suffix = name.to_s.upcase
      new(
        name: name.to_s,
        host: ENV.fetch("LAB_#{suffix}_HOST"),
        port: Integer(ENV.fetch("LAB_#{suffix}_PORT", '5432')),
        user: ENV.fetch('LAB_USER', 'lab'),
        password: ENV.fetch('LAB_PASSWORD', 'lab'),
        dbname: ENV.fetch('LAB_DB', 'lab'),
      )
    end

    def initialize(name:, host:, port:, user:, password:, dbname:)
      @name = name.to_s
      @config = { host: host, port: port, user: user, password: password, dbname: dbname }
      # One connection per thread. PG::Connection is not thread-safe, and the
      # gateway fans a dual-write out across threads, so sharing one connection
      # would interleave BEGIN/COMMIT blocks.
      @connections = {}
      @mutex = Mutex.new
    end

    def connect
      @connections.fetch(Thread.current.object_id) do
        @mutex.synchronize do
          @connections[Thread.current.object_id] ||= open_connection
        end
      end
    end

    def open_connection
      conn = PG::Connection.open(@config)
      conn.type_map_for_results = PG::BasicTypeMapForResults.new(conn)
      conn.async_exec("SET client_min_messages TO 'warning'")
      conn.async_exec("SET statement_timeout TO '#{STATEMENT_TIMEOUT_MS}'")
      conn
    rescue PG::ConnectionBad, PG::UnableToSend
      @connections.delete(Thread.current.object_id)
      retry
    end

    def close
      @mutex.synchronize do
        @connections.each_value { |c| c.close rescue nil }
        @connections.clear
      end
    end

    # Roll back any transaction this thread's connection may still hold and
    # return it to a clean idle state. Called after every store-worker job so a
    # failure cannot leak locks onto the next job on the same thread.
    def reset_thread_connection
      conn = @connections[Thread.current.object_id]
      return unless conn

      if conn.transaction_status != PG::PQTRANS_IDLE
        conn.async_exec('ROLLBACK') rescue nil
      end
    rescue PG::Error
      @mutex.synchronize { @connections.delete(Thread.current.object_id) }
    end

    def healthy?
      connect.async_exec('SELECT 1').check_connection
      true
    rescue PG::Error
      false
    end

    def transaction
      conn = connect
      conn.async_exec('BEGIN')
      begin
        # Que v7+ trigger functions honour this setting; silencing NOTIFY keeps
        # dual-write latency off the broadcast path while nothing is LISTENing.
        conn.async_exec("SET LOCAL que.skip_notify TO 'true'")
        result = yield conn
        conn.async_exec('COMMIT')
        result
      rescue StandardError
        conn.async_exec('ROLLBACK') rescue nil
        raise
      end
    end

    def exec(sql, params = [])
      if params.empty?
        connect.async_exec(sql)
      else
        connect.async_exec_params(sql, params)
      end
    end

    # Run a script that may contain multiple statements (DDL migrations). The pg
    # protocol only allows one command per parameterized call, so use simple
    # query protocol.
    def exec_script(sql)
      connect.async_exec(sql)
    end

    # Insert both packages for one logical job inside a single transaction, so
    # the store fsyncs once per enqueue rather than once per row. Returns one
    # receipt entry per representation.
    def insert_job_pair(legacy_row, new_row)
      transaction do |conn|
        [legacy_row, new_row].map { |row| insert_within(conn, row) }
      end
    end

    def insert_within(conn, row)
      insert =
        conn.async_exec_params(
          <<~SQL,
            INSERT INTO public.que_jobs
              (queue, priority, run_at, job_class, args, kwargs, data,
               job_schema_version, idempotency_key, packaging, args_digest,
               fence_epoch)
            VALUES
              (coalesce($1, 'default')::text,
               coalesce($2, 100)::smallint,
               coalesce($3, now())::timestamptz,
               $4::text,
               coalesce($5, '[]')::jsonb,
               coalesce($6, '{}')::jsonb,
               coalesce($7, '{}')::jsonb,
               $8::integer,
               $9::text,
               $10::text,
               $11::text,
               0)
            ON CONFLICT (idempotency_key, packaging)
              WHERE idempotency_key IS NOT NULL
            DO NOTHING
          SQL
          [
            row[:queue],
            row[:priority],
            row[:run_at],
            row[:job_class],
            JSON.generate(row[:args] || []),
            JSON.generate(row[:kwargs] || {}),
            JSON.generate(row[:data] || {}),
            row.fetch(:job_schema_version, 2),
            row[:idempotency_key],
            row.fetch(:packaging, 'legacy'),
            row[:args_digest],
          ],
        )

      existing =
        conn.async_exec_params(
          <<~SQL,
            SELECT id
            FROM public.que_jobs
            WHERE idempotency_key = $1 AND packaging = $2
          SQL
          [row[:idempotency_key], row.fetch(:packaging, 'legacy')],
        ).first

      {
        store: @name,
        packaging: row.fetch(:packaging, 'legacy'),
        que_job_id: existing['id'].to_i,
        inserted: insert.cmd_tuples == 1,
      }
    end

    # Idempotent insert of one physical representation. ON CONFLICT DO NOTHING
    # makes a retried dual-write safe: the (idempotency_key, packaging) unique
    # index guarantees at most one row per logical job per package per store.
    def insert_job(row)
      transaction { |conn| insert_within(conn, row) }
    end

    def schema_version
      exec(
        <<~SQL
          SELECT description::int AS version
          FROM pg_class c
          LEFT JOIN pg_description d ON d.objoid = c.oid
          WHERE c.relname = 'que_jobs'
        SQL
      ).first&.fetch('version', nil)
    end
  end
end
