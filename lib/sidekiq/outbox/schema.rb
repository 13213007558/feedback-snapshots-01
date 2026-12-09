# frozen_string_literal: true

module Sidekiq
  module Outbox
    # SQL statements used to create/drop the outbox table. The table lives in
    # the application's primary database so an outbox row and the business
    # change that spawns the job are written by one local transaction and
    # commit or roll back together.
    module Schema
      TABLE_NAME = "sidekiq_outbox_entries".freeze

      STATEMENTS = {
        postgresql: [
          <<~SQL
            CREATE TABLE IF NOT EXISTS #{TABLE_NAME} (
              id BIGSERIAL PRIMARY KEY,
              jid VARCHAR(24) NOT NULL UNIQUE,
              job_class VARCHAR(255) NOT NULL,
              queue VARCHAR(255) NOT NULL,
              payload TEXT NOT NULL,
              status INTEGER NOT NULL DEFAULT 0,
              attempts INTEGER NOT NULL DEFAULT 0,
              available_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              delivered_at TIMESTAMP,
              endpoint VARCHAR(100),
              last_error TEXT,
              claimed_by VARCHAR(64),
              claimed_at DATETIME NULL,
              created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
          SQL
        ],
        mysql2: [
          <<~SQL
            CREATE TABLE IF NOT EXISTS #{TABLE_NAME} (
              id BIGINT AUTO_INCREMENT PRIMARY KEY,
              jid VARCHAR(24) NOT NULL UNIQUE,
              job_class VARCHAR(255) NOT NULL,
              queue VARCHAR(255) NOT NULL,
              payload TEXT NOT NULL,
              status INT NOT NULL DEFAULT 0,
              attempts INT NOT NULL DEFAULT 0,
              available_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
              delivered_at DATETIME NULL,
              endpoint VARCHAR(100) NULL,
              last_error TEXT NULL,
              claimed_by VARCHAR(64),
              claimed_at DATETIME NULL,
              created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
              updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
              INDEX index_outbox_for_relay (status, available_at, id)
            )
          SQL
        ],
        sqlite3: [
          <<~SQL
            CREATE TABLE IF NOT EXISTS #{TABLE_NAME} (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              jid VARCHAR(24) NOT NULL UNIQUE,
              job_class VARCHAR(255) NOT NULL,
              queue VARCHAR(255) NOT NULL,
              payload TEXT NOT NULL,
              status INTEGER NOT NULL DEFAULT 0,
              attempts INTEGER NOT NULL DEFAULT 0,
              available_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
              delivered_at DATETIME,
              endpoint VARCHAR(100),
              last_error TEXT,
              claimed_by VARCHAR(64),
              claimed_at TIMESTAMP,
              created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
              updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
          SQL
        ]
      }.freeze

      INDEX_STATEMENTS = {
        postgresql: "CREATE INDEX IF NOT EXISTS index_outbox_for_relay ON #{TABLE_NAME} (status, available_at, id)",
        sqlite3: "CREATE INDEX IF NOT EXISTS index_outbox_for_relay ON #{TABLE_NAME} (status, available_at, id)"
      }.freeze

      def self.create(connection = nil)
        adapter = adapter_name(connection)
        statements = STATEMENTS.fetch(adapter) do
          raise ArgumentError, "Sidekiq::Outbox does not support the #{adapter} adapter. Supported: #{STATEMENTS.keys.join(", ")}"
        end
        exec(connection, statements)
        index_sql = INDEX_STATEMENTS[adapter]
        exec(connection, [index_sql]) if index_sql
        true
      end

      def self.drop(connection = nil)
        exec(connection, ["DROP TABLE IF EXISTS #{TABLE_NAME}"])
      end

      def self.adapter_name(connection)
        conn = connection || Entry.connection
        name = conn.respond_to?(:adapter_name) ? conn.adapter_name : conn.class.name.to_s
        name = name.downcase
        return :postgresql if name.include?("post")
        return :mysql2 if name.include?("mysql") || name.include?("trilogy")
        return :sqlite3 if name.include?("sqlite")

        name.to_sym
      end

      def self.exec(connection, statements)
        if connection
          statements.each { |sql| connection.execute(sql) }
        else
          Entry.connection_pool.with_connection do |db|
            statements.each { |sql| db.execute(sql) }
          end
        end
      end

      private_class_method :exec
    end
  end
end
