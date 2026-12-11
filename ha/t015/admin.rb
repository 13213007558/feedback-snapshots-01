# frozen_string_literal: true

# One-off administrative entry point used by the drill orchestrator.
#   ruby -I/work/lib ha/t015/admin.rb migrate <postgres-dsn>
#   ruby -I/work/lib ha/t015/admin.rb ddl     <postgres-dsn>
require_relative 'common'

command = ARGV[0]
dsn = ARGV[1] || T015::Common.new_dsn

case command
when 'migrate'
  T015::Common.configure_que_pool(dsn)
  Que.migrate!(version: Que::Migrations::CURRENT_VERSION)
  version = Que.db_version
  puts "migrated #{dsn.split('@').last} to Que DB schema #{version}"
when 'ddl'
  conn = T015::Common.pg_connect(dsn)
  conn.exec(<<~SQL)
    CREATE TABLE IF NOT EXISTS t015_gate (
      scope      text PRIMARY KEY,
      ready      boolean NOT NULL DEFAULT false,
      opened_at  timestamptz
    );
    CREATE TABLE IF NOT EXISTS t015_attempts (
      id           bigserial PRIMARY KEY,
      scope        text NOT NULL,
      business_key text NOT NULL,
      row_version  integer,
      at           timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS t015_attempts_scope_key_idx
      ON t015_attempts (scope, business_key, id);
    CREATE TABLE IF NOT EXISTS t015_outputs (
      scope        text NOT NULL,
      business_key text NOT NULL,
      row_version  integer,
      exec_count   integer NOT NULL DEFAULT 0,
      first_at     timestamptz NOT NULL DEFAULT now(),
      last_exec_at timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (scope, business_key)
    );
    CREATE TABLE IF NOT EXISTS t015_health (
      id bigserial PRIMARY KEY,
      ts timestamptz NOT NULL DEFAULT now()
    );
  SQL
  puts "ddl ready on #{dsn.split('@').last}"
else
  warn "unknown admin command: #{command.inspect}"
  exit 2
end
