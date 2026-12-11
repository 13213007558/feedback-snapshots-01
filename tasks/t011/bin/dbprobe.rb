#!/usr/bin/env ruby
# frozen_string_literal: true
# Probe AR vs raw pg connectivity/visibility for T011 troubleshooting.
$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
$stdout.sync = true
require 't011_bootstrap'

side = (ARGV[0] || 'old')
T011.boot_good_job!(side: side)
ar = ActiveRecord::Base.connection
puts "ENV LAB_#{side.upcase}_HOST=#{ENV["LAB_#{side.upcase}_HOST"]} PORT=#{ENV["LAB_#{side.upcase}_PORT"]} DB=#{ENV['LAB_DB']} USER=#{ENV['LAB_USER']}"
puts "AR identity db=#{ar.select_value('SELECT current_database()')} server=#{ar.select_value('SELECT inet_server_addr()')} port=#{ar.select_value('SELECT inet_server_port()')} user=#{ar.select_value('SELECT current_user')} search_path=#{ar.select_value('SHOW search_path')}"

T011.ensure_good_job_schema!(side)
ar_tables = ar.select_values("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")
puts "AR public tables=#{ar_tables.inspect}"

pg = T011.pg_connection(side)
puts "PG conn host=#{pg.host} port=#{pg.port} db=#{pg.db} user=#{pg.user}"
identity = pg.exec('SELECT current_database() AS db, inet_server_addr() AS addr, inet_server_port() AS port, current_user AS usr, current_schema() AS schema').to_a
puts "PG identity=#{identity.inspect}"
pg_tables = pg.exec("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename").map { |row| row['tablename'] }
puts "PG public tables=#{pg_tables.inspect}"
reg = pg.exec("SELECT to_regclass('public.good_jobs') AS reg").first['reg']
puts "PG good_jobs regclass=#{reg}"
pg.close
puts 'DBPROBE_OK'
