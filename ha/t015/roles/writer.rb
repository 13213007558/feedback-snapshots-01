# frozen_string_literal: true

# Continuous external producer for the T015 drill.
#
#   ruby roles/writer.rb --role old|new|mix [--lib PATH] [--rate 4]
#                        [--max-seconds 180] [--stop-file PATH]
#
# old  : legacy-generation Que (flag 1) enqueues HealthJob onto LAB_OLD_HOST
# new  : fixed Que (flag 2) enqueues HealthJob onto LAB_NEW_HOST
# mix  : independent raw-PG producer committing explicitly flagged rows to
#        BOTH independent databases (flag 1 on OLD, flag 2 on NEW).

require 'optparse'
require 'securerandom'
require 'fileutils'
require 'json'

options = { role: 'new', lib: '/work/lib', rate: 4.0, max_seconds: 180 }
parser = OptionParser.new do |opts|
  opts.on('--role ROLE') { |v| options[:role] = v }
  opts.on('--lib PATH') { |v| options[:lib] = v }
  opts.on('--rate FLOAT', Float) { |v| options[:rate] = v }
  opts.on('--max-seconds INT', Integer) { |v| options[:max_seconds] = v }
  opts.on('--stop-file PATH') { |v| options[:stop_file] = v }
end
parser.parse!(ARGV)

require_relative '../common'

role = options[:role]
run_dir = T015::Common.run_dir
FileUtils.mkdir_p(T015::Common.log_dir)
ledger_path = File.join(run_dir, "writer-#{role}.jsonl")
ledger = File.open(ledger_path, 'w')
ledger.sync = true

stop_file = options[:stop_file] || File.join(run_dir, 'stop')
deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + options[:max_seconds]
interval = 1.0 / options[:rate]
seq = 0
errors = 0
$stdout.sync = true

def record(ledger, row)
  ledger.puts(JSON.generate(row))
  ledger.flush
end

case role
when 'old', 'new'
  dsn = role == 'old' ? T015::Common.old_dsn : T015::Common.new_dsn
  $LOAD_PATH.unshift(File.expand_path(options[:lib]))
  require 'que'
  require_relative '../jobs'
  T015::Common.configure_que_pool(dsn)
  native = Que.job_schema_version
  puts "[writer-#{role}] Que #{Que::VERSION} native_schema=#{native} -> #{dsn.split('@').last}"

  while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline && !File.exist?(stop_file)
    seq += 1
    key = "#{role}-#{Process.pid}-#{seq}-#{SecureRandom.hex(4)}"
    began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    begin
      job = T015::HealthJob.enqueue(role, key)
      stamped = job.que_attrs[:job_schema_version]
      record(ledger, seq: seq, key: key, ok: true, version: stamped,
             enqueue_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - began) * 1000).round(2))
    rescue => error
      errors += 1
      record(ledger, seq: seq, key: key, ok: false, error: "#{error.class}: #{error.message}")
      warn "[writer-#{role}] enqueue failed: #{error.class}: #{error.message}"
    end
    puts "[writer-#{role}] #{seq} committed (errors=#{errors})" if (seq % 50).zero?
    sleep(interval)
  end

when 'mix'
  old_conn = T015::Common.pg_connect(T015::Common.old_dsn)
  new_conn = T015::Common.pg_connect(T015::Common.new_dsn)
  puts "[writer-mix] raw commits to both independent databases"

  insert_sql = <<~SQL
    INSERT INTO que_jobs
      (queue, priority, run_at, job_class, args, kwargs, data, job_schema_version)
    VALUES ('default', 100, now(), 'T015::HealthJob', $1::jsonb, '{}'::jsonb, '{}'::jsonb, $2::integer)
    RETURNING id, job_schema_version
  SQL

  while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline && !File.exist?(stop_file)
    seq += 1
    side = (seq.odd? ? 'mix-old' : 'mix-new')
    conn = side == 'mix-old' ? old_conn : new_conn
    version = side == 'mix-old' ? 1 : 2
    key = "#{side}-#{Process.pid}-#{seq}-#{SecureRandom.hex(4)}"
    args = JSON.generate([side.sub('mix-', ''), key])
    began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    begin
      row = conn.exec_params(insert_sql, [args, version]).first
      record(ledger, seq: seq, key: key, side: side, ok: true,
             id: row['id'].to_i, version: row['job_schema_version'].to_i,
             enqueue_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - began) * 1000).round(2))
    rescue => error
      errors += 1
      record(ledger, seq: seq, key: key, side: side, ok: false,
             error: "#{error.class}: #{error.message}")
      warn "[writer-mix] insert failed on #{side}: #{error.class}: #{error.message}"
    end
    puts "[writer-mix] #{seq} committed (errors=#{errors})" if (seq % 50).zero?
    sleep(interval)
  end
  old_conn.close
  new_conn.close
else
  warn "unknown role #{role.inspect}"
  exit 2
end

ledger.close
puts "[writer-#{role}] done seq=#{seq} errors=#{errors}"
exit(errors.zero? ? 0 : 1)
