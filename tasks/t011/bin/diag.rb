#!/usr/bin/env ruby
# frozen_string_literal: true
# Focused single-process claim diagnostic for T011 (development troubleshooting).
$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
$stdout.sync = true
$stderr.sync = true

require 't011_bootstrap'

T011.dirs
T011.event('diag', 'start')
T011.boot_good_job!(side: 'old', options: { threads: 2, poll_interval: 1 })
require_relative '../lib/business_jobs'

GoodJob.on_thread_error = lambda do |error|
  puts "THREAD_ERROR #{error.class}: #{error.message}"
  puts error.backtrace.first(12).join("\n")
end if GoodJob.respond_to?(:on_thread_error=)

T011.ensure_good_job_schema!('old')
puts 'DIAG schema ok'

ActiveJob::Base.queue_adapter = GoodJob::Adapter.new(execution_mode: :external)
capsule = GoodJob::Capsule.new(configuration: GoodJob.configuration)
capsule.start
puts "DIAG capsule started running=#{capsule.running?} lock=#{capsule.process_id}"
sleep 1

job = T011::Jobs::BusinessJob.set(queue: 't011').perform_later(
  'business_key' => 'DIAG-ONE', 'kind' => 'inflight', 'duration' => 3
)
puts "DIAG enqueued aj=#{job.job_id} gj=#{job.provider_job_id}"

16.times do |tick|
  sleep 1
  connection = T011.pg_connection('old')
  begin
    jobs = connection.exec('SELECT id, active_job_id, finished_at, locked_by_id, lock_type, error FROM good_jobs ORDER BY created_at').to_a
    executions = connection.exec('SELECT id, active_job_id, finished_at, process_id, error FROM good_job_executions').to_a
    processes = connection.exec('SELECT id, lock_type, updated_at FROM good_job_processes').to_a
    heartbeats = File.exist?(File.join(T011::ART_DIR, 'heartbeats', 'DIAG-ONE.jsonl'))
    claims = Dir.glob(File.join(T011::ART_DIR, 'claims', 'DIAG-ONE*')).length
    puts "t=#{tick + 1} claims_files=#{claims} heartbeat=#{heartbeats}"
    puts "  jobs=#{JSON.generate(jobs)}"
    puts "  execs=#{JSON.generate(executions)}"
    puts "  procs=#{JSON.generate(processes)}"
    puts "  schedulers=#{GoodJob::Scheduler.instances.map { |s| s.stats }.inspect}"
  ensure
    connection.close
  end
end

capsule.shutdown(timeout: 6)
puts "DIAG capsule_shutdown=#{capsule.shutdown?}"
puts 'DIAG_DONE'
