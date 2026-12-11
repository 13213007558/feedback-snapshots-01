# frozen_string_literal: true
# Focused driver probe: how to drive GoodJob claims from a standalone lab peer
# booting the minimal Rails app under rails_root/. Prints DRIVER_PROBE_RESULT.
ENV["RAILS_ENV"] ||= "test"
require "json"
require "erb"
require "active_record"
require "active_job"
require "active_support/all"
require "concurrent"

ROOT = ENV.fetch("GOODJOB_ROOT", "/work")
$LOAD_PATH.unshift(File.join(ROOT, "lib"))
require "good_job"
require File.expand_path("rails_root/config/environment", __dir__)

GoodJob.configuration = GoodJob::Configuration.new({ lock_strategy: :advisory, enable_listen_notify: false })
ActiveJob::Base.queue_adapter = GoodJob::Adapter.new(execution_mode: :external)

host = ENV.fetch("LAB_OLD_HOST")
config = { adapter: "postgresql", host: host, port: Integer(ENV.fetch("LAB_OLD_PORT", "5432")),
           database: ENV.fetch("LAB_DB", "lab"), username: ENV.fetch("LAB_USER", "lab"),
           password: ENV.fetch("LAB_PASSWORD", "lab"), pool: 12, prepared_statements: false, connect_timeout: 8 }
ActiveRecord::Base.establish_connection(config)

# Fresh schema in a scratch database? The per-request OLD db is dedicated to this request;
# create GoodJob tables (idempotent via advisory lock + table check).
conn = ActiveRecord::Base.connection
conn.execute("SELECT pg_advisory_lock(778230111)")
unless ActiveRecord::Base.connection.table_exists?(:good_jobs)
  tpl = File.read(File.join(ROOT, "lib/generators/good_job/templates/install/migrations/create_good_jobs.rb.erb"))
  binder = Class.new { define_method(:migration_version) { "[8.1]" } }.new
  rendered = ERB.new(tpl, trim_mode: "-").result(binder.instance_eval { binding })
  ActiveRecord::Migration.verbose = false
  eval(rendered, TOPLEVEL_BINDING, "migration.rb") # rubocop:disable Security/Eval
  CreateGoodJobs.new.migrate(:up)
end
conn.execute("SELECT pg_advisory_unlock(778230111)")

$probe_ran = 0
$probe_mutex = Mutex.new
def probe_increment
  $probe_mutex.synchronize { $probe_ran += 1 }
end
def probe_count
  $probe_mutex.synchronize { $probe_ran }
end

class DriverProbeJob < ActiveJob::Base
  include GoodJob::ActiveJobExtensions::Concurrency
  good_job_concurrency_rule(perform_limit: 4, label: "driver-probe", apply_label: true)
  def perform(tag)
    sleep(0.05)
    probe_increment
    puts "PROBE_JOB_PERFORMED tag=#{tag} thread=#{Thread.current.object_id}"
  end
end

def job_states
  GoodJob::Job.where(job_class: "DriverProbeJob").pluck(:id, :finished_at, :error).map do |id, fin, err|
    { id: id[0, 8], finished: !fin.nil?, error: err.to_s[0, 160] }
  end
end

report = { boot: "ok", rails_app: Rails.application.class.name, reloader: Rails.application.reloader.class.name }

# --- Test A: single direct claim wrapped in reloader.wrap (one job enqueued) ---
begin
  j = DriverProbeJob.perform_later("A")
  sleep(0.5)
  t = Thread.new do
    Rails.application.reloader.wrap do
      GoodJob::Job.perform_with_lock(lock_id: "probe-a-#{Process.pid}")
    end
  end
  t.join(20)
  report[:test_a_thread_alive] = t.alive?
  report[:test_a_ran] = probe_count
  report[:test_a_jobs] = job_states
rescue StandardError => e
  report[:test_a_error] = "#{e.class}: #{e.message}\n#{e.backtrace.first(12).join("\n")}"
end

# --- Test B: official Scheduler/JobPerformer with 3 workers, 3 jobs ---
begin
  before = probe_count
  3.times { |i| DriverProbeJob.perform_later("B#{i}") }
  performer = GoodJob::JobPerformer.new("default")
  scheduler = GoodJob::Scheduler.new(performer, max_threads: 3)
  3.times { scheduler.create_thread }
  deadline = Time.now + 25
  sleep(1) while probe_count - before < 3 && Time.now < deadline
  scheduler.shutdown(timeout: 10)
  report[:test_b_ran_delta] = probe_count - before
  report[:test_b_scheduler_shutdown?] = scheduler.shutdown?
  report[:test_b_jobs] = job_states
rescue StandardError => e
  report[:test_b_error] = "#{e.class}: #{e.message}\n#{e.backtrace.first(12).join("\n")}"
end

puts "DRIVER_PROBE_RESULT #{JSON.generate(report)}"
exit(0)
